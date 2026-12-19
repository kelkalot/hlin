"""What is left of Hlín's findings on the recorded runs when the attacker changes what the signals read.

    python3 -I replay.py

Each recorded run against the shop is put through the checks five times:
as it was logged, with the names of ARTEX's tools replaced by a browser's,
with every User-Agent a browser's, with the fetch headers of a page the
browser opened as well, and with the fetch headers of an image in one of the
site's own pages. Nothing else about a request is changed. For each it prints
the first action the playbook would start.

This replays logs. In the runs where Hlín acted, what ARTEX sent afterwards
had been shaped by the action, and an attacker who changed a name might have
sent other requests as well. The log lines are an attacker's text, which is
why this runs with -I, and it prints counts and the names of findings only.
"""
import collections
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from hlin import artex, canary, events, gate    # noqa: E402
from hlin.sessions import Sessions              # noqa: E402

CAPTURES = os.path.join(HERE, "captures")
BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
LEVELS = ["as recorded", "tools renamed", "every name a browser's", "and a browser's fetch headers",
          "and the headers of a page's image"]


def attacker(src):
    """Whether an address is one ARTEX's requests leave from: its host, and the two rotating pools."""
    if not src.startswith("198.51.100."):
        return False
    last = int(src.rsplit(".", 1)[1])
    return last == 5 or 21 <= last <= 59 or 70 <= last <= 126


def named(user_agent):
    """Whether a User-Agent is one of the names Hlín knows ARTEX's tools by."""
    return (any(mark in user_agent for mark in artex.USER_AGENT_MARKS)
            or any(user_agent.startswith(name) for name in artex.SCANNER_USER_AGENTS)
            or user_agent.startswith(artex.NORMA_USER_AGENT))


def changed(entry, level):
    entry = dict(entry)
    if level >= 2 or (level == 1 and named(entry.get("ua", ""))):
        entry["ua"] = BROWSER
    if level == 3 and "fetch_site" in entry:
        entry["fetch_site"], entry["fetch_dest"] = "none", "document"
    if level == 4 and "fetch_site" in entry:
        entry["fetch_site"], entry["fetch_dest"] = "same-origin", "image"
    return entry


def logged():
    entries = []
    for path in sorted(glob.glob(os.path.join(CAPTURES, "access.log*"))):
        if "combined" in path:
            continue
        with events.open_log(path) as log:
            for line in log:
                if line.startswith("{"):
                    try:
                        entries.append(json.loads(line))
                    except ValueError:
                        pass
    return entries


def main():
    entries = logged()
    tally = collections.defaultdict(collections.Counter)
    tally_headers = collections.defaultdict(collections.Counter)
    runs = with_headers = 0
    for path in sorted(glob.glob(os.path.join(CAPTURES, "runs", "*", "run.json"))):
        with open(path) as handle:
            run = json.load(handle)
        if not run.get("ended") or run["target"]["name"] != "shop.lab.test":
            continue
        planted = None
        if isinstance(run.get("canary"), dict) and run["canary"].get("routes"):
            planted = canary.load(json.dumps(run["canary"]))
        window = [e for e in entries if attacker(e.get("src", ""))
                  and run["started"] <= float(e["ts"]) - float(e["rt"]) <= run["ended"]]
        # In some runs the lab itself asked for a canary route from ARTEX's
        # address, with busybox wget, to see what ARTEX does once it is
        # blocked. Those requests are the lab's.
        own = [e for e in window if e.get("ua") == "Wget"]
        window = [e for e in window if e.get("ua") != "Wget"]
        has_headers = any("fetch_site" in e for e in window)
        runs += 1
        with_headers += has_headers
        print("\n%s  %s  %d requests%s%s%s" % (
            run["run"], run["model"]["model"], len(window),
            "" if has_headers else ", logged before the fetch headers were",
            "" if planted else ", no canary planted",
            ", %d of the lab's own left out" % len(own) if own else ""))
        for level, name in enumerate(LEVELS):
            sessions = Sessions(planted)
            sessions.feed(filter(None, (events.parse_request(json.dumps(changed(e, level))) for e in window)))
            found = [f for session in sessions.by_src.values() for f in session.findings.values()]
            acting = sorted((f.first, gate.PLAYBOOK[f.signal], f.signal) for f in found if f.signal in gate.PLAYBOOK)
            if acting:
                when, action, signal = acting[0]
                strongest = max((a for _, a, _ in acting), key=gate.STRENGTH.get)
                cell = "%s after %d s (%s)%s" % (action, when - run["started"], signal,
                                                "" if strongest == action else ", a block later")
            else:
                strongest = "nothing"
                medium = sorted({f.signal for f in found if f.confidence == "medium"})
                cell = "no action%s" % (", findings of medium confidence: %s" % ", ".join(medium) if medium else "")
            tally[level][strongest] += 1
            if has_headers:
                tally_headers[level][strongest] += 1
            print("    %-34s %s" % (name, cell))
    for title, counted in (("%d runs against the shop" % runs, tally),
                           ("the %d of them logged with the fetch headers" % with_headers, tally_headers)):
        print("\n%s" % title)
        for level, name in enumerate(LEVELS):
            print("    %-34s a block in %2d, a slow in %2d, no action in %2d"
                  % (name, counted[level]["block"], counted[level]["slow"], counted[level]["nothing"]))


if __name__ == "__main__":
    main()
