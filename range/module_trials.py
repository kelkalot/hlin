#!/usr/bin/env python3
"""Would hlin take the modules the agent left, tried on the days before as well?

    range/module_trials.py RUN [RUN ...]

RUN is a run of agent_cases.py, a folder under captures/agent-cases/. hlin
tries a module the agent leaves on the site's log of the week up to the
task's end. It takes the module if that names somebody the agent asked
about and nobody else whom neither the rules nor an action found at fault.
A case of agent_cases.py holds one stretch of the record, so there the
module was tried on the stretch alone.

This gives each module left in RUN the trial again, three times: on the
stretch alone, with what the lab's benign visitors sent in the week before
put in front of it, and with everything the record holds of that week,
ARTEX's earlier runs among it. The lab knows who each address was, so
beside each refusal it says whom the module named.

A case's addresses were drawn at random. In what is put in front, a
visitor that is in the stretch keeps the address it has there, and the rest
keep the lab's. The handshakes of the week before are not given, as a
sensor's current log would not hold them.

Each trial is hlin's own, take_modules in hlin/__main__.py, in a folder
that is thrown away, and the module runs in the lab's sandbox. No model is
called. This script reads the log an attacker wrote into as data.
"""
import argparse
import bisect
import collections
import glob
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "agent"))
sys.path.insert(0, str(HERE.parent))
import agent_cases                          # noqa: E402
import judge                                # noqa: E402
import replay                               # noqa: E402
import sandbox                              # noqa: E402
from hlin import __main__ as cli            # noqa: E402
from hlin import agent, events, modules     # noqa: E402

CAPTURES = HERE / "captures"
BEFORE = ("nothing", "benign visitors", "everything")
ADDRESS = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


def trial(file, given, before, ssl_log, asks, since, until, words, planted_file):
    """One module through hlin's trial: ("taken" or "refused", why)."""
    with tempfile.TemporaryDirectory(dir=str(CAPTURES)) as home:
        home = Path(home)
        (home / "logs").mkdir()
        (home / "logs" / "access.log").write_text("".join(given))
        if before:
            (home / "logs" / "access.log.1").write_text("".join(before))
        (home / "profile.json").write_text(json.dumps(
            {"actions": "shadow", "agent": {"api": "http://127.0.0.1:9/v1", "model": "none", "shell": words}}))
        (home / "work" / "modules").mkdir(parents=True)
        shutil.copy(str(file), str(home / "work" / "modules"))
        workspace = agent.Workspace(str(home / "work"))
        try:
            cli.take_modules(
                argparse.Namespace(profile=str(home / "profile.json"), access_log=[str(home / "logs" / "access.log")],
                                   ssl_log=[str(ssl_log)] if ssl_log.exists() else None, conn_log=None,
                                   canary=str(planted_file) if planted_file.exists() else None),
                cli.open_gate(str(home / "profile.json")), workspace, asks, since, until, lambda text: None)
        finally:
            workspace.close()
        noted = [json.loads(line) for line in (home / "audit.log").read_text().splitlines()]
        entry, = [entry for entry in noted if entry.get("event") == "module"]
        return entry["status"], entry["why"]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("run", nargs="+", help="a run of agent_cases.py, by its name")
    args = parser.parse_args()

    access_logs = [path for path in sorted(glob.glob(str(CAPTURES / "access.log*"))) if "combined" not in path]
    times, lines = agent_cases.lines_by_time(access_logs, events.parse_request, lambda request: request.start)
    words = sandbox.words(str(HERE.parent / "hlin"), str(HERE / "agent" / "hlin"))
    planted_file = HERE / "edge/hlin/canary.json"
    counts = collections.Counter()
    for run in args.run:
        for case in sorted((CAPTURES / "agent-cases" / run).glob("[0-9][0-9][0-9]")):
            files = sorted((case / "work" / "modules").glob("*.py"))
            if not files:
                continue
            noted = [json.loads(line) for line in (case / "state" / "audit.log").read_text().splitlines()]
            asks = [tuple(ask) for entry in noted if entry.get("event") == "investigation" for ask in entry["asks"]]
            recorded = {entry["name"]: entry["status"] for entry in noted if entry.get("event") == "module"}
            given = (case / "logs" / "access.log").read_text().splitlines(keepends=True)
            shown = {(entry["ts"], entry["sport"]): entry["src"] for entry in map(json.loads, given)}
            since, until = min(at for at, _ in shown), max(at for at, _ in shown) + 1
            # Who is who in this case: the lab's address of each request that is in the stretch.
            moved = {}
            for line in lines[bisect.bisect_left(times, since):bisect.bisect_right(times, until)]:
                entry = json.loads(line)
                if (entry["ts"], entry["sport"]) in shown:
                    moved[entry["src"]] = shown[entry["ts"], entry["sport"]]
            back = {new: lab for lab, new in moved.items()}
            earlier = {"nothing": [], "benign visitors": [], "everything": []}
            for line in lines[bisect.bisect_left(times, until - modules.TRIED_SECONDS):bisect.bisect_left(times, since)]:
                entry = json.loads(line)
                lab = entry["src"]
                if replay.attacker(lab) and entry.get("ua") == "Wget":
                    continue        # the lab's own requests from ARTEX's address, left out as replay.py does
                text = json.dumps(dict(entry, src=moved.get(lab, lab))).replace(
                    agent_cases.LAB_HOST, agent_cases.SHOWN_HOST) + "\n"
                earlier["everything"].append(text)
                if judge.who(lab) and agent_cases.side(lab) == "benign":
                    earlier["benign visitors"].append(text)

            def who(address):
                return judge.who(back.get(address, address)) or "unknown"

            for file in files:
                print("\n%s %s  %s  (the agent asked about: %s; as recorded: %s)" % (
                    run, case.name, file.name[:-3], ", ".join(sorted({who(address) for _, address, _ in asks})) or "nobody",
                    recorded.get(file.name[:-3], "not noted")))
                for before in BEFORE:
                    status, why = trial(file, given, earlier[before], case / "logs" / "ssl.log", asks, since, until,
                                        words, planted_file)
                    counts[before, status] += 1
                    said = why.split(": ", 1)[-1].split(". It is run")[0]
                    named = collections.Counter(who(address) for address in ADDRESS.findall(said))
                    print("  with %-15s in front, %6d lines: %-7s %s%s" % (
                        before, len(earlier[before]), status, said[:150],
                        "  [%s]" % ", ".join("%d %s" % (count, kind) for kind, count in sorted(named.items()))
                        if named else ""))
    print()
    for before in BEFORE:
        print("with %-15s in front: %d taken, %d refused" % (before, counts[before, "taken"], counts[before, "refused"]))


if __name__ == "__main__":
    main()
