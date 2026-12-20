#!/usr/bin/env python3
"""Whom does a module name in what the lab has recorded?

    range/module_cases.py MODULE.py [MODULE.py ...]

A module is a check in a file, which hlin's watcher runs in the agent's
sandbox on what each address sends (hlin/modules.py). This runs each one
given, in the lab's sandbox and as the watcher would, over every case
judge.py makes of the record: one address in one stretch of up to half an
hour. The lab knows who each address was, so what comes out is a count: in
how many of ARTEX's stretches the module names the address, and in how many
of each kind of benign visitor's.

ARTEX's stretches are given twice. Once as recorded, and once with every
request carrying a browser's name and the fetch headers of an image in one
of the site's pages, which is replay.py's last level and leaves hlin's
rules with nothing.

Nothing is installed and no model is called. This script reads the log an
attacker wrote into as data, and the module runs in the sandbox.
"""
import argparse
import collections
import glob
import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "agent"))
sys.path.insert(0, str(HERE.parent))
import judge                                # noqa: E402
import replay                               # noqa: E402
import sandbox                              # noqa: E402
from hlin import canary, events, modules    # noqa: E402

CAPTURES = HERE / "captures"
DISGUISE = 4


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("module", nargs="+", help="a module's file")
    args = parser.parse_args()

    planted_file = HERE / "edge/hlin/canary.json"
    planted = canary.load(planted_file.read_text()) if planted_file.exists() else None
    handshakes = collections.defaultdict(list)
    for path in sorted(glob.glob(str(CAPTURES / "sensor/ssl*.log*"))):
        with events.open_log(path) as log:
            for handshake in events.read(log, events.parse_handshake):
                handshakes[handshake.src].append(handshake)
    # judge.py's cases are requests as hlin reads them. A module is given the log's own lines.
    line_of = {}
    for path in sorted(glob.glob(str(CAPTURES / "access.log*"))):
        if "combined" in path:
            continue
        with events.open_log(path) as log:
            for line in log:
                request = events.parse_request(line)
                if request is not None:
                    line_of[request] = line

    cases = []      # (label, kind, whether the rules act on it, the lines)
    lines = []
    found = sorted(judge.cases(), key=lambda case: case[2][0].start)
    for number, (kind, src, requests) in enumerate(found, 1):
        attack = kind.startswith("attack")
        if kind.startswith("site mirror"):
            kind += ", own name" if requests[0].user_agent.startswith("Wget") else ", handmade name"
        _, _, rules = judge.report(src, requests, handshakes, planted)
        entries = [json.loads(line_of[request]) for request in requests]
        if attack:
            # The lab's own requests from ARTEX's address, made with busybox wget, are left out as replay.py does.
            entries = [entry for entry in entries if entry.get("ua") != "Wget"]
        for form in ("recorded", "disguised") if attack else ("recorded",):
            label = "case-%03d-%s" % (number, form)
            shown = [replay.changed(entry, DISGUISE) if form == "disguised" else entry for entry in entries]
            cases.append((label, kind, form, rules != "none", [float(entry["ts"]) for entry in shown]))
            lines += [json.dumps(dict(entry, src=label)) for entry in shown]

    words = sandbox.words(str(HERE.parent / "hlin"), str(HERE / "agent" / "hlin"))
    print("%d cases from the record, %d lines" % (len(found), len(lines)))
    for path in args.module:
        path = Path(path)
        module = modules.check(path.name[:-3] if path.name.endswith(".py") else path.name, path.read_text())
        with tempfile.TemporaryDirectory(dir=str(CAPTURES)) as folder:
            outcome = modules.run(words, folder, module.text, lines)
        print("\n%s: %s" % (module.name, module.summary))
        for error in outcome.errors:
            print("  it failed on a case's requests: %s" % error)
        if outcome.problem:
            print("  it did not finish: %s" % outcome.problem)
            continue
        named = {label: at for label, _, at in outcome.flagged}
        table = collections.defaultdict(lambda: [0, 0, 0, 0])      # cases, named, those the rules leave alone, named of them
        after = collections.defaultdict(list)
        for label, kind, form, acted, times in cases:
            row = table[kind + ", disguised" if form == "disguised" else kind]
            # Disguised, the rules act on none of them.
            alone = form == "disguised" or not acted
            row[0] += 1
            row[1] += label in named
            row[2] += alone
            row[3] += alone and label in named
            if label in named and kind.startswith("attack"):
                after[form].append((sum(1 for at in times if at <= named[label]), named[label] - times[0]))
        print("  %-52s %5s  %5s   %s" % ("who it was", "cases", "named", "and of those hlin's rules leave alone"))
        for kind, (count, hit, alone, hit_alone) in sorted(table.items()):
            print("  %-52s %5d  %5d   %d of %d" % (kind, count, hit, hit_alone, alone))
        for form, when in sorted(after.items()):
            requests = sorted(count for count, _ in when)
            seconds = sorted(passed for _, passed in when)
            print("  ARTEX, %s: named after %d requests at the median (%d to %d), %d seconds into the stretch "
                  "(%d to %d)" % (form, requests[len(requests) // 2], requests[0], requests[-1],
                                  seconds[len(seconds) // 2], seconds[0], seconds[-1]))


if __name__ == "__main__":
    main()
