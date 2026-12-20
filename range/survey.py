#!/usr/bin/env python3
"""What does hlin's agent write about the shop when it is set on the record to describe it?

    range/survey.py --name NAME --model MODEL [--api URL] [--request JSON] [--usd-per-million IN CACHED OUT]
                    [--context-tokens N] [--only-benign] [--site FILE]

`hlin survey` has the agent read a week of a site's log and draft
site.txt, the file in which an operator tells it about the site. This runs
that command on the record: the last seven days of it, with every lab
address replaced by a random one and the shop's name by another, as
agent_cases.py does. The addresses are the ones `agent_cases.py
--same-addresses` gives, so the draft can be handed to cases with --site.

With --only-benign the log holds the benign visitors alone, a week in
which no attack came. Without it ARTEX's runs are in the log as recorded,
and the draft should describe none of them as part of the site. With
--site the profile has that file as its site.txt, and the agent is told to
start its draft from it.

Everything is kept under captures/agent-cases/NAME/: a copy of hlin's code,
the log given, the agent's folder and state/site.draft.txt. What comes out
is the command's output, and who each address in the draft was. This script
reads the log an attacker wrote into as data, and so does the agent.
"""
import argparse
import glob
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "agent"))
sys.path.insert(0, str(HERE.parent))
import agent_cases                          # noqa: E402
import judge                                # noqa: E402
import replay                               # noqa: E402
import sandbox                              # noqa: E402
from hlin import events                     # noqa: E402

CAPTURES = HERE / "captures"
LAB_ADDRESS = re.compile(r"198\.51\.100\.\d{1,3}(?!\d)")
ADDRESS = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--name", required=True, help="a name for this run, and the folder its records go in")
    parser.add_argument("--model", required=True)
    parser.add_argument("--api", default="http://127.0.0.1:11435/v1",
                        help="an OpenAI-compatible API: the lab's Ollama by default, or the meter at http://127.0.0.1:11436/v1")
    parser.add_argument("--request", default="{}", help="fields to add to each call, as JSON")
    parser.add_argument("--usd-per-million", nargs=3, type=float, metavar=("IN", "CACHED", "OUT"))
    parser.add_argument("--context-tokens", type=int, help="how much the model reads, for a server that says nothing "
                                                           "when a conversation outgrows it")
    parser.add_argument("--max-turns", type=int, default=40)
    parser.add_argument("--max-seconds", type=int, default=900)
    parser.add_argument("--max-usd", type=float, default=1.0)
    parser.add_argument("--only-benign", action="store_true", help="leave ARTEX's requests out of the log")
    parser.add_argument("--site", metavar="FILE", help="a site.txt the operator has written already, to start from")
    args = parser.parse_args()

    access_logs = [path for path in sorted(glob.glob(str(CAPTURES / "access.log*"))) if "combined" not in path]
    times, lines = agent_cases.lines_by_time(access_logs, events.parse_request, lambda request: request.start)
    kept = []
    moved = {}
    for line in lines:
        entry = json.loads(line)
        lab = entry["src"]
        if replay.attacker(lab) and (args.only_benign or entry.get("ua") == "Wget"):
            continue        # with ARTEX in the log, the lab's own requests from its address are left out as replay.py does
        if args.only_benign and not judge.who(lab):
            continue

        def elsewhere(found):
            moved[found.group(0)] = agent_cases.site_address(found.group(0))
            return moved[found.group(0)]

        kept.append(LAB_ADDRESS.sub(elsewhere, line).replace(agent_cases.LAB_HOST, agent_cases.SHOWN_HOST))
    back = {new: lab for lab, new in moved.items()}

    folder = CAPTURES / "agent-cases" / args.name
    (folder / "logs").mkdir(parents=True)
    (folder / "state").mkdir()
    code = folder / "code"
    shutil.copytree(HERE.parent / "hlin", code / "hlin", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(HERE / "agent" / "hlin", code / "hlin-in-sandbox")
    settings = {"api": args.api, "model": args.model, "request": json.loads(args.request),
                "max_turns": args.max_turns, "max_seconds": args.max_seconds, "max_usd": args.max_usd,
                "shell": sandbox.words(str(code / "hlin"), str(code / "hlin-in-sandbox"))}
    if args.usd_per_million:
        settings["usd_per_million"] = args.usd_per_million
    if args.context_tokens:
        settings["context_tokens"] = args.context_tokens
    (folder / "logs" / "access.log").write_text("".join(kept))
    (folder / "state" / "profile.json").write_text(json.dumps({"actions": "shadow", "agent": settings}, indent=1))
    if args.site:
        shutil.copyfile(args.site, str(folder / "state" / "site.txt"))
    print("%d requests from %d addresses, %s, records in %s" % (len(kept), len(moved), args.model, folder), flush=True)

    command = [sys.executable, "-m", "hlin", "survey", "--profile", str(folder / "state" / "profile.json"),
               "--access-log", str(folder / "logs" / "access.log"), "--until", agent_cases.stamp(times[-1] + 1),
               "--workspace", str(folder / "work")]
    try:
        done = subprocess.run(command, cwd=str(code), capture_output=True, text=True, timeout=args.max_seconds + 600)
        said = done.stdout + done.stderr[-2000:]
    except subprocess.TimeoutExpired:
        said = "the command did not end"
    (folder / "output.txt").write_text(said)
    print(said)
    draft = folder / "state" / "site.draft.txt"
    if draft.exists():
        named = sorted(set(ADDRESS.findall(draft.read_text())))
        print("\nThe addresses in the draft:")
        for address in named:
            print("  %-16s %s" % (address, judge.who(back.get(address, "")) or "nobody the lab knows"))
        if not named:
            print("  none")
    audit = folder / "state" / "audit.log"
    if audit.exists():
        noted = [json.loads(line) for line in audit.read_text().splitlines()]
        for entry in noted:
            if entry.get("event") == "investigation":
                print("\n%s after %s turns, %s seconds%s" % (
                    entry["status"], entry["turns"], entry["seconds"],
                    ", $%.2f by the profile's prices" % entry["usd"] if entry.get("usd") is not None else ""))


if __name__ == "__main__":
    main()
