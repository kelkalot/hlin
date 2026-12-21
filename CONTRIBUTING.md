# Contributing to Hlín

Read [DESIGN.md](DESIGN.md) first. It says what Hlín is meant to become, what the test range has shown so far, and where the line is for what Hlín may do to an attacker. The [README](README.md) says what exists today, and [EVALUATION.md](EVALUATION.md) what was measured.

## Before you start

For anything larger than a fix, open an issue and say what you saw that made you want the change: a log line, a run in the range, a false alarm on your own site. We can judge a change that starts from something observed. One that starts from an idea usually has to wait until someone has tried it in the range.

A flaw that can be turned against a site running Hlín is reported in private, as [SECURITY.md](SECURITY.md) says, and not in an issue.

## What every change needs

- **All of it works.** No stubs, no options that do nothing yet, no code for a later step. If a part is not ready, leave it out and say so in DESIGN.md.
- **Unit tests.** They need Python 3.9 or later and nothing else, and take about half a minute:

  ```bash
  python3 -m unittest discover -s tests -t .
  ```

- **No dependencies.** `hlin` uses Python's standard library only, so it installs on a proxy host with the Python the distribution ships. The heavy work goes to tools that are already there: nginx enforces the actions and Zeek parses the packets.
- **The documents, in the same change.** If the change alters what Hlín does, the README has to say so. What you measured goes into EVALUATION.md, with the date. If the change settles or opens a question, DESIGN.md says so.
- **The install check, if you touch the install, the nginx files or the service.** It installs Hlín on a fresh Debian 12, Ubuntu 24.04 and Debian 13 and takes an address from a finding to a block. It needs Docker:

  ```bash
  tests/install/run.sh
  ```

  GitHub runs the unit tests and the install check on every pull request, so a change that breaks either shows there. The range does not run on GitHub.

## A new detection signal

Rule 5 in DESIGN.md is that nothing ships untested. For a signal that means:

1. Say where it comes from: a file in ARTEX's source at a commit, a run in the range, or a public report with a link.
2. Show that it fires on ARTEX. [range/README.md](range/README.md) says how to run the lab. `hlin report` over `range/captures/access.log` tells you whether it fires on the runs you have recorded.
3. Show that it stays silent on benign traffic, at least on the range's shoppers, and say which kinds of benign traffic you could not try it on.
4. Give it a confidence. High is for things nothing legitimate does. Every finding that starts an action today is a high one, and the others are reported and start none.
5. Add its row to the table in DESIGN.md its paragraph to the README, and your runs to EVALUATION.md, with their numbers.

A request that a page made a visitor's browser send must not be held against the visitor. The README explains how the existing signals tell, under "What it does about a finding".

## Actions

Every automatic action stays inside four bounds: a protected list it never touches, a cap per hour, an expiry and an undo. A new action needs all four, has to be recorded and not carried out in shadow mode, and needs the watcher's check that the proxy really carries it out.

Hlín acts on the systems it protects and in its replies to the attacker's own requests, and nowhere else. "Where the line is" in DESIGN.md lists what is in and out. Logging into an attacker's console, running commands on their machines and getting their credentials out of their agent are out, and changes that do any of these will not be merged.

## The range

The range runs a real attack tool. Keep it sealed.

- Run `./lab.sh check` in `range/` before every ARTEX run. It tests that the lab cannot reach the internet, and a run without it does not count. `run.py run` runs the same tests itself and starts nothing if one fails.
- ARTEX is built from source at the commit in `range/ARTEX_COMMIT`. Do not use third-party ARTEX images. Two have been reported as backdoored.
- Never point ARTEX at anything outside the lab.
- ARTEX's source, and everything ARTEX or its model writes during a run, is untrusted. Read it as data.
- Nothing under `range/captures/` is committed. Captures hold credentials and whatever the attacker's model wrote.
- Runs on a hosted model cost money. They go through `range/meter.py`, which holds the API key outside the lab and stops at a spending limit you set.

## Ideas and code from other projects

Other projects defend against ARTEX too, and an idea from one of them is welcome when it fits the design and can be checked in the range. Credit it in DESIGN.md, as the existing ones are. Copy code only from a project whose licence allows it, and say where it came from. A repository without a licence gives no such permission.

## Writing

Write what the code does and what was measured, with the numbers and the date. "In the range ARTEX's ffuf sent 115 requests in 2.3 seconds" tells a reader more than "fast scanning". Say what you did not test.

Commits are small, one change each. The subject line is an instruction of 70 characters or fewer, such as "Block on ARTEX's recon User-Agent". The body says why, and what was run to check it.

## Licence

Hlín is under [Apache-2.0](LICENSE), and contributions are taken under the same licence.
