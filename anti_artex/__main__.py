"""Command line for anti-artex. Run `python3 -m anti_artex -h`."""
import argparse
import collections
import os
import secrets
import sys
from pathlib import Path

from datetime import datetime, timezone

import time

from . import canary, events
from .sessions import Sessions
from .watch import Watcher


def load_secret(path):
    """The deployment's secret, made on first use and readable only by its owner."""
    if not path.exists():
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(secrets.token_hex(32) + "\n")
    return path.read_text().strip()


def cmd_canary(args):
    # A path counts as real once the site has answered it three times. An
    # attacker's one-off probes that happened to get a 200 do not qualify.
    seen = collections.Counter()
    skipped = events.Skipped()
    with open(args.access_log) as log:
        for request in events.read(log, events.parse_request, skipped):
            if 200 <= request.status < 400:
                seen[request.path] += 1
    real = [path for path, times in seen.items() if times >= 3]

    made = canary.make(load_secret(Path(args.secret_file)), real, count=args.count)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for stale in out.glob("routes.*.js"):
        stale.unlink()
    script_name = made.script_path.rsplit("/", 1)[1]
    (out / script_name).write_text(made.script)
    (out / "server.conf").write_text(canary.nginx_server(made, "%s/%s" % (args.served_from.rstrip("/"), script_name)))
    (out / "inject.conf").write_text(canary.nginx_inject(made))
    (out / "canary.json").write_text(made.to_json())

    print("canary routes, from %d real paths in %s:" % (len(real), args.access_log))
    for route in made.routes:
        print("  " + route)
    print("script: %s" % made.script_path)
    print("written to %s: %s, server.conf, inject.conf, canary.json" % (out, script_name))
    print("Check that none of these routes is one your application serves.")


def clock(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def cmd_report(args):
    planted = canary.load(Path(args.canary).read_text()) if args.canary else None
    skipped = events.Skipped()
    with open(args.access_log) as log:
        requests = list(events.read(log, events.parse_request, skipped))
    handshakes = []
    if args.ssl_log:
        with open(args.ssl_log) as log:
            handshakes = list(events.read(log, events.parse_handshake))

    sessions = Sessions(planted)
    sessions.feed(requests, handshakes)

    order = {"high": 0, "medium": 1, "note": 2}
    flagged = [s for s in sessions.by_src.values() if s.findings]
    flagged.sort(key=lambda s: (min(order[f.confidence] for f in s.findings.values()), s.first))
    for session in flagged:
        print("%s  %d requests, %s to %s UTC" % (session.src, session.requests, clock(session.first), clock(session.last)))
        for finding in sorted(session.findings.values(), key=lambda f: (order[f.confidence], f.first)):
            print("  %-6s %s" % (finding.confidence.upper(), finding.summary))
            print("         %d request(s), first at %s" % (finding.count, clock(finding.first)))
            for example in finding.examples:
                print("           " + example)
        print()
    print("%d requests from %d addresses, %d with findings" % (len(requests), len(sessions.by_src), len(flagged)))
    if not args.ssl_log:
        print("no TLS log given: the handshake check did not run")
    if planted is None:
        print("no canary file given: the canary check did not run")
    if skipped.count:
        print("%d access-log lines could not be read" % skipped.count)


def cmd_watch(args):
    planted = canary.load(Path(args.canary).read_text()) if args.canary else None
    watcher = Watcher(args.access_log, args.ssl_log, planted, from_start=args.from_start)
    print("watching %s%s%s" % (
        args.access_log,
        " and %s" % args.ssl_log if args.ssl_log else " (no TLS log: the handshake check is off)",
        "" if planted else " (no canary file: the canary check is off)"), flush=True)
    try:
        while True:
            for session, finding in watcher.step():
                print("%s UTC  %s  %s  %s\n    %s" % (
                    clock(finding.first), session.src, finding.confidence.upper(), finding.summary,
                    finding.examples[0]), flush=True)
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        watcher.close()


def main():
    parser = argparse.ArgumentParser(prog="anti_artex", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)

    make = sub.add_parser("canary", help="make canary routes and the nginx configuration that serves them")
    make.add_argument("--access-log", required=True, help="the proxy's access log, to learn the site's real paths from")
    make.add_argument("--secret-file", required=True, help="this deployment's secret; created if it does not exist")
    make.add_argument("--out", required=True, help="folder to write the script and configuration to")
    make.add_argument("--served-from", default="/etc/nginx/canary",
                      help="where the proxy sees that folder (default /etc/nginx/canary)")
    make.add_argument("--count", type=int, default=6)
    make.set_defaults(func=cmd_canary)

    report = sub.add_parser("report", help="read logs and list the addresses that look like an agent-driven attack")
    report.add_argument("--access-log", required=True)
    report.add_argument("--ssl-log", help="Zeek's ssl.log from the sensor, for the handshake check")
    report.add_argument("--canary", help="canary.json from the canary command, for the canary check")
    report.set_defaults(func=cmd_report)

    live = sub.add_parser("watch", help="follow the logs and print each finding when it first appears")
    live.add_argument("--access-log", required=True)
    live.add_argument("--ssl-log", help="Zeek's ssl.log from the sensor, for the handshake check")
    live.add_argument("--canary", help="canary.json from the canary command, for the canary check")
    live.add_argument("--from-start", action="store_true", help="read the logs from their beginning, not only what is new")
    live.set_defaults(func=cmd_watch)

    args = parser.parse_args()
    try:
        args.func(args)
    except (OSError, ValueError) as error:
        sys.exit("anti_artex: %s" % error)


if __name__ == "__main__":
    main()
