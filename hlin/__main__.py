"""Command line for hlin. Run `hlin -h`, or `python3 -m hlin -h` from a checkout."""
import argparse
import collections
import contextlib
import dataclasses
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

from datetime import datetime, timezone

import time

from . import (agent, alerts, canary, clients, dashboard, events, gate, incident, modules, nftables, nginx,
               run_module, setup)
from .sessions import Finding, Sessions
from .watch import Watcher


def load_secret(path):
    """The deployment's secret, made on first use and readable only by its owner."""
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(secrets.token_hex(32) + "\n")
    return path.read_text().strip()


def cmd_canary(args):
    answered = canary.Answered()
    skipped = events.Skipped()
    for path in args.access_log:
        with events.open_log(path) as log:
            for request in events.read(log, events.parse_logged, skipped):
                answered.add(request)
    real = answered.real()
    if not real:
        sys.exit("hlin: canary routes are modelled on paths the site has answered three times or more, "
                 "and %s has none yet (%d answered requests). Run this again when it has more traffic."
                 % (" and ".join(args.access_log), sum(answered.times.values())))
    # A path left out is neither imitated nor named. It stays among the paths
    # in use, so no route takes it either.
    real = [path for path in real if not canary.under(path, args.leave_out)]
    if not real:
        sys.exit("hlin: --leave-out covers every path the site has answered three times or more, "
                 "so there is none left to model a route on")

    made = canary.make(load_secret(Path(args.secret_file)), real, count=args.count, avoid=answered.in_use())
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for stale in out.glob("routes.*.js"):
        stale.unlink()
    script_name = made.script_path.rsplit("/", 1)[1]
    # nginx may reload while this runs, so each file appears whole or not at all.
    nginx.write_whole(out / script_name, made.script)
    nginx.write_whole(out / "canary-server.conf",
                      canary.nginx_server(made, "%s/%s" % (args.served_from.rstrip("/"), script_name)))
    nginx.write_whole(out / "canary-inject.conf", canary.nginx_inject(made))
    nginx.write_whole(out / "canary.json", made.to_json())
    nginx.write_whole(out / "robots-lines.txt", canary.robots_lines(made))

    print("canary routes, from %d real paths in %s:" % (len(real), " and ".join(args.access_log)))
    for route in made.routes:
        print("  " + route)
    if not canary.models(real):
        print("none of the real paths has two words, like /api/users, to model a route on, "
              "so the routes in the script are under %s, where the site has answered nothing" % canary.SPARE_PREFIX)
    print("script: %s" % made.script_path)
    if made.named:
        print("it names these paths of the site's own beside the routes, so that it reads as part of the site:")
        for path in made.named:
            print("  " + path)
    print("a script it lists and nothing loads, answered under both names:")
    for chunk in made.chunks:
        print("  " + chunk)
    print("written to %s: %s, canary-server.conf, canary-inject.conf, canary.json, robots-lines.txt"
          % (out, script_name))
    print("Check that none of these routes is one your application serves.")
    print("The script is public. It shows its reader the folders the routes are in%s. If visitors should not"
          % (" and the paths it names" if made.named else ""))
    print("learn of one of them, run this again with --leave-out and the path or folder.")
    print('Add the line in robots-lines.txt to your robots.txt, under "User-agent: *". Search crawlers try')
    print("paths they find in scripts, and one that tried a canary route would be treated as an attacker.")
    print("The line keeps a crawler that obeys the file from reading the script.")


def cmd_nginx_files(args):
    served_from = args.served_from.rstrip("/")
    written = nginx.write_files(args.dir, served_from)
    print("written to %s: %s" % (args.dir, ", ".join(written)))
    print("""Add these lines to nginx's configuration, then run: nginx -t && nginx -s reload

    http {
        include %(at)s/http.conf;

        server {
            include %(at)s/server.conf;
            access_log /var/log/nginx/hlin.log hlin;

            location / {
                # in the location that serves your pages
                include %(at)s/canary-inject*.conf;
            }
        }
    }

If nginx passes requests on to an application, also add, where that location's other
proxy_set_header lines are, or in it if there are none anywhere:

    proxy_set_header Accept-Encoding "";

nginx can add the canary script only to a page the application sends uncompressed.""" % {"at": served_from})


def clock(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def moment(text):
    """Seconds since the epoch for a time given on the command line, which is in UTC."""
    text = text.replace("T", " ")
    form = "%Y-%m-%d %H:%M:%S" if text.count(":") == 2 else "%Y-%m-%d %H:%M"
    return datetime.strptime(text, form).replace(tzinfo=timezone.utc).timestamp()


def seen(session):
    """How much was seen of an address, in words."""
    counted = ["%d requests" % session.requests] if session.requests or not session.connections else []
    counted += ["%d connections" % session.connections] if session.connections else []
    return ", ".join(counted)


def logged(paths, parse, skipped=None):
    """What the logs at `paths` hold, one after the other, read as it is asked for."""
    for path in paths or ():
        with events.open_log(path) as log:
            yield from events.read(log, parse, skipped)


def most_in_an_hour(times):
    times = sorted(times)
    most = start = 0
    for end, at in enumerate(times):
        while times[start] <= at - 3600:
            start += 1
        most = max(most, end - start + 1)
    return most


def cmd_report(args):
    planted = canary.load(Path(args.canary).read_text()) if args.canary else None
    skipped = events.Skipped()
    if not args.access_log and not args.conn_log:
        raise ValueError("give --access-log, --conn-log or both")
    unread = events.Skipped()
    read = collections.Counter()

    # A site's log does not fit in memory, so each line is counted as it goes by.
    def requests():
        for request in logged(args.access_log, events.parse_logged, skipped):
            read["requests"] += 1
            read["bare"] += not request.fetch_logged
            yield request

    def connections():
        for connection in logged(args.conn_log, events.parse_connection, unread):
            read["connections"] += 1
            yield connection

    sessions = Sessions(planted)
    sessions.feed(requests(), logged(args.ssl_log, events.parse_handshake), connections())

    order = {"high": 0, "medium": 1, "note": 2}
    flagged = [s for s in sessions.by_src.values() if s.findings]
    flagged.sort(key=lambda s: (min(order[f.confidence] for f in s.findings.values()), s.first))
    # With --counts the list is left out. What follows it holds no address, path or name a client sent, so
    # it can be passed on to someone who is not to see the site's visitors.
    for session in () if args.counts else flagged:
        print("%s  %s, %s to %s UTC" % (session.src, seen(session), clock(session.first), clock(session.last)))
        for finding in sorted(session.findings.values(), key=lambda f: (order[f.confidence], f.first)):
            print("  %-6s %s" % (finding.confidence.upper(), finding.summary))
            print("         %d %s(s), first at %s" % (finding.count, finding.unit, clock(finding.first)))
            for example in finding.examples:
                print("           " + example)
        print()
    counted = ["%d requests" % read["requests"]] if args.access_log else []
    counted += ["%d connections" % read["connections"]] if args.conn_log else []
    print("%s from %d addresses, %d with findings" % (" and ".join(counted), len(sessions.by_src), len(flagged)))
    # On a site's own log the list above runs to thousands of addresses, so
    # the same again in numbers: how many raised what, and what the playbook
    # hlin ships with would have done about them.
    raised = collections.Counter(signal for session in flagged for signal in session.findings)
    for signal, addresses in raised.most_common():
        print("  %6d  %s" % (addresses, signal))
    acted = {"slow": [], "block": []}
    for session in flagged:
        first = {}
        for finding in session.findings.values():
            kind = gate.PLAYBOOK.get(finding.signal)
            if kind:
                first[kind] = min(first.get(kind, finding.first), finding.first)
        for kind, at in first.items():
            acted[kind].append(at)
    if acted["slow"] or acted["block"]:
        print("with actions on, hlin's own playbook would have slowed %d of these addresses and blocked %d, "
              "at most %d and %d in one hour; it carries out %d slows and %d blocks an hour and no more"
              % (len(acted["slow"]), len(acted["block"]), most_in_an_hour(acted["slow"]),
                 most_in_an_hour(acted["block"]), gate.DEFAULTS["cap_per_hour"], gate.DEFAULTS["cap_per_hour"]))
    if read["bare"]:
        print("%d requests are from a log without a browser's fetch headers, as the combined format is: the "
              "checks for a tool that reads scripts and for bytes left after a request did not run on them, "
              "and a request that a page made a browser send counts as the visitor's own" % read["bare"])
    if args.access_log and not args.ssl_log:
        print("no TLS log given: the handshake check did not run")
    if args.access_log and planted is None:
        print("no canary file given: the canary check did not run")
    if not args.conn_log:
        print("no connection log given: the port-sweep check did not run")
    if skipped.count:
        print("%d access-log lines could not be read" % skipped.count)
    if unread.count:
        print("%d connection-log lines could not be read: the sensor has to write JSON" % unread.count)


def cmd_incident(args):
    # An address, or a TLS client by the name hlin gives it in its output and alerts.
    client = re.fullmatch(r"client-[0-9a-f]{8}", args.address) is not None
    src = args.address if client else events.named(args.address)

    since = moment(args.since) if args.since else 0.0
    until = moment(args.until) if args.until else float("inf")
    planted = canary.load(Path(args.canary).read_text()) if args.canary else None
    requests = []

    entries = []
    if args.profile:
        audit_file = Path(args.profile).resolve().parent / "audit.log"
        if audit_file.exists():
            for line in audit_file.read_text().splitlines():
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if since <= entry.get("ts", 0) <= until:
                    entries.append(entry)

    # The addresses a refused client stayed served from are somebody else's:
    # its regulars at the time, and the protected list.
    served = set()
    protected = []
    if client and args.profile:
        protected = [ipaddress.ip_network(net, strict=False) for net in gate.load_profile(args.profile)["protected"]]
        for entry in entries:
            if entry.get("event") == "action" and entry.get("src") == src:
                served.update(entry.get("except", ()))
    names = {}
    left_out = set()

    def theirs(request):
        if not client:
            return request.src == src
        ciphers = request.ciphers
        if ciphers not in names:
            names[ciphers] = clients.label(ciphers) if clients.usable(ciphers) else ""
        if names[ciphers] != src:
            return False
        named = ipaddress.ip_network(request.src)
        if request.src in served or any(named.version == net.version and named.overlaps(net) for net in protected):
            left_out.add(request.src)
            return False
        return True

    if not args.access_log and not args.conn_log:
        raise ValueError("give --access-log, --conn-log or both")

    def everyone():
        for path in args.access_log or ():
            with events.open_log(path) as log:
                for request in events.read(log, events.parse_logged):
                    if since <= request.start <= until and theirs(request):
                        requests.append(request)
                    yield request

    any_path = incident.any_path_answers(everyone())
    requests.sort(key=lambda r: r.start)
    addresses = {r.src for r in requests} if client else {src}
    handshakes = []
    for path in args.ssl_log or ():
        with events.open_log(path) as log:
            handshakes += [h for h in events.read(log, events.parse_handshake) if h.src in addresses]

    connections = []
    for path in (args.conn_log or ()) if not client else ():
        with events.open_log(path) as log:
            connections += [c for c in events.read(log, events.parse_connection)
                            if c.src == src and since <= c.start <= until]
    connections.sort(key=lambda c: c.start)

    sessions = Sessions(planted)
    sessions.feed(requests, handshakes, connections)
    if client:
        # One line for a finding that many of its addresses raised.
        merged = {}
        for address, session in sessions.by_src.items():
            for found in session.findings.values():
                both = merged.setdefault((found.signal, found.summary), [dataclasses.replace(found, count=0), set()])
                both[0].first = min(both[0].first, found.first)
                both[0].count += found.count
                both[1].add(address)
        findings = [dataclasses.replace(found, summary="%s, from %d addresses" % (found.summary, len(seen)))
                    if len(seen) > 1 else found for found, seen in merged.values()]
    else:
        findings = sessions.by_src[src].findings.values() if src in sessions.by_src else ()

    audit = []
    for entry in entries:
        if entry.get("event") == "investigation":
            # A task of the agent's: one it was set on the address for, or one in which it asked about it.
            if entry.get("about") in addresses or any(address in addresses for _, address, _ in entry.get("asks", ())):
                audit.append(entry)
        elif client:
            # What was done about the client, and about the addresses it came from.
            if entry.get("src") == src or ("client" not in entry and entry.get("src") in addresses):
                audit.append(entry)
        elif "client" in entry:
            # The refusal of a client, which kept this address out if it came with that client.
            if src in entry.get("seen_from", ()) or (src not in entry.get("except", ()) and any(
                    r.ciphers == entry["client"] and entry["ts"] <= r.start < entry.get("expires", 0)
                    for r in requests)):
                audit.append(entry)
        elif entry.get("src") == src or src in entry.get("seen_from", ()):
            audit.append(entry)

    for line in incident.describe(src, requests, findings, audit, any_path, planted, connections):
        print(line)
    if left_out:
        print("\nleft out: %d address%s that this client stayed served from, as a regular of it or on the protected list"
              % (len(left_out), "" if len(left_out) == 1 else "es"))
    elif client and not args.profile and requests:
        print("\nno profile given: this is every address that came with the client, its regulars among them")
    if planted is None and args.access_log:
        print("\nno canary file given: the canary check did not run")


def open_gate(profile_path, access_log=None):
    """The gate for a profile. Its actions and its audit log are kept beside the profile.

    With the access log the watcher follows, the gate can learn from it who
    a TLS client's regulars are, which it has to know before it refuses one.
    """
    profile = gate.load_profile(profile_path)
    folder = Path(profile_path).resolve().parent
    # In shadow mode the proxy is still kept in step, so that actions taken
    # before the switch to shadow expire from it.
    enforcers = []
    if "nginx" in profile:
        enforcers.append(nginx.enforcer(profile["nginx"], profile["protected"], gate.refused_marks(profile)))
    if "nftables" in profile:
        enforcers.append(nftables.enforcer(profile["nftables"]))

    def enforce(actions):
        # Each is handed the actions even if another fails, so that one broken
        # reload does not leave the firewall behind as well.
        failed = []
        for one in enforcers:
            try:
                one(actions)
            except (OSError, subprocess.SubprocessError) as error:
                failed.append(str(error))
        if failed:
            raise OSError("; ".join(failed))

    if not enforcers:
        enforce = None
    the_gate = gate.Gate(profile, str(folder / "actions.json"), str(folder / "audit.log"), enforce)
    if access_log:
        the_gate.regulars = lambda when, flagged, reading: clients.regulars(
            clients.logs_behind(access_log), when, flagged, reading)
    return the_gate


def describe(action):
    what = "%s %s until %s UTC" % (action["kind"], action["src"], clock(action["expires"]))
    if "client" in action:
        what += ("\n    %s is a TLS client: %s. It is refused from every address but the protected ones"
                 % (action["src"], action["why"]))
        what += " and the %d that used it before" % len(action["except"]) if action["except"] else ""
    if action["state"] == "shadow":
        return "action %d, shadow mode, nothing done: would %s" % (action["id"], what)
    return "action %d: %s" % (action["id"], what)


def take(src, finding, the_gate, say, alert=None, findings_from=None, look=None):
    """Report one finding about `src` and let the gate act on it.

    `alert` is told of each action. With `findings_from`, a confidence, it is
    also told of each finding of that confidence or above that is left with
    no action, which is every medium finding and a high one the bounds stop.
    `look` is called with the address of each finding that the playbook has
    no action for, which is what the agent is for. A note is no finding
    against the address and is left out.
    """
    say("%s UTC  %s  %s  %s\n    %s" % (
        clock(finding.first), src, finding.confidence.upper(), finding.summary, finding.examples[0]))
    action = the_gate.consider(src, finding) if the_gate else None
    if action:
        say("    " + describe(action))
        if alert:
            alert("%s\n    %s\n    %s" % (describe(action), finding.summary, finding.examples[0]))
    elif the_gate and the_gate.left_alone:
        if the_gate.left_alone != gate.NO_ROW:
            # The playbook had an action for it and a bound stopped it.
            say("    no action: " + the_gate.left_alone)
        elif look and finding.confidence != "note" and not the_gate.is_protected(src):
            look(src)
        if alert and findings_from and (gate.CONFIDENCE.index(finding.confidence)
                                        >= gate.CONFIDENCE.index(findings_from)):
            alert("%s  %s  %s\n    %s\n    no action: %s" % (
                src, finding.confidence.upper(), finding.summary, finding.examples[0], the_gate.left_alone))
    elif the_gate and the_gate.refused_as:
        say("    no action of its own: it comes with %s, which action %d %s" % (
            the_gate.refused_as["src"], the_gate.refused_as["id"],
            "would refuse" if the_gate.refused_as["state"] == "shadow" else "refuses"))
    # The address may share its TLS client with others that raised the same.
    if the_gate and the_gate.also:
        say("    " + describe(the_gate.also))
        if alert:
            alert(describe(the_gate.also))
    elif the_gate and the_gate.client_left_alone:
        said = ("this address and others that raised the same share a TLS client, and the client is not "
                "refused: %s" % the_gate.client_left_alone)
        say("    " + said)
        if alert:
            alert("%s  %s" % (src, said))


def watch_round(watcher, the_gate, say, alert=None, findings_from=None, look=None, checking=None):
    """Read what is new, and report and act on each finding, as take() does.

    `checking` are the modules. They are told of the requests read, and what
    they have found since the round before is taken like the rules' own.
    """
    for session, finding in watcher.step():
        take(session.src, finding, the_gate, say, alert, findings_from, look)
    if checking:
        checking.saw(watcher.judged, watcher.judged_lines)
        found, said = checking.step()
        for module, src, why, at in found:
            finding = Finding(modules.signal(module.name), "medium",
                              "the module %s named this address: %s" % (module.name, why or "it gave no reason"),
                              at, 1, ["what the module looks for: %s" % module.summary])
            watcher.sessions.found(src, finding)
            take(src, finding, the_gate, say, alert, findings_from, look)
        for line in said:
            say("hlin: " + line)
            if alert:
                alert(line)
    if the_gate:
        the_gate.sync()
        # An address whose action has run out is judged afresh. A finding is
        # handed on once, so without this the address would never be acted on
        # again for what it was found doing, however long it kept at it.
        while the_gate.lapsed:
            src = the_gate.lapsed.pop()
            watcher.sessions.start_over(src)
            if checking:
                checking.start_over(src)
        # While a client is refused, the attacker's next tool shows in the requests themselves.
        for action in the_gate.passing(watcher.judged):
            say(describe(action))
            if alert:
                alert(describe(action))


MODULES_LISTED_SECONDS = 5


def cmd_watch(args):
    planted = canary.load(Path(args.canary).read_text()) if args.canary else None
    if not args.access_log and not args.conn_log:
        raise ValueError("give --access-log, --conn-log or both")
    the_gate = open_gate(args.profile, args.access_log) if args.profile else None
    watcher = Watcher(args.access_log, args.ssl_log, planted, from_start=args.from_start, conn_log=args.conn_log)

    def say(text):
        print(text, flush=True)

    if args.access_log:
        say("watching %s%s%s" % (
            args.access_log,
            " and %s" % args.ssl_log if args.ssl_log else " (no TLS log: the handshake check is off)",
            "" if planted else " (no canary file: the canary check is off)"))
    if args.conn_log:
        say("watching %s for port sweeps" % args.conn_log)
    if the_gate is None:
        mode = "report"
        say("no profile given: findings are reported and nothing acts on them")
    elif the_gate.profile["actions"] == "shadow":
        mode = "shadow"
        say("shadow mode: actions are recorded in %s and not carried out" % the_gate.state_file)
    else:
        mode = "on"
        through = [the_gate.profile["nginx"]["map_file"]] if "nginx" in the_gate.profile else []
        through += ["nftables, where only a block is carried out"] if "nftables" in the_gate.profile else []
        say("actions are on, through %s" % " and ".join(through))

    board = None
    if args.dashboard:
        host, _, port = args.dashboard.rpartition(":")
        # An undo from the page goes through a gate of its own, as one from the command line does.
        undo = (lambda action_id: open_gate(args.profile).undo(action_id)) if the_gate else None
        board = dashboard.Dashboard(host.strip("[]") or "127.0.0.1", int(port), undo)
        board.start()
        say("dashboard: %s" % board.url())

    notes = None
    findings_from = None
    if the_gate and "alerts" in the_gate.profile:
        notes = alerts.Alerts(the_gate.profile["alerts"]["webhook"])
        notes.start()
        findings_from = the_gate.profile["alerts"].get("findings")
        say("alerts go to the profile's webhook: each action%s" % (
            ", and each finding from %s confidence up that starts none" % findings_from if findings_from else ""))

    looking = None
    if the_gate and "agent" in the_gate.profile:
        settings = the_gate.profile["agent"]

        def task(src, folder):
            words = [sys.executable, "-m", "hlin", "investigate"] + ([src] if src else [])
            words += ["--profile", args.profile, "--workspace", folder]
            words += ["--access-log"] + clients.logs_behind(args.access_log) if args.access_log else []
            words += ["--ssl-log", args.ssl_log] if args.ssl_log else []
            words += ["--conn-log", args.conn_log] if args.conn_log else []
            words += ["--canary", args.canary] if args.canary else []
            return words

        def blocked(src):
            return any(action["src"] == src and action["kind"] == "block" and action["state"] in gate.OPEN
                       and "client" not in action for action in the_gate.actions())

        looking = agent.Investigations(settings, task, str(Path(args.profile).resolve().parent / "agent"),
                                       the_gate.audit_file, blocked=blocked)
        say("the agent, on %s, looks into each address that raises a finding which starts no action%s"
            % (settings["model"], ", and over the logs every %d minutes in which requests came"
               % (settings["patrol_seconds"] // 60) if settings["patrol_seconds"] else ""))
    held = None

    checking = None
    if the_gate and "agent" in the_gate.profile and args.access_log:
        home = Path(args.profile).resolve().parent
        checking = modules.Modules(str(home / "modules"), the_gate.profile["agent"]["shell"], str(home / "agent"),
                                   skip=the_gate.is_protected)
        say("modules in %s are run on what each address sends: %s"
            % (checking.folder, ", ".join(module.name for module in modules.installed(checking.folder)[0])
               or "none so far"))

    # A service manager stops a service with SIGTERM. The round in hand is
    # finished first, so that an action taken in it is printed and its alert
    # handed over, and then the alerts still waiting go out. Stopped in the
    # middle, an action could be in force with nobody told.
    stopping = []
    signal.signal(signal.SIGTERM, lambda signum, frame: stopping.append(signum))

    # What the dashboard shows of the agent and the modules. The modules' files are looked at every few seconds.
    past = dashboard.Noted(the_gate.audit_file) if board and looking else None
    playbook = dict(gate.PLAYBOOK, **the_gate.profile["playbook"]) if the_gate else {}
    installed, installed_at = None, 0.0

    problem = None
    alert_problem = None
    proof = nginx.Proof(the_gate.profile["nginx"]["map_file"]) if the_gate and "nginx" in the_gate.profile else None
    firewall_proof = nftables.Proof() if the_gate and "nftables" in the_gate.profile and args.conn_log else None
    unread_told = 0
    unread_requests = 0
    unread_tell_at = 0
    try:
        while not stopping:
            watch_round(watcher, the_gate, say, notes.add if notes else None, findings_from,
                        looking.want if looking else None, checking)
            if looking:
                looking.saw(watcher.judged)
                for src, noted, printed in looking.step():
                    told = agent_said(src, noted, printed)
                    say(told)
                    # What it asked for is alerted like any action, and so is a module it
                    # left. That it found nothing is not.
                    if notes and (not noted or noted["asks"] or noted.get("modules") or noted["status"] != "done"):
                        notes.add(told[:1500])
                if looking.held != held:
                    held = looking.held
                    if held:
                        say("hlin: " + held)
                        if notes:
                            notes.add(held)
            # A watcher that cannot read its log finds nothing and looks the
            # same as a quiet day, so it says so: at once, then once an hour.
            unread = watcher.skipped.count + watcher.skipped_connections.count
            if unread > unread_told and time.time() >= unread_tell_at:
                if watcher.skipped.count > unread_requests:
                    said = ("%d line(s) of %s could not be read as requests. Its access_log has to use the "
                            "hlin format from 'hlin nginx-files'. The latest: %.200r"
                            % (watcher.skipped.count - unread_requests, args.access_log, watcher.skipped.latest))
                else:
                    said = ("%d line(s) of %s could not be read as connections. The sensor has to write its "
                            "logs as JSON, as the image in sensor/ does. The latest: %.200r"
                            % (unread - unread_told, args.conn_log, watcher.skipped_connections.latest))
                say("hlin: " + said)
                if notes:
                    notes.add(said)
                unread_told = unread
                unread_requests = watcher.skipped.count
                unread_tell_at = time.time() + 3600
            # An action that nginx was handed and does not carry out is the
            # other failure that looks like a quiet day.
            missing = [("nginx ", found) for found in (proof.look(watcher.judged, the_gate.carried_out)
                                                       if proof else ())]
            missing += [("nftables: ", found) for found in (
                firewall_proof.look(watcher.connections, the_gate.carried_out) if firewall_proof else ())]
            for who, (src, kind, shown, said) in missing:
                the_gate.note("not-carried-out", src=src, kind=kind, why=who + shown)
                say("hlin: " + said)
                if notes:
                    notes.add(said)
            if the_gate and the_gate.problem != problem:
                problem = the_gate.problem
                say("hlin: %s" % (problem or "the actions are handed over again"))
                if notes:
                    notes.add(problem or "the actions are handed over again")
            if notes and notes.problem != alert_problem:
                alert_problem = notes.problem
                say("hlin: %s" % (alert_problem or "alerts are going out again"))
            if board:
                failing = sorted(list(proof.failing.values() if proof else [])
                                 + list(firewall_proof.failing.values() if firewall_proof else []))
                about_agent = None
                if past:
                    past.read()
                    about_agent = dict(looking.state(), model=the_gate.profile["agent"]["model"],
                                       tasks=list(past.tasks)[::-1])
                    if checking and time.time() - installed_at >= MODULES_LISTED_SECONDS:
                        installed_at = time.time()
                        installed = [{"name": module.name, "summary": module.summary, "not_run": why,
                                      "named": len(past.named[modules.signal(module.name)]),
                                      "row": playbook.get(modules.signal(module.name), "none")}
                                     for module, why in checking.listed()]
                board.publish(dashboard.view(watcher.sessions, the_gate.actions() if the_gate else [],
                                             mode, problem or (failing[0] if failing else None), time.time(),
                                             about_agent, installed))
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        watcher.close()
        if looking:
            looking.close()
        if board:
            board.close()
        if notes:
            notes.close()


def agent_said(src, noted, printed):
    """What the watcher passes on of a task of the agent's that has ended."""
    about = src or "the logs"
    if not noted:
        return "the agent's look into %s did not finish: %s" % (about, (printed.strip().splitlines() or ["it printed nothing"])[-1])
    lines = ["the agent looked into %s: %s" % (about, printed.strip().splitlines()[-1] if printed.strip() else noted["status"])]
    # Its requests and what the gate did about each, as the task printed them.
    keep = False
    for line in printed.splitlines():
        keep = line.startswith(("the agent asks for", "the agent left the module")) or (
            keep and line.startswith("    "))
        if keep:
            lines.append("    " + line)
    if noted.get("reply"):
        lines += ["    " + line for line in noted["reply"].splitlines()]
    return "\n".join(lines)


def take_modules(args, the_gate, workspace, asks, since, until, say):
    """Try each module the agent left, and install those that pass. Returns [[name, "taken" or "refused"]].

    A module is tried on the site's logs up to the end of the stretch the
    agent was given, as far back as modules.TRIED_SECONDS where logrotate's
    files and "log_bytes" hold that much. It has to name somebody the agent
    asked an action for, and nobody else whom neither the rules nor an
    action found at fault (modules.refusal). The agent saw the last part of
    those logs only and could change its copy, so they are copied afresh.
    """
    files = workspace.listed("modules", ".py")
    if not files:
        return []
    home = Path(args.profile).resolve().parent
    settings = the_gate.profile["agent"]
    asked = {address for _, address, _ in asks}
    left = []
    os.makedirs(home / "agent", mode=0o700, exist_ok=True)
    fresh = tempfile.mkdtemp(prefix="logs-", dir=str(home / "agent"))
    try:
        back = min(since, until - modules.TRIED_SECONDS)
        made, _ = agent.copy_logs(fresh, agent.logs_back(args.access_log, back, settings["log_bytes"]),
                                  args.ssl_log, args.conn_log, back, until, settings["log_bytes"])

        def copied(name):
            return [os.path.join(fresh, name)] if name in made else None

        sessions = Sessions(canary.load(Path(args.canary).read_text()) if args.canary else None)
        sessions.feed(logged(copied("access.log"), events.parse_request),
                      logged(copied("ssl.log"), events.parse_handshake),
                      logged(copied("conn.log"), events.parse_connection))
        at_fault = {src for src, session in sessions.by_src.items()
                    if any(finding.confidence == "high" for finding in session.findings.values())}
        at_fault |= {action["src"] for action in the_gate.actions() if action["state"] in gate.OPEN}
        acted, lifted = the_gate.acted_on(back)
        # A person who lifted an action has said the address was not at fault, whatever found it so.
        at_fault = (at_fault | acted) - lifted
        others = len({src for src, session in sessions.by_src.items() if session.requests} - asked - at_fault)
        first = None
        if "access.log" in made:
            with open(os.path.join(fresh, "access.log"), errors="replace") as lines:
                first = events.parse_request(lines.readline())
        tried = "tried on the site's logs from %s UTC on: " % clock(first.start if first else back)[:16]
        for number, file in enumerate(files):
            name, about = file[:-3], ""
            try:
                if number >= modules.MODULES_A_TASK:
                    raise ValueError("a task can leave %d modules" % modules.MODULES_A_TASK)
                text = workspace.read(file, modules.MODULE_BYTES, folder="modules")
                if text is None:
                    raise ValueError("it is no regular file of %d bytes or fewer" % modules.MODULE_BYTES)
                module = modules.check(name, text)
                about = ": " + module.summary
                if not asked:
                    raise ValueError("the agent asked for no action, so it named nobody for the module to find")
                with open(os.path.join(fresh, "access.log"), errors="replace") as lines:
                    outcome = modules.run(settings["shell"], str(home / "agent"), module.text, lines)
                refused = modules.refusal(outcome, asked, at_fault, others, lifted)
                if refused:
                    raise ValueError(tried + refused)
                modules.install(str(home / "modules"), module)
            except (ValueError, OSError) as error:
                status, why = "refused", str(error)
            else:
                status = "taken"
                why = ("%sit names %s and none of the %d other addresses there. It is run on what every address "
                       "sends from now on" % (tried, ", ".join(sorted(src for src, _, _ in outcome.flagged)), others))
            the_gate.note("module", name=events.printable(name)[:80], status=status, why=why, summary=about[2:],
                          folder=workspace.path)
            say("the agent left the module %s%s\n    %s: %s"
                % (events.printable(name)[:80], about, "taken" if status == "taken" else "not taken", why))
            left.append([events.printable(name)[:80], status])
    finally:
        shutil.rmtree(fresh, ignore_errors=True)
    return left


TOOLS = ("python3", "awk", "jq", "zcat")
ABOUT_HLIN = ("`hlin incident ADDRESS --access-log access.log` prints everything one address did, in order, and "
              "`hlin report --access-log access.log` what the fixed rules find.")


def agent_settings(args):
    profile = gate.load_profile(args.profile)
    if "agent" not in profile:
        raise ValueError('%s has no "agent" section, which says which model to ask and how to confine its commands'
                         % args.profile)
    return profile["agent"]


def task_folder(args, home, name):
    """A new folder for a task of the agent's: the one named, or one in agent/ beside the profile."""
    folder = Path(args.workspace) if args.workspace else home / "agent" / (
        datetime.fromtimestamp(time.time(), timezone.utc).strftime("%Y%m%dT%H%M%SZ") + name)
    # A folder of its own, so that nothing of an earlier task is taken for this one's.
    folder.mkdir(parents=True, mode=0o700)
    return folder


def lay_out(args, the_gate, home, folder, files):
    """Put beside the copied logs what every task is given: the rules' findings, and the operator's file if there is one.

    Returns the agent's workspace, its shell, what the sandbox has, the
    sentence that tells the agent so, and whether the operator has a file.
    """
    def copied(name):
        return [str(folder / name)] if name in files else None

    found = io.StringIO()
    with contextlib.redirect_stdout(found):
        cmd_report(argparse.Namespace(access_log=copied("access.log"), ssl_log=copied("ssl.log"),
                                      conn_log=copied("conn.log"), canary=args.canary, counts=False))
    current = [describe(action) for action in the_gate.actions() if action["state"] in gate.OPEN]
    there_are = ["%s: %s" % (module.name, module.summary) for module in modules.installed(str(home / "modules"))[0]]
    # The logs have single addresses, and a search of them for a name that ends in /64 finds nothing.
    grouped = ("An IPv6 client is counted and acted on by its /64, and named so here, as in 2001:db8:1:2::/64. "
               "The logs hold the single addresses it sent from. `hlin incident` takes the name and prints what "
               "all of them did.\n\n" if "::/64" in found.getvalue() else "")
    (folder / "findings.txt").write_text(
        "What Hlín's fixed rules find in these logs:\n\n%s%s\nActions open now:\n%s\n\n"
        "Modules, which are run on what every address sends:\n%s\n"
        % (grouped, found.getvalue(), "\n".join("  " + line for line in current) or "  none",
           "\n".join("  " + line for line in there_are) or "  none"))
    # What the operator wrote about the site, if anything. It is read anew for every task.
    about = agent.site_notes(home)
    if about:
        (folder / agent.SITE).write_bytes(about)

    workspace = agent.Workspace(str(folder))
    shell = agent.Shell(the_gate.profile["agent"]["shell"], workspace.path)
    ended, there = shell.run("for tool in %s hlin; do command -v $tool > /dev/null 2>&1 && echo $tool; done; "
                             "test -r access.log -o -r conn.log" % " ".join(TOOLS), 30)
    if ended != 0:
        raise ValueError('the "shell" command in the profile\'s "agent" section does not run a command in %s: %s'
                         % (folder, there.strip()[:300] or ended))
    there = there.split()
    has = [tool for tool in TOOLS if tool in there]
    tools = "The usual Unix tools are there" + (", and with them %s." % ", ".join(has) if has else ".")
    if "hlin" in there:
        tools += " " + ABOUT_HLIN
    return workspace, shell, there, tools, bool(about)


def ended(result):
    """How a task of the agent's ended and what it took, as the start of a sentence."""
    cost = ", $%.2f" % result.usd if result.usd is not None else ""
    ends = {"done": "the agent finished", "max_turns": "stopped at the most turns a task may take",
            "max_seconds": "stopped at the most time a task may take",
            "max_usd": "stopped at the most a task may cost",
            "max_context": "stopped when its context would have passed what the model reads",
            "error": "stopped: " + result.problem}
    return "%s after %d turns, %s tokens in and %s out%s, %d seconds" % (
        ends[result.status], result.turns, format(result.prompt_tokens, ","),
        format(result.completion_tokens, ","), cost, result.seconds)


def cmd_investigate(args):
    settings = agent_settings(args)
    if not args.access_log and not args.conn_log:
        raise ValueError("give --access-log, --conn-log or both")
    src = events.named(args.address) if args.address else None
    until = moment(args.until) if args.until else time.time()
    since = moment(args.since) if args.since else until - settings["window_seconds"]

    home = Path(args.profile).resolve().parent
    folder = task_folder(args, home, "-" + src.replace(":", "_") if src else "")
    files, cut = agent.copy_logs(str(folder), args.access_log, args.ssl_log, args.conn_log, since, until,
                                 settings["log_bytes"])
    the_gate = open_gate(args.profile)
    (folder / agent.ASKS).write_text("")
    workspace, shell, there, tools, about = lay_out(args, the_gate, home, folder, files)
    # A module needs Python in the sandbox, and requests to look at.
    writes = "python3" in there and "access.log" in files
    if writes:
        shutil.copyfile(run_module.__file__, folder / "run-module.py")
        (folder / "modules").mkdir()
    system = agent.prompt(settings, files, tools,
                          "from %s to %s UTC" % (clock(since)[:16], clock(until)[:16]), cut,
                          modules.OTHERS_NEEDED if writes else 0, about, modules.TRIED_SECONDS // 86400)
    if src:
        task = ("Look into %s. Decide whether it is attacking the site or preparing to, and ask for an action "
                "if it is. What Hlín's rules found about it, if anything, is in findings.txt." % src)
    else:
        task = ("Look over these logs for an attack on the site, or reconnaissance for one, that Hlín's rules "
                "did not act on. Ask for an action against each address you find attacking. If you find none, "
                "say so.")

    def say(text):
        print(text, flush=True)

    def on_ask(kind, address, why):
        finding = Finding((agent.SIGNALS if src else agent.PATROL_SIGNALS)[kind], "high",
                          "the agent asked for a %s: %s" % (kind, why), time.time(), 1,
                          ["after looking into %s" % src if src else "after looking over the logs"])
        action = the_gate.consider(address, finding)
        say("the agent asks for a %s of %s: %s" % (kind, address, why))
        if action:
            say("    " + describe(action))
        elif the_gate.left_alone:
            say("    no action: " + the_gate.left_alone)
        else:
            say("    no new action: one at least as strong is open for the address")

    say("investigating %s with %s, in %s" % (src or "the logs", settings["model"], folder))
    result = agent.investigate(settings, workspace, system, task, agent.Model(settings), shell, on_ask, say)
    left = []
    if writes:
        try:
            left = take_modules(args, the_gate, workspace, result.asks, since, until, say)
        except (ValueError, OSError) as error:  # the task and what it cost are noted whatever becomes of its modules
            say("the modules the agent left were not tried: %s" % error)
    workspace.close()
    note_task(the_gate, src or "the logs", settings, result, folder, asks=result.asks, modules=left)
    if result.reply:
        say("\n" + result.reply + "\n")
    say("%s; it asked for %s" % (ended(result), ", ".join("a %s of %s" % (kind, address)
                                                           for kind, address, _ in result.asks) or "no action"))
    if result.status != "done":
        sys.exit(1)


def note_task(the_gate, about, settings, result, folder, **more):
    """Put a task of the agent's into the audit log, where the watcher counts the tasks of the hour and their cost."""
    the_gate.note("investigation", about=about, model=settings["model"], status=result.status,
                  problem=result.problem, turns=result.turns, prompt_tokens=result.prompt_tokens,
                  cached_tokens=result.cached_tokens, completion_tokens=result.completion_tokens, usd=result.usd,
                  seconds=round(result.seconds, 1), reply=result.reply[:4000], folder=str(folder), **more)


def cmd_survey(args):
    settings = agent_settings(args)
    until = moment(args.until) if args.until else time.time()
    since = until - agent.SURVEY_SECONDS
    home = Path(args.profile).resolve().parent
    folder = task_folder(args, home, "-site")
    files, cut = agent.copy_logs(str(folder), agent.logs_back(args.access_log, since, settings["log_bytes"]), None,
                                 None, since, until, settings["log_bytes"], events.parse_logged)
    first = last = ""
    with open(folder / "access.log", errors="replace") as lines:
        for last in lines:
            first = first or last
    if not first:
        shutil.rmtree(str(folder))
        raise ValueError("there is no request of the %d days before %s UTC in %s, so nothing to describe yet"
                         % (agent.SURVEY_SECONDS // 86400, clock(until)[:16], " or ".join(args.access_log)))
    # How the log reads: hlin's format, the combined one, or the second followed by the first.
    described = agent.FILES["access.log"] if first.lstrip().startswith("{") else (
        agent.MIXED if last.lstrip().startswith("{") else agent.COMBINED)
    the_gate = open_gate(args.profile)
    workspace, shell, there, tools, about = lay_out(args, the_gate, home, folder, files)
    system = agent.survey_prompt(settings, described, tools, "from %s to %s UTC" % (
        clock(events.parse_logged(first).start)[:16], clock(until)[:16]), cut, about)

    def say(text):
        print(text, flush=True)

    say("surveying the site with %s, in %s" % (settings["model"], folder))
    result = agent.investigate(settings, workspace, system,
                               "Describe this site from its log, as a draft of site.txt for its operator to correct.",
                               agent.Model(settings), shell, None, say)
    text = workspace.read(agent.SITE_DRAFT, agent.TRANSCRIPT_BYTES)
    workspace.close()
    # The model's words, which may repeat an attacker's: made safe to print, and no longer than the file may be.
    draft = agent.clean(text or "").strip().encode("utf-8")[:agent.SITE_BYTES].decode("utf-8", "ignore")
    note_task(the_gate, "the site", settings, result, folder, asks=[], modules=[], draft=len(draft))
    if result.reply:
        say("\n" + result.reply + "\n")
    say(ended(result))
    if not draft:
        sys.exit("hlin: the agent left no %s" % agent.SITE_DRAFT)
    path = home / agent.SITE_DRAFT
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(draft + "\n")
    say("\nIts draft is in %s, and below. Nothing reads that file. Correct it, answer its questions in the text, "
        "and save what you agree with as %s, which the agent is given in every task.\n\n%s"
        % (path, home / agent.SITE, draft))
    if result.status != "done":
        sys.exit(1)


def cmd_modules(args):
    profile = gate.load_profile(args.profile)
    home = Path(args.profile).resolve().parent
    folder = home / "modules"
    if args.try_file:
        if "agent" not in profile:
            raise ValueError('%s has no "agent" section, whose "shell" is the sandbox a module runs in' % args.profile)
        if not args.access_log:
            raise ValueError("give --access-log, the log to try the module on")
        path = Path(args.try_file)
        with open(path, errors="replace") as handle:
            text = handle.read(modules.MODULE_BYTES + 1)
        try:
            module = modules.check(path.name[:-3] if path.name.endswith(".py") else path.name, text)
        except ValueError as error:
            raise ValueError("%s cannot be used as a module: %s" % (path, error))

        def lines():
            for log in args.access_log:
                with events.open_log(log) as handle:
                    yield from handle

        outcome = modules.run(profile["agent"]["shell"], str(home / "agent"), module.text, lines())
        print("%s: %s" % (module.name, module.summary))
        for src, why, at in outcome.flagged:
            print("  %s  at %s UTC  %s" % (src, clock(at), why or "it gave no reason"))
        for error in outcome.errors:
            print("  it failed on an address's requests: %s" % error)
        if outcome.problem:
            sys.exit("hlin: the module did not finish: %s" % outcome.problem)
        print("it was asked about %d addresses, %d times in all, and names %d"
              % (outcome.addresses, outcome.calls, len(outcome.flagged)))
        return

    found, left_out = modules.installed(str(folder))
    # Whom each module has named so far, from the audit log.
    has_named = collections.defaultdict(set)
    try:
        with open(home / "audit.log", errors="replace") as handle:
            for line in handle:
                if '"' + modules.PREFIX not in line:
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if entry.get("event") == "finding" and modules.is_signal(entry.get("signal")):
                    has_named[entry["signal"]].add(entry.get("src"))
    except OSError:
        pass
    playbook = dict(gate.PLAYBOOK, **profile["playbook"])
    for module in found:
        row = playbook.get(modules.signal(module.name), "none")
        print("%s  %s" % (module.name, module.summary))
        print("    has named %d addresses; %s" % (
            len(has_named[modules.signal(module.name)]),
            "the playbook has no action for %s, so each is reported" % modules.signal(module.name) if row == "none"
            else "the playbook answers %s with a %s" % (modules.signal(module.name), row)))
    for file, why in left_out:
        print("%s is not run: %s" % (file, why))
    if not found and not left_out:
        print("no modules in %s" % folder)
    else:
        print("Each is a file in %s. Removing the file removes the module." % folder)


def cmd_actions(args):
    the_gate = open_gate(args.profile)
    the_gate.sync()
    shown = [a for a in the_gate.actions() if args.all or a["state"] in gate.OPEN]
    for action in shown:
        when = "until %s UTC" % clock(action["expires"]) if action["state"] in gate.OPEN \
            else "ended %s UTC" % clock(action["ended"])
        print("%4d  %-5s  %-15s  %-8s  %s  %s" % (
            action["id"], action["kind"], action["src"], action["state"], when, action["signal"]))
        if "client" in action:
            print("      a TLS client, seen from %s; %d addresses excepted" % (
                ", ".join(action["seen_from"]), len(action["except"])))
    if not shown:
        print("no actions in the last day" if args.all else "no open actions")
    if the_gate.problem:
        sys.exit("hlin: %s" % the_gate.problem)


def cmd_undo(args):
    if (args.id is None) != args.all:
        raise ValueError("give the number of one action, or --all for every open one")
    the_gate = open_gate(args.profile)
    if args.all:
        lifted = the_gate.undo_all()
        for action in lifted:
            print("action %d undone: %s %s" % (action["id"], action["kind"], action["src"]))
        if not lifted:
            print("no open actions")
        elif the_gate.profile["actions"] == "on":
            print("Actions are still on, so the next finding starts a new one. "
                  "'hlin setup --actions shadow' turns them off.")
        if the_gate.problem:
            sys.exit("hlin: %s" % the_gate.problem)
        return
    action = the_gate.undo(args.id)
    if action is None:
        sys.exit("hlin: no open action has the id %d" % args.id)
    # undo() returns the action as it now is, so its state no longer says whether it was in force.
    print("action %d undone: %s %s" % (action["id"], action["kind"], action["src"]))
    if the_gate.problem:
        sys.exit("hlin: %s" % the_gate.problem)


def main():
    parser = argparse.ArgumentParser(prog="hlin", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)

    first = sub.add_parser("setup", help="put hlin in place on this machine, as root, and say what is left to do; "
                                         "run it again after each step")
    first.add_argument("--protect", nargs="+", default=[], metavar="NETWORK",
                       help="add these addresses or networks to the protected list, which no action reaches")
    first.add_argument("--actions", choices=("shadow", "on"),
                       help="shadow records what would be done; on does it (a new profile starts in shadow)")
    first.add_argument("--firewall", action="store_true",
                       help="also carry out blocks in the machine's firewall, with nftables")
    first.add_argument("--conn-log", metavar="FILE",
                       help="Zeek's conn.log from the sensor, for the port-sweep check; kept on later runs, "
                            "and '' drops it")
    first.add_argument("--ssl-log", metavar="FILE",
                       help="Zeek's ssl.log from the sensor, for the handshake check; kept on later runs, "
                            "and '' drops it")
    first.add_argument("--agent-api", metavar="URL",
                       help="give hlin an agent: the address of an OpenAI-compatible chat API, a provider's or "
                            "your own; kept on later runs, like the three below")
    first.add_argument("--agent-model", metavar="NAME", help="the model the agent runs on")
    first.add_argument("--agent-key-file", metavar="FILE", help="a file with the API's key, if it wants one")
    first.add_argument("--agent-prices", nargs=3, type=float, metavar=("IN", "CACHED", "OUT"),
                       help="the model's prices in dollars for a million tokens, which the spending limits need")
    first.add_argument("--agent-context", type=int, metavar="TOKENS",
                       help="how many tokens the model reads, for a model server of your own, which may give no "
                            "error when a conversation outgrows that")
    first.add_argument("--nginx-dir", default=nginx.USUAL_FOLDER,
                       help="folder for the files nginx reads (default %s)" % nginx.USUAL_FOLDER)
    first.add_argument("--state-dir", default=setup.STATE_FOLDER,
                       help="folder for the profile, the actions and the audit log (default %s)" % setup.STATE_FOLDER)
    first.add_argument("--conf-d", default=setup.CONF_D,
                       help="folder nginx reads inside its http block (default %s)" % setup.CONF_D)
    first.add_argument("--unit-file", default=setup.UNIT_FILE,
                       help="the systemd unit to write (default %s)" % setup.UNIT_FILE)
    first.set_defaults(func=lambda args: setup.run(args))

    make = sub.add_parser("canary", help="make canary routes and the nginx configuration that serves them")
    make.add_argument("--access-log", required=True, nargs="+",
                      help="one or more of the proxy's access logs, to learn the site's real paths from; "
                           "logs that logrotate has compressed are read too")
    make.add_argument("--secret-file", required=True, help="this deployment's secret; created if it does not exist")
    make.add_argument("--out", required=True, help="folder to write the script and configuration to")
    make.add_argument("--served-from", default=nginx.USUAL_FOLDER,
                      help="where the proxy sees that folder (default %s)" % nginx.USUAL_FOLDER)
    make.add_argument("--count", type=int, default=6)
    make.add_argument("--leave-out", nargs="+", default=[], metavar="PATH",
                      help="paths or folders of the site that the script must not name and no route may be "
                           "modelled on, such as /admin; the script is public")
    make.set_defaults(func=cmd_canary)

    files = sub.add_parser("nginx-files", help="write the files nginx includes, and print the lines that include them")
    files.add_argument("--dir", required=True, help="folder to write them to, usually %s" % nginx.USUAL_FOLDER)
    files.add_argument("--served-from", default=nginx.USUAL_FOLDER,
                       help="where the proxy sees that folder (default %s)" % nginx.USUAL_FOLDER)
    files.set_defaults(func=cmd_nginx_files)

    report = sub.add_parser("report", help="read logs and list the addresses that look like an agent-driven attack")
    report.add_argument("--access-log", nargs="+",
                        help="one or more access logs, oldest first; logs that logrotate has compressed are read too")
    report.add_argument("--ssl-log", nargs="+",
                        help="Zeek's ssl.log from the sensor, for the handshake check, with the files Zeek has rotated")
    report.add_argument("--conn-log", nargs="+",
                        help="Zeek's conn.log from the sensor, for the port-sweep check, with the files Zeek has rotated")
    report.add_argument("--canary", help="canary.json from the canary command, for the canary check")
    report.add_argument("--counts", action="store_true",
                        help="print the numbers only: how many addresses raised what and what the playbook "
                             "would have done, with no address, path or User-Agent, so that it can be passed on")
    report.set_defaults(func=cmd_report)

    one = sub.add_parser("incident", help="show everything one address did, or one TLS client, in order")
    one.add_argument("address", help="an address, which for IPv6 stands for its /64, or a TLS client by the name hlin "
                                     "gives it, such as client-4c53af1c")
    one.add_argument("--access-log", nargs="+",
                     help="one or more access logs, oldest first; logs that logrotate has compressed are read too")
    one.add_argument("--ssl-log", nargs="+",
                     help="Zeek's ssl.log from the sensor, for the handshake check, with the files Zeek has rotated")
    one.add_argument("--conn-log", nargs="+",
                     help="Zeek's conn.log from the sensor, for the address's connections to any port")
    one.add_argument("--canary", help="canary.json from the canary command, for the canary check")
    one.add_argument("--profile", help="the profile, to show what hlin did about the address")
    one.add_argument("--since", metavar="'YYYY-MM-DD HH:MM'",
                     help="leave out what came before this time, in UTC; seconds may be given")
    one.add_argument("--until", metavar="'YYYY-MM-DD HH:MM'", help="leave out what came after this time")
    one.set_defaults(func=cmd_incident)

    live = sub.add_parser("watch", help="follow the logs and print each finding when it first appears")
    live.add_argument("--access-log", help="nginx's access log in the hlin format")
    live.add_argument("--ssl-log", help="Zeek's ssl.log from the sensor, for the handshake check")
    live.add_argument("--conn-log", help="Zeek's conn.log from the sensor, for the port-sweep check; "
                                         "on a machine with no website it can be the only log")
    live.add_argument("--canary", help="canary.json from the canary command, for the canary check")
    live.add_argument("--from-start", action="store_true", help="read the logs from their beginning, not only what is new")
    live.add_argument("--profile", help="the profile that says whether and how to act on findings; "
                                        "without it, findings are only reported")
    live.add_argument("--dashboard", metavar="[ADDRESS:]PORT",
                      help="serve the dashboard here, on 127.0.0.1 unless an address is given")
    live.set_defaults(func=cmd_watch)

    look = sub.add_parser("investigate", help="have the agent look into an address, or into the logs as a whole, "
                                               "and ask the gate for an action")
    look.add_argument("address", nargs="?", help="the address to look into, which for IPv6 stands for its /64; "
                                                  "without one, the agent looks over the logs for an attack the "
                                                  "rules did not act on")
    look.add_argument("--profile", required=True, help='the profile; its "agent" section names the model and the sandbox')
    look.add_argument("--access-log", nargs="+", help="nginx access log(s) in the hlin format")
    look.add_argument("--ssl-log", nargs="+", help="Zeek ssl.log file(s) from the sensor")
    look.add_argument("--conn-log", nargs="+", help="Zeek conn.log file(s) from the sensor")
    look.add_argument("--canary", help="canary.json from the canary command, for the canary check")
    look.add_argument("--since", metavar="'YYYY-MM-DD HH:MM'",
                      help="where the agent's copy of the logs begins, in UTC (default: an hour before --until)")
    look.add_argument("--until", metavar="'YYYY-MM-DD HH:MM'", help="where it ends (default: now)")
    look.add_argument("--workspace", metavar="FOLDER",
                      help="the folder the agent works in, which must not exist yet (default: a new one in agent/ "
                           "beside the profile)")
    look.set_defaults(func=cmd_investigate)

    survey = sub.add_parser("survey", help="have the agent read the last week of the site's log and draft "
                                           "site.txt, the file that tells it about the site")
    survey.add_argument("--profile", required=True, help='the profile; its "agent" section names the model and the sandbox')
    survey.add_argument("--access-log", nargs="+", required=True,
                        help="access log(s), in the hlin format or the combined one that nginx and Apache write "
                             "unless told otherwise; what logrotate put away beside them in the last week is read too")
    survey.add_argument("--canary", help="canary.json from the canary command, for the canary check")
    survey.add_argument("--until", metavar="'YYYY-MM-DD HH:MM'", help="where the week ends, in UTC (default: now)")
    survey.add_argument("--workspace", metavar="FOLDER",
                        help="the folder the agent works in, which must not exist yet (default: a new one in agent/ "
                             "beside the profile)")
    survey.set_defaults(func=cmd_survey)

    checks = sub.add_parser("modules", help="list the modules the watcher runs, or try one on a log")
    checks.add_argument("--profile", required=True, help='the profile; the modules are in modules/ beside it')
    checks.add_argument("--try", dest="try_file", metavar="FILE",
                        help="run this module over --access-log in the sandbox and print the addresses it names; "
                             "nothing is installed")
    checks.add_argument("--access-log", nargs="+", help="nginx access log(s) in the hlin format, for --try")
    checks.set_defaults(func=cmd_modules)

    listing = sub.add_parser("actions", help="list the actions that are open")
    listing.add_argument("--profile", required=True)
    listing.add_argument("--all", action="store_true", help="also list actions that ended in the last day")
    listing.set_defaults(func=cmd_actions)

    undo = sub.add_parser("undo", help="lift an action, or every open one")
    undo.add_argument("id", type=int, nargs="?",
                      help="the action's number, as the watch and actions commands print it")
    undo.add_argument("--all", action="store_true", help="lift every open action in one step")
    undo.add_argument("--profile", required=True)
    undo.set_defaults(func=cmd_undo)

    args = parser.parse_args()
    try:
        args.func(args)
    except (OSError, ValueError) as error:
        sys.exit("hlin: %s" % error)


if __name__ == "__main__":
    main()
