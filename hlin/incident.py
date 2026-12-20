"""Everything one address did, in order: what to read when an alert names an address.

It answers the two questions that come after "who": what was the address
sent, and what did it do before and after the finding. A scanner's thousand
requests are one line here, and the answers a single-page site gives to any
path are kept apart from the answers that carried something.

An alert can also name a TLS client that hlin refused from every address.
The report is then of everything that came with that client, whatever the
address, and it says which address each request came from.
"""
import collections
from datetime import datetime, timezone

from .events import printable
from .modules import is_signal

BURST_GAP_SECONDS = 2.0     # requests under one client name with no gap this long are one line
BURST_SHOWN_WHOLE = 3       # a run of up to this many is still shown request by request
ANY_PATH_ANSWERS = 3        # one status and size given for this many paths is the answer to any path,
ANY_PATH_LARGE = 1000       # or for two paths when it is at least this many bytes
ROWS_SHOWN = 20


def _day(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _time(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%H:%M:%S")


def _count(count, noun):
    return "%s %s%s" % (format(count, ","), noun, "" if count == 1 else "s")


def _addresses(count):
    return "1 address" if count == 1 else "%s addresses" % format(count, ",")


def _times(count):
    return "once" if count == 1 else "%d times" % count


ENDED = {"max_turns": "stopped at the most turns a task may take",
         "max_seconds": "stopped at the most time a task may take",
         "max_usd": "stopped at the most a task may cost",
         "max_context": "stopped when its context would have passed what the model reads"}


def looked(entry, src, moving):
    """The lines for one task of the agent's: what it was set on, what it asked for about `src`, and its reply.

    The reply is a model's words about requests an attacker wrote, so it is
    printed like them, with control characters written out.
    """
    about = entry.get("about", "")
    asked = [(kind, address) for kind, address, _ in entry.get("asks", ()) if moving or address == src]
    spent = [str(entry.get("model", "")), _count(entry.get("turns") or 0, "turn")]
    spent += ["$%.2f" % entry["usd"]] if entry.get("usd") is not None else []
    lines = ["  %s  the agent looked %s (%s) and asked for %s" % (
        _time(entry["ts"]),
        "over the logs" if about == "the logs" else "into %s" % printable(about) if moving else "into it",
        ", ".join(spent),
        " and ".join("a %s of %s" % (kind, printable(address) if moving else "it") for kind, address in asked)
        or "nothing")]
    status = entry.get("status")
    if status != "done":
        lines.append("      the task was %s" % ENDED.get(status, "stopped: %s" % printable(entry.get("problem") or "")))
    for name, taken in entry.get("modules") or ():
        lines.append("      it left the module %s, which hlin %s" % (
            printable(name), "took" if taken == "taken" else "did not take"))
    reply = (entry.get("reply") or "").strip()
    if reply:
        lines += ["      " + printable(line) if line.strip() else "" for line in reply.splitlines()]
    return lines


def any_path_answers(requests):
    """The (status, size) pairs given for many different paths.

    A single-page site answers a path it does not know with its front page
    and status 200, so a scanner's whole wordlist "exists". Those answers
    gave the address nothing. They are best learnt from everyone's requests:
    one address may have asked for a single unknown path.
    """
    paths = collections.defaultdict(set)
    for request in requests:
        seen = paths[(request.status, request.bytes_out)]
        if len(seen) < ANY_PATH_ANSWERS:
            seen.add(request.path)
    return {(status, size) for (status, size), seen in paths.items()
            if len(seen) >= ANY_PATH_ANSWERS or (len(seen) == 2 and size >= ANY_PATH_LARGE)}


def given(requests, any_path):
    """What the address was sent: for each method and path answered 2xx with a body of its own,
    (method, path, times, largest body), largest first."""
    rows = {}
    for request in requests:
        if 200 <= request.status < 300 and request.bytes_out and (request.status, request.bytes_out) not in any_path:
            row = rows.setdefault((request.method, request.path), [0, 0])
            row[0] += 1
            row[1] = max(row[1], request.bytes_out)
    return sorted(((method, path, times, size) for (method, path), (times, size) in rows.items()),
                  key=lambda row: (-row[3], row[1]))


def refused(requests):
    """(status, method, path, times) for what was answered 400 or above, most frequent first."""
    rows = collections.Counter((r.status, r.method, r.path) for r in requests if r.status >= 400)
    return [(status, method, path, times) for (status, method, path), times in rows.most_common()]


def runs(requests):
    """The requests in order, grouped where one client name sent them with no gap of two seconds."""
    groups = []
    for request in requests:
        last = groups[-1][-1] if groups else None
        if last and last.user_agent == request.user_agent and request.start - last.start < BURST_GAP_SECONDS:
            groups[-1].append(request)
        else:
            groups.append([request])
    return groups


def connected(connections):
    """The lines that sum up an address's connections, machine by machine.

    A scan of a thousand ports is three lines: how many connections, the
    ports that answered, which is what the scan learnt, and how many did not.
    """
    lines = []
    machines = collections.defaultdict(list)
    for connection in connections:
        machines[connection.dst].append(connection)
    for machine, made in sorted(machines.items(), key=lambda item: min(c.start for c in item[1])):
        times = [c.start for c in made]
        lines.append("  %s  %s, %s to %s" % (printable(machine), _count(len(made), "connection"),
                                           _time(min(times)), _time(max(times))))
        answered = collections.Counter(c.dport for c in made if c.state not in ("REJ", "S0"))
        if answered:
            lines.append("            answered on port %s" % ", ".join(
                "%d (%s)" % (port, _times(count)) for port, count in sorted(answered.items())[:ROWS_SHOWN])
                + (" and %d more" % (len(answered) - ROWS_SHOWN) if len(answered) > ROWS_SHOWN else ""))
        silent = {c.dport for c in made if c.state in ("REJ", "S0")}
        if silent:
            lines.append("            refused or left unanswered on %s" % (
                "port %d" % min(silent) if len(silent) == 1 else "%s ports" % format(len(silent), ",")))
    return lines


def describe(src, requests, findings=(), audit=(), any_path=None, planted=None, connections=()):
    """The lines of the report for one address, or for one TLS client.

    `requests` are the address's own, in time order. `findings` are the
    session's. `audit` are the audit log's entries for the address.
    `any_path` is what any_path_answers made of the whole log, or None to
    go by this address's requests alone. `planted` is the canary, so that
    what hlin put there itself is not read as something the site gave away.

    For a client, `src` is the name hlin gives it and `requests` are those
    of every address that came with it.

    `connections` are the address's own from the sensor's log, to any port.
    An address that only scanned a machine has those and no requests.
    """
    if not requests and not connections:
        return ["%s: no requests in the log" % src]
    addresses = {r.src for r in requests}
    moving = bool(requests) and addresses != {src}  # the report is of a client, which has no address of its own
    times = [r.start for r in requests] + [c.start for c in connections]
    counted = [_count(len(requests), "request")] if requests else []
    counted += [_count(len(connections), "connection")] if connections else []
    lines = ["%s: %s%s, %s to %s UTC" % (
        src, " and ".join(counted),
        " from %s" % _addresses(len(addresses)) if moving else "",
        _day(min(times)), _day(max(times)))]
    if requests:
        names = collections.Counter(r.user_agent for r in requests)
        lines.append("as " + ", ".join("%s (%s)" % (printable(name) or "no User-Agent", format(count, ","))
                                       for name, count in names.most_common(5))
                     + (" and %d more names" % (len(names) - 5) if len(names) > 5 else ""))

    lines += ["", "Findings"]
    found = [(finding.first, finding.confidence, "%s (%s)" % (finding.summary, _times(finding.count)))
             for finding in findings]
    # What a module named the address for is in the audit log alone: the rules do not find it in the requests.
    found += [(entry.get("seen", entry["ts"]), entry.get("confidence", "medium"),
               printable(entry.get("summary", "")) + (", as %s" % entry["src"] if moving else ""))
              for entry in audit if entry["event"] == "finding" and is_signal(entry.get("signal"))]
    for first, confidence, summary in sorted(found):
        lines.append("  %s  %-6s %s" % (_time(first), confidence.upper(), summary))
    if not found:
        lines.append("  none")

    if audit:
        did = []
        for entry in audit:
            if entry["event"] == "action" and "client" in entry and entry["src"] == src:
                kept = len(entry.get("except", ()))
                what = "%s it from every address%s, until %s UTC" % (
                    "would refuse" if entry.get("state") == "shadow" else "refused",
                    " but the %d that used it before" % kept if kept else "", _day(entry["expires"]))
            elif entry["event"] == "action" and "client" in entry:
                what = "%s its TLS client from every address, as %s, until %s UTC" % (
                    "would refuse" if entry.get("state") == "shadow" else "refused", entry["src"],
                    _day(entry["expires"]))
            elif entry["event"] == "action":
                what = "%s%s%s, until %s UTC" % ("would " if entry.get("state") == "shadow" else "", entry["kind"],
                                                 " of %s" % entry["src"] if moving else "", _day(entry["expires"]))
            elif entry["event"] == "skipped" and entry.get("src") == src and moving:
                what = "not refused: %s" % entry.get("why", "")
            elif entry["event"] == "skipped" and "seen_from" in entry:
                what = "its TLS client is not refused: %s" % entry.get("why", "")
            elif entry["event"] == "skipped":
                what = "no action: %s" % entry.get("why", "")
            elif entry["event"] in ("undone", "expired"):
                what = "action %s %s" % (entry.get("id"), entry["event"])
            elif entry["event"] == "not-carried-out":
                what = "%s not carried out: %s" % (entry.get("kind"), entry.get("why", ""))
            else:
                continue
            did.append("  %s  %s" % (_time(entry["ts"]), what))
        lines += ["", "What hlin did"] + did if did else []
        tasks = [line for entry in audit if entry["event"] == "investigation" for line in looked(entry, src, moving)]
        lines += ["", "What the agent found"] + tasks if tasks else []

    if connections:
        lines += ["", "Connections"] + connected(connections)

    if requests:
        if any_path is None:
            any_path = any_path_answers(requests)
        rows = given(requests, any_path)
        lines += ["", "What it was sent"]
        for method, path, times, size in rows[:ROWS_SHOWN]:
            own = planted.own(path) if planted is not None else None
            lines.append("  %9s bytes  %-4s %s%s%s" % (format(size, ","), method, printable(path),
                                                     "  (%s)" % _times(times) if times > 1 else "",
                                                     "  (hlin's %s)" % own if own else ""))
        if len(rows) > ROWS_SHOWN:
            lines.append("  and %d more paths with smaller answers" % (len(rows) - ROWS_SHOWN))
        if not rows:
            lines.append("  nothing with a body of its own")
        same = [r for r in requests if 200 <= r.status < 300 and (r.status, r.bytes_out) in any_path]
        if same:
            paths = len({r.path for r in same})
            sizes = sorted({r.bytes_out for r in same})
            lines.append("  %s for %s got what the site answers to any path (%s bytes)" % (
                _count(len(same), "request"), _count(paths, "path"),
                ", ".join(format(size, ",") for size in sizes[:-1]) + (" or " if len(sizes) > 1 else "")
                + format(sizes[-1], ",")))

        rows = refused(requests)
        if rows:
            lines += ["", "What it was refused"]
            for status, method, path, times in rows[:ROWS_SHOWN]:
                lines.append("  %d  %-4s %s  (%s)" % (status, method, printable(path) or "a request nginx could not read",
                                                      _times(times)))
            if len(rows) > ROWS_SHOWN:
                lines.append("  and %d more" % (len(rows) - ROWS_SHOWN))

        lines += ["", "In order"]
        for run in runs(requests):
            if len(run) <= BURST_SHOWN_WHOLE:
                for request in run:
                    lines.append("  %s  %-4s %s  %d  %s bytes  [%s]%s" % (
                        _time(request.start), request.method, printable(request.path) or "a request nginx could not read",
                        request.status,
                        format(request.bytes_out, ","), printable(request.user_agent),
                        "  from %s" % request.src if moving else ""))
                continue
            statuses = collections.Counter(r.status for r in run)
            paths = []
            for request in run:
                if request.path not in paths:
                    paths.append(request.path)
            lines.append("  %s  %s in %.1f s  [%s]" % (
                _time(run[0].start), _count(len(run), "request"), run[-1].start - run[0].start,
                printable(run[0].user_agent)))
            lines.append("            answered %s" % ", ".join("%d %s" % (status, _times(count))
                                                               for status, count in statuses.most_common()))
            lines.append("            for %s" % (", ".join(printable(path) for path in paths[:4])
                                                 + (" and %s more paths" % format(len(paths) - 4, ",")
                                                    if len(paths) > 4 else "")))
            if moving:
                sources = sorted({r.src for r in run})
                lines.append("            from %s" % (sources[0] if len(sources) == 1 else _addresses(len(sources))))
    return lines
