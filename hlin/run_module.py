"""Runs one module over a log of requests. Hlín copies this file into the sandbox and runs it there.

    python3 -I run-module.py MODULE.py REQUESTS [--latest]

A module is a Python file with a function look(requests). It is given what
one address sent lately, oldest first: at most REQUESTS_SHOWN requests, none
of them more than WINDOW_SECONDS older than the newest. Each is a line of
the access log as a dict, without the address and its port. look() returns
a sentence that says what the address did, or None.

REQUESTS is an access log, one JSON object a line. Over a whole log a
module is asked about an address once for every STEP_SECONDS in which the
address sent something, which is how the watcher asks it, until it names
the address. With --latest it is asked once about each address, with the
address's latest requests.

What comes out is one JSON object a line:

    {"flag": the address, "why": what look() returned, "at": the "ts" of the last request it was shown}
    {"error": what went wrong in the module}
    {"done": true, "addresses": how many it was asked about, "calls": how often, "errors": how many failed}

What the module prints goes to the error output. This file imports nothing
of Hlín's and needs only Python 3.
"""
import json
import sys

REQUESTS_SHOWN = 200
WINDOW_SECONDS = 3600.0
STEP_SECONDS = 15.0
WHY_KEPT = 300
ERRORS_SHOWN = 3            # failures of look() after which the run ends
HIDDEN = ("src", "sport")   # a module judges what was sent, not who sent it


def load(path):
    """The module's look()."""
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    names = {"__name__": "module"}
    exec(compile(source, path, "exec"), names)
    look = names.get("look")
    if not callable(look):
        raise ValueError("the module defines no function look(requests)")
    return look


def by_address(lines):
    """address -> what it sent, oldest first: [(its "ts", the line as a dict)]. Lines that are no request are left out."""
    found = {}
    for line in lines:
        try:
            entry = json.loads(line)
            at = float(entry["ts"])
            src = entry["src"]
        except (ValueError, KeyError, TypeError):
            continue
        if isinstance(src, str) and at == at and abs(at) != float("inf"):
            found.setdefault(src, []).append((at, entry))
    for requests in found.values():
        requests.sort(key=lambda request: request[0])
    return found


def shown(requests, last):
    """What a module is given when the request at index `last` is the address's newest."""
    until = requests[last][0]
    first = max(0, last + 1 - REQUESTS_SHOWN)
    return [{name: value for name, value in entry.items() if name not in HIDDEN}
            for at, entry in requests[first:last + 1] if at > until - WINDOW_SECONDS]


def moments(requests, latest):
    """The indexes of the requests after which a module is asked about the address."""
    if latest:
        return [len(requests) - 1]
    ends = []
    for index, (at, _) in enumerate(requests):
        if ends and requests[ends[-1]][0] // STEP_SECONDS == at // STEP_SECONDS:
            ends[-1] = index
        else:
            ends.append(index)
    return ends


def run(look, found, latest, out):
    """Ask the module about each address and hand each result to `out` as a dict."""
    addresses = calls = errors = 0
    for src, requests in found.items():
        if errors >= ERRORS_SHOWN:
            break
        addresses += 1
        for last in moments(requests, latest):
            calls += 1
            try:
                why = look(shown(requests, last))
            except Exception as error:      # whatever a module raises is the module's fault, not the run's
                errors += 1
                out({"error": "%s: %s" % (type(error).__name__, str(error)[:WHY_KEPT])})
                break
            if why:
                out({"flag": src, "why": why[:WHY_KEPT] if isinstance(why, str) else "", "at": requests[last][0]})
                break
    out({"done": True, "addresses": addresses, "calls": calls, "errors": errors})


def main(argv):
    if len(argv) not in (3, 4) or (len(argv) == 4 and argv[3] != "--latest"):
        sys.exit("usage: python3 -I run-module.py MODULE.py REQUESTS [--latest]")
    results = sys.stdout
    sys.stdout = sys.stderr

    def out(entry):
        results.write(json.dumps(entry) + "\n")
        results.flush()

    try:
        look = load(argv[1])
    except Exception as error:
        out({"error": "the module could not be loaded: %s: %s" % (type(error).__name__, str(error)[:WHY_KEPT])})
        sys.exit(1)
    with open(argv[2], encoding="utf-8", errors="replace") as handle:
        found = by_address(handle)
    run(look, found, len(argv) == 4, out)


if __name__ == "__main__":
    main(sys.argv)
