"""The TLS client behind a request: what stays the same when the address changes.

A block names an address. An attacker who rents a rotating proxy has another
address for each connection, so the block never meets them again. What the
proxy cannot change is the handshake, which passes through it untouched: the
list of ciphers the attacker's tool offers. nginx has that list for every
request as $ssl_ciphers, and conf/http.conf writes it to the access log.

In the range, up to 2026-12-19, the attacker's side made 1,559 handshakes
with four lists between them, and the shoppers' Chrome made 912 with a fifth.
curl and Python share a list, because both leave the choice to OpenSSL, and
so do the tools written in Go.

A list is not a person. Every program built on the same TLS library offers
it, a site's own integrations among them. So a client is refused only on
evidence that it is changing address, never where many addresses have used
it without raising anything, and the addresses that did use it before go on
being served.

Chrome, Edge and Safari put a random value into their list for each
connection. Such a list cannot be matched, and conf/http.conf leaves it out
of the log. A browser of that kind can therefore not be refused this way, and
neither can an attacker who drives one.
"""
import hashlib
import ipaddress
import json
import os
import re

from . import events

# What nginx writes for a cipher: OpenSSL's name, or 0x and four hex digits
# for one it does not know. Nothing else goes into nginx's configuration.
LIST = re.compile(r"[A-Za-z0-9_-]+(:[A-Za-z0-9_-]+)*")
RANDOM_VALUE = re.compile(r"(^|:)0x[0-9a-f]a[0-9a-f]a(:|$)")
LONGEST = 3000      # nginx reads a configuration word of up to 4096 bytes

# An address that used the client this long before it is refused, was
# answered, and raised nothing, is taken for a regular and stays served.
REGULAR_SECONDS = 1800
# With more regulars than this the client is one the site's visitors use, and
# it is not refused at all.
COMMON = 100
# The most clients whose regulars are collected, so that a flood of made-up
# lists cannot fill the memory of whoever reads the log.
CLIENTS = 1000


def usable(ciphers):
    """Whether a list of ciphers can stand for a client: nginx logged one, it holds
    no random value, and it is short and plain enough to go into nginx's configuration."""
    return bool(ciphers) and len(ciphers) <= LONGEST and LIST.fullmatch(ciphers) is not None \
        and RANDOM_VALUE.search(ciphers) is None


def label(ciphers):
    """A short name for a client, for the places that name an address."""
    return "client-" + hashlib.sha256(ciphers.encode()).hexdigest()[:8]


class TooYoung(Exception):
    """The log does not go back far enough to say who a client's regulars are."""


def _first_time(path):
    """The time of the first request in a log, or None if it has none."""
    try:
        with open(path, "rb") as handle:
            for line in handle:
                try:
                    return float(json.loads(line)["ts"])
                except (ValueError, KeyError, TypeError):
                    continue
    except OSError:
        pass
    return None


def regulars(log_paths, now, flagged=(), reading=None):
    """Each client's regulars: the addresses that used it before now - REGULAR_SECONDS, leaving out `flagged`.

    Returns a dict from a list of ciphers to a set of addresses. A client
    that nobody used before then is not in it. A client with more than COMMON
    regulars has COMMON + 1 of them here, and that is all anyone needs to know.

    A request answered 403 counts for nothing. That is what a refused client
    gets, and an attacker who kept trying from forty addresses while refused
    would otherwise come back later with forty regulars.

    Read from the access logs given, oldest first. The log has to go back
    that far, or nobody can say who the regulars are, and TooYoung is raised.
    Learning that takes the log's first line. Everything else takes the whole
    log, and `reading` is called with `now` before that starts.
    """
    before = now - REGULAR_SECONDS
    starts = [first for first in map(_first_time, log_paths) if first is not None]
    if not starts or min(starts) > before:
        raise TooYoung()
    if reading:
        reading(now)
    flagged = set(flagged)
    field = b'"ciphers":"'
    found = {}
    for path in log_paths:
        try:
            handle = open(path, "rb")
        except OSError:
            continue
        with handle:
            for line in handle:
                # Most lines are a browser's and have no list. They are passed over unread.
                at = line.find(field) + len(field)
                if at < len(field) or line[at:at + 1] == b'"':
                    continue
                try:
                    entry = json.loads(line)
                    seen, src = float(entry["ts"]), events.actor(str(ipaddress.ip_address(entry["src"])))
                except (ValueError, KeyError, TypeError):
                    continue
                ciphers = entry.get("ciphers")
                if seen >= before or src in flagged or str(entry.get("status")) == "403" \
                        or not isinstance(ciphers, str) or not usable(ciphers):
                    continue
                if ciphers not in found:
                    if len(found) >= CLIENTS:
                        continue
                    found[ciphers] = set()
                if len(found[ciphers]) <= COMMON:
                    found[ciphers].add(src)
    return found


def logs_behind(access_log):
    """The log the watcher follows and the one logrotate put away before it, oldest first."""
    earlier = str(access_log) + ".1"
    return ([earlier] if os.path.exists(earlier) else []) + [str(access_log)]


def clients_map(actions):
    """The text of clients.map: one line for each client refused."""
    lines = ["# Written by hlin. Changes made here are overwritten.\n"]
    for ciphers in sorted({action["client"] for action in actions}):
        if usable(ciphers):
            lines.append('"~^%s$" block;\n' % ciphers)
    return "".join(lines)


def exempt_map(protected, actions):
    """The text of exempt.map: the addresses no refusal of a client reaches. They are
    the protected list and the regulars of each client refused."""
    networks = {str(ipaddress.ip_network(network)) for network in protected}
    for action in actions:
        networks |= {str(ipaddress.ip_network(address)) for address in action.get("except", ())}
    lines = ["# Written by hlin. Changes made here are overwritten.\n"]
    lines += ["%s 1;\n" % network for network in sorted(networks)]
    return "".join(lines)
