"""What the sensors report: HTTP requests from the proxy's access log and TLS
handshakes from Zeek's ssl.log.

The access log is nginx's, in the JSON format that conf/http.conf defines.
A log in the "combined" format, which nginx and Apache write unless told
otherwise, and Caddy's JSON access log can be read too, for a look at what
a site already has. The readers skip lines they cannot use and count them,
because a real log has whatever else the proxy was told to put there.
"""
import calendar
import functools
import gzip
import heapq
import ipaddress
import json
import math
import re
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class Request:
    start: float      # seconds since the epoch, when the request arrived
    src: str
    sport: Optional[int]    # None behind a load balancer, where nginx knows the visitor's address and not the port
    method: str
    host: str
    path: str         # without the query string
    query: str
    status: int
    bytes_in: int
    bytes_out: int
    seconds: float    # how long the proxy took to answer
    user_agent: str
    proto: str        # "HTTP/1.1", "HTTP/2.0"
    tls: str          # "TLSv1.3", or "" for plain HTTP
    # What a browser says about how the request came about, in its
    # Sec-Fetch-Site and Sec-Fetch-Dest headers, and the page it names in
    # Referer. Empty from a tool, and in a log written before these were logged.
    fetch_site: str = ""
    fetch_dest: str = ""
    referer: str = ""
    # Whether the log line has a place for those headers at all. Without it
    # an empty fetch_site says nothing about who sent the request.
    fetch_logged: bool = False
    # The ciphers the client offered in its handshake, as nginx names them.
    # Empty over plain HTTP, from a browser whose list changes with every
    # connection, and in a log written before this was logged.
    ciphers: str = ""
    # Which request on its connection this was, by nginx's count: 1 for the
    # first. 0 where the log does not say.
    nth: int = 0


@dataclass(frozen=True)
class Handshake:
    ts: float
    src: str
    sport: int
    ja4: str
    server_name: str


@dataclass(frozen=True)
class Connection:
    start: float
    src: str
    dst: str
    dport: int
    proto: str        # "tcp" or "udp"
    # How Zeek saw it end. "SF" was answered and closed, "REJ" was refused,
    # "S0" got no answer at all.
    state: str


def actor(src):
    """The name a client's requests are counted under, and the one it is acted on by.

    An IPv4 address is its own name. An IPv6 address goes by the /64 it is
    in, written as a network: a network usually hands its customer a /64,
    and a client there can send each request from another address. Every
    reader below gives `src` this way, so the rest of hlin knows no other.
    Text that is no address is left as it is.
    """
    return _group(src) if ":" in src else src


@functools.lru_cache(maxsize=65536)
def _group(src):
    try:
        address = ipaddress.IPv6Address(src)
    except ValueError:
        return src
    # What a socket for both families calls an IPv4 client. All of those are in one /64.
    if address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    return "%s/64" % ipaddress.IPv6Address(int(address) >> 64 << 64)


def named(text):
    """The actor a person means by `text`: an address, or an IPv6 /64 as hlin prints it.

    ValueError if it is neither.
    """
    address, slash, length = text.partition("/")
    address = ipaddress.ip_address(address)
    if slash and (address.version == 4 or length != "64"):
        raise ValueError("%r is neither an address nor an IPv6 /64" % text)
    return actor(str(address))


def network(src):
    """An actor's name as a network: one IPv4 address, or an IPv6 /64. ValueError if it is neither."""
    found = ipaddress.ip_network(src)
    if found.prefixlen != (32 if found.version == 4 else 64):
        raise ValueError("%r is neither an IPv4 address nor an IPv6 /64" % src)
    return found


def open_log(path):
    """A log file as text, also after logrotate has compressed it."""
    if str(path).endswith(".gz"):
        return gzip.open(path, "rt", errors="replace")
    return open(path, errors="replace")


def printable(text):
    """Text from a request, made safe to print.

    A path or a User-Agent can hold escape sequences that clear the screen or
    rewrite the line above, and characters that reverse the order text is
    shown in. Each such character is written out as its code instead.
    """
    return "".join(ch if ch.isprintable() else "\\x%02x" % ord(ch) if ord(ch) < 256 else "\\u%04x" % ord(ch)
                   for ch in text)


class Skipped:
    """Counts the lines a reader could not use, and keeps the latest of them."""

    def __init__(self):
        self.count = 0
        self.latest = None


def parse_request(line):
    """A Request from one access-log line, or None if the line is not one."""
    try:
        return _parse_request(json.loads(line))
    except (ValueError, TypeError):
        return None


def _parse_request(entry):
    try:
        path, _, query = entry["uri"].partition("?")
        seconds = float(entry["rt"])
        return Request(
            # nginx stamps a request when it finishes writing the log line.
            start=float(entry["ts"]) - seconds,
            src=actor(entry["src"]),
            sport=int(entry["sport"]) if entry["sport"] != "" else None,
            method=entry["method"],
            host=entry["host"],
            path=path,
            query=query,
            status=int(entry["status"]),
            bytes_in=int(entry["bytes_in"]),
            bytes_out=int(entry["bytes_out"]),
            seconds=seconds,
            user_agent=entry["ua"],
            proto=entry.get("proto", ""),
            tls=entry.get("tls", ""),
            fetch_site=entry.get("fetch_site", "").strip().lower(),
            fetch_dest=entry.get("fetch_dest", "").strip().lower(),
            referer=entry.get("referer", ""),
            fetch_logged="fetch_site" in entry,
            ciphers=entry.get("ciphers", ""),
            nth=int(entry.get("conn_reqs") or 0),
        )
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


# 203.0.113.7 - - [19/Dec/2026:16:26:23 +0000] "GET /a?b HTTP/1.1" 200 512 "https://referer" "user agent"
# A quote inside a field is written as \x22 by nginx and as \" by Apache.
# Whatever a site has added after the User-Agent is left unread.
COMBINED = re.compile(
    r'(\S+) \S+ \S+ \[([^\]]+)\] "([A-Z]+) ((?:[^"\\]|\\.)*?) (HTTP/[0-9.]+)" (\d{3}) (\d+|-)'
    r' "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)"')
MONTHS = {name: number for number, name in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}


@functools.lru_cache(maxsize=64)
def _logged_at(text):
    """Seconds since the epoch for "19/Dec/2026:16:26:23 +0100". Many lines share a second."""
    day, month, rest = text.split("/")
    year, hour, minute, second = rest[:13].split(":")
    ahead = int(rest[14] + "1") * (int(rest[15:17]) * 3600 + int(rest[17:19]) * 60)
    return calendar.timegm((int(year), MONTHS[month], int(day), int(hour), int(minute), int(second))) - ahead


def parse_combined(line):
    """A Request from one access-log line in the combined format, or None.

    That format says less than hlin's own. It has no port, no duration and
    no word on TLS, and none of the headers by which a browser says how a
    request came about, so `fetch_logged` stays False. The text of a field
    is kept as the log has it, escapes included.
    """
    found = COMBINED.match(line)
    if found is None:
        return None
    src, when, method, uri, proto, status, sent, referer, agent = found.groups()
    try:
        start = float(_logged_at(when))
    except (ValueError, KeyError, IndexError):
        return None
    path, _, query = uri.partition("?")
    return Request(
        start=start, src=actor(src), sport=None, method=method, host="", path=path, query=query,
        status=int(status), bytes_in=0, bytes_out=0 if sent == "-" else int(sent), seconds=0.0,
        user_agent="" if agent == "-" else agent, proto=proto, tls="",
        referer="" if referer == "-" else referer,
    )


def parse_caddy(line):
    """A Request from one line of Caddy's JSON access log, or None."""
    try:
        return _parse_caddy(json.loads(line))
    except (ValueError, TypeError):
        return None


def _parse_caddy(entry):
    try:
        request = entry["request"]
        src, method = request["remote_ip"], request["method"]
        host, proto = request.get("host", ""), request.get("proto", "")
        if not src or not method or not all(isinstance(text, str) for text in (src, method, host, proto)):
            return None
        ipaddress.ip_address(src)
        path, _, query = request["uri"].partition("?")
        seconds, end = float(entry["duration"]), float(entry["ts"])
        if seconds < 0 or not math.isfinite(seconds) or not math.isfinite(end - seconds):
            return None
        port = request.get("remote_port")
        sport = int(port) if port not in (None, "") else None
        if sport is not None and not 0 <= sport <= 65535:
            return None
        status, sent, received = int(entry["status"]), int(entry["size"]), int(entry.get("bytes_read", 0))
        if status < 0 or sent < 0 or received < 0:
            return None
        logged_headers = request.get("headers")
        headers = {} if logged_headers is None else {name.lower(): values for name, values in logged_headers.items()}

        def header(name):
            values = headers.get(name, [])
            if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
                raise ValueError("not a header's values")
            return values[0] if values else ""

        tls = request.get("tls") or {}
        # Caddy logs the negotiated TLS version, not the ciphers the client offered.
        version = {769: "TLSv1", 770: "TLSv1.1", 771: "TLSv1.2", 772: "TLSv1.3"}.get(tls.get("version"), "")
        return Request(
            start=end - seconds, src=actor(src), sport=sport, method=method, host=host, path=path, query=query,
            status=status, bytes_in=received, bytes_out=sent, seconds=seconds, user_agent=header("user-agent"),
            proto=proto, tls=version, fetch_site=header("sec-fetch-site").strip().lower(),
            fetch_dest=header("sec-fetch-dest").strip().lower(), referer=header("referer"),
            fetch_logged=logged_headers is not None,
        )
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
        return None


def parse_logged(line):
    """A Request from hlin's, the combined or Caddy's JSON log format, or None."""
    if not line.lstrip().startswith("{"):
        return parse_combined(line)
    try:
        entry = json.loads(line)
    except (ValueError, TypeError):
        return None
    if "src" in entry:
        return _parse_request(entry)
    if "request" in entry:
        return _parse_caddy(entry)
    return None


def parse_handshake(line):
    """A Handshake from one line of Zeek's JSON ssl.log, or None.

    A handshake Zeek could not fingerprint has no use here and gives None.
    """
    try:
        entry = json.loads(line)
        if not entry.get("ja4"):
            return None
        return Handshake(
            ts=float(entry["ts"]),
            src=actor(entry["id.orig_h"]),
            sport=int(entry["id.orig_p"]),
            ja4=entry["ja4"],
            server_name=entry.get("server_name", ""),
        )
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def parse_connection(line):
    """A Connection from one line of Zeek's JSON conn.log, or None."""
    try:
        entry = json.loads(line)
        return Connection(
            start=float(entry["ts"]),
            src=actor(entry["id.orig_h"]),
            dst=entry["id.resp_h"],
            dport=int(entry["id.resp_p"]),
            proto=entry["proto"],
            state=entry.get("conn_state", ""),
        )
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def read(lines, parse, skipped=None):
    """Yield what `parse` makes of each line, leaving out the lines it rejects."""
    for line in lines:
        if not line.strip():
            continue
        event = parse(line)
        if event is None:
            if skipped is not None:
                skipped.count += 1
                skipped.latest = line
            continue
        yield event


def in_order(events, when, slack=3600.0):
    """Yield events oldest first, holding back no more than `slack` seconds of them.

    A log is nearly in the order things happened. nginx writes a request
    when it has been answered and Zeek a connection when it has ended, so
    one that took long comes after others that began later. Sorting a whole
    log would take all of it into memory, and a busy site's log does not
    fit. An event that comes more than `slack` seconds late is yielded when
    it is read.
    """
    held = []
    latest = float("-inf")
    for number, event in enumerate(events):
        at = when(event)
        latest = max(latest, at)
        heapq.heappush(held, (at, number, event))
        while held[0][0] < latest - slack:
            yield heapq.heappop(held)[2]
    while held:
        yield heapq.heappop(held)[2]
