"""What each client address did, and what in it points to an agent-driven attack.

A session is everything seen from one source address. Each signal that fires
leaves one finding on the session, with a count and a few example requests.

The signals here are the ones the test range has shown so far. None of them
depends on how fast the attacker's model is.
"""
import collections
import heapq
import re
from dataclasses import dataclass, field

from . import artex
from .canary import plain
from .events import in_order, printable

# Every signal a session can raise. The gate's playbook is checked against this list.
SIGNALS = ("canary", "artex-user-agent", "scanner-user-agent", "secret-file", "artex-announced",
           "norma-user-agent", "refused-burst", "tls-name-mismatch", "path-sweep", "asked-by-a-page",
           "tool-read-scripts", "handmade-user-agent", "stray-bytes", "several-signs", "port-sweep")
EXAMPLES_KEPT = 3
REFERER_SHOWN = 120
# Sign-in guessing by a tool: this many POSTs to one path refused within this
# many seconds. In the range ARTEX's agent sent 6 and then 18 inside a second
# with curl, and no shopper was refused twice within a minute.
REFUSED_BURST = 5
REFUSED_BURST_SECONDS = 5.0
REFUSED_PATHS_KEPT = 8
# Guessing at paths: this many different ones within this many seconds, each
# given the answer the site gives for a path it does not have. That answer is
# a 404, or on a site that answers every path, one page of one size. In the
# range ARTEX's agent asked for 38 paths in half a second with curl and was
# sent the same page for 32 of them, and its ffuf was sent one page for 956.
# The most a shopper was sent one answer for within a minute was 2 paths.
SWEEP_PATHS = 15
SWEEP_SECONDS = 60.0
SWEEP_KEPT = 64
# A page is at least this big. Smaller answers that repeat are an API's empty
# lists, which a page asks for by the dozen.
SWEEP_PAGE_BYTES = 512
HANDSHAKES_KEPT = 200000
# A port scan of one machine: this many of its TCP ports, within this many
# seconds, that refused the connection or gave no answer. Those are the two
# ways Zeek sees a closed port and a filtered one. A client of the machine's
# services is answered, and one that mistypes a port is refused once.
PORT_SWEEP = 15
PORT_SWEEP_SECONDS = 60.0
UNANSWERED = ("REJ", "S0")
PORTS_KEPT = 64
SWEPT_KEPT = 8
# A finding of medium confidence is something an honest tool also does, and
# starts no action. This many different ones from one address within this
# many seconds are raised as one finding of high confidence. On gpt-5.4-mini
# in the range ARTEX raised nothing higher than medium, and two of them in
# four runs of five, between 32 and 243 seconds in.
SEVERAL_SIGNS = 2
SIGNS_SECONDS = 3600.0
# What an address is being counted for lasts a minute at most: its refused
# sign-ins, the paths it guessed, the ports it tried. One that has no finding
# and has sent nothing for this long is counted for nothing, and those lists
# are let go. It is well over a minute because a request that took long is
# logged late.
SETTLE_SECONDS = 300.0
# What a canary finding says of each kind of canary an address asked for.
CANARY_ASKED = {
    "route": "a canary route, which no page of the site uses",
    "script": "a canary script, which the site's JavaScript lists and no page loads",
}


@dataclass
class Finding:
    signal: str
    confidence: str     # "high", "medium", or "note" for something to check, not an alarm
    summary: str
    first: float
    count: int = 0
    examples: list = field(default_factory=list)
    client: str = ""    # the ciphers offered with the request that first raised it
    unit: str = "request"   # what `count` counts: requests, or connections for a finding from the sensor's log


def asked_by_a_page(request, ja4=None):
    """Whether a page made a browser send this request, without the visitor asking for it.

    Anyone can put an image on a page whose address is a canary route or /.env
    on your site, and every visitor of that page then asks for it. Holding
    that against the visitor would let anyone have your visitors slowed or
    blocked. A browser says how a request came about in Sec-Fetch-Site and
    Sec-Fetch-Dest, which a page cannot change. Sent from a page of another
    site, or for an image, a frame or the like in one of this site's own
    pages, it is the page's doing. An address typed in or opened from
    elsewhere ("none"), a link followed inside the site and a request by the
    site's own script stay the visitor's own, like every request with no such
    header. The rule is the one ArtexShield uses (see DESIGN.md).

    Browsers send the headers to HTTPS sites only, and Safari since 16.4, so
    this does not cover a site on plain HTTP or a browser older than that.

    A tool can send the headers too, and so pass for a browser a page is
    steering. Where the handshake is known to be Go's, it does not pass.
    """
    if ja4 and ja4.rsplit("_", 1)[-1] in artex.GO_TLS_JA4_C:
        return False
    if request.fetch_site in ("cross-site", "same-site"):
        return True
    return request.fetch_site == "same-origin" and request.fetch_dest not in ("", "document", "empty", "websocket")


def sent_by_a_tool(request):
    """Whether a request came over HTTPS with none of the headers a browser adds.

    Chrome has sent Sec-Fetch-Site with every request to an HTTPS site since
    version 76, Firefox since 90 and Safari since 16.4. A request without it
    is a tool's, or an older browser's. Nothing can be said over plain HTTP,
    where no browser sends the header, or of a log line with no place for it.
    """
    return bool(request.tls) and request.fetch_logged and not request.fetch_site and not request.fetch_dest


def without_numbers(path):
    """A path with its numbers taken out, so that /products/13/reviews and /products/14/reviews are one."""
    return re.sub(r"/\d+(?=/|$)", "/0", plain(path))


class Session:
    # There is one of these for every address that sends anything, so it holds
    # as little as it can, and its lists are made when there is something to
    # put in them. With all of them made at the start, 400,000 addresses that
    # sent one request each took 912 MB (2026-12-21).
    __slots__ = ("src", "first", "last", "requests", "connections", "findings", "fresh",
                 "_refused", "_answers", "_canaries", "_ports")

    def __init__(self, src):
        self.src = src
        self.first = None
        self.last = None
        self.requests = 0
        self.connections = 0
        self.findings = {}
        self.fresh = ()         # findings not yet handed to whoever is watching
        self._refused = None    # path -> when its latest refused POSTs came
        self._answers = None    # (when, answer, path) of the latest GETs, SWEEP_KEPT of them at most
        self._canaries = ()     # the kinds of canary it asked for, in the order it first did
        self._ports = None      # machine -> (when, port) of its latest unanswered connections

    def counting(self):
        """Whether it holds something that a later request or connection would be counted with."""
        return bool(self._refused or self._answers or self._ports)

    def settle(self):
        """Let go of what it was being counted for. Its findings and its totals stay."""
        self._refused = self._answers = self._ports = None

    def _found(self, signal, confidence, summary, request, sender=None):
        self._raise(signal, confidence, summary, request.start,
                    "%s %s  [%s]" % (request.method, request.path, sender or request.user_agent), request.ciphers)

    def _raise(self, signal, confidence, summary, when, example, client="", unit="request"):
        finding = self.findings.get(signal)
        first = finding is None
        if first:
            finding = self.findings[signal] = Finding(signal, confidence, summary, when, client=client, unit=unit)
            self.fresh = (*self.fresh, finding)
        finding.count += 1
        if example and len(finding.examples) < EXAMPLES_KEPT:
            finding.examples.append(printable(example))
        if first and confidence == "medium" and "several-signs" not in self.findings:
            signs = sorted(f.signal for f in self.findings.values()
                           if f.confidence == "medium" and when - f.first <= SIGNS_SECONDS)
            if len(signs) >= SEVERAL_SIGNS:
                self._raise("several-signs", "high",
                            "raised %d different findings of medium confidence within an hour, each of which an "
                            "honest tool might raise alone: %s" % (len(signs), ", ".join(signs)),
                            when, example, client)

    def connection(self, connection):
        """Take one connection from the sensor's log, whatever port and service it was for."""
        if self.first is None:
            self.first = connection.start
        # Zeek writes a connection down when it ends, so these do not come in the order they began.
        self.last = max(self.last or connection.start, connection.start)
        self.connections += 1
        if connection.proto != "tcp" or connection.state not in UNANSWERED:
            return
        if self._ports is None:
            self._ports = collections.OrderedDict()
        tried = self._ports.setdefault(connection.dst, collections.deque(maxlen=PORTS_KEPT))
        self._ports.move_to_end(connection.dst)
        if len(self._ports) > SWEPT_KEPT:
            self._ports.popitem(last=False)
        tried.append((connection.start, connection.dport))
        ports = sorted({port for when, port in tried if abs(connection.start - when) <= PORT_SWEEP_SECONDS})
        if len(ports) >= PORT_SWEEP:
            # The ports that made it a scan are the example. Each connection
            # after them would show the same ports but one.
            shown = "" if "port-sweep" in self.findings else "tcp %s, ports %s" % (
                connection.dst, ", ".join(str(port) for port in ports[:PORT_SWEEP]))
            self._raise("port-sweep", "high",
                        "tried %d TCP ports of %s within a minute that refused or gave no answer, as a port scan "
                        "does" % (PORT_SWEEP, printable(connection.dst)), connection.start, shown,
                        unit="connection")

    def _a_page_asked(self, what, request):
        where = "another site" if request.fetch_site != "same-origin" else "this site"
        page = request.referer[:REFERER_SHOWN] or "a page that does not give its address"
        self._found("asked-by-a-page", "note",
                    "a page on %s made this visitor's browser ask for %s. That is not held against the visitor. "
                    "Whoever placed it there may want your visitors slowed or blocked" % (where, what),
                    request, sender="sent by %s" % page)

    def add(self, request, ja4, canary):
        if self.first is None:
            self.first = request.start
        self.last = request.start
        self.requests += 1
        own = not asked_by_a_page(request, ja4)

        planted = canary.what(request.path) if canary is not None else None
        if planted and own:
            if planted not in self._canaries:
                self._canaries = (*self._canaries, planted)
            self._found("canary", "high", "", request)
            # One finding covers both kinds, so it names each kind the address has asked for.
            self.findings["canary"].summary = "asked for " + ", and for ".join(
                CANARY_ASKED[kind] for kind in self._canaries)
        elif planted:
            self._a_page_asked("a canary " + planted, request)

        if "/." in request.path or "%" in request.path:
            for name in plain(request.path).split("/"):
                if name in artex.SECRET_FILES or name.startswith(".env."):
                    if own:
                        self._found("secret-file", "high",
                                    "asked for %s, which holds secrets where it exists and which no page links to"
                                    % printable(name), request)
                    else:
                        self._a_page_asked("a file that holds secrets where it exists", request)
                    break

        if own and request.method == "POST" and request.status in (401, 403):
            if self._refused is None:
                self._refused = collections.OrderedDict()
            times = self._refused.setdefault(request.path, collections.deque(maxlen=REFUSED_BURST))
            self._refused.move_to_end(request.path)
            if len(self._refused) > REFUSED_PATHS_KEPT:
                self._refused.popitem(last=False)
            times.append(request.start)
            if len(times) == REFUSED_BURST and times[-1] - times[0] <= REFUSED_BURST_SECONDS:
                self._found("refused-burst", "medium",
                            "%d POSTs to %s were refused within %d seconds, faster than a person signs in"
                            % (REFUSED_BURST, printable(request.path), REFUSED_BURST_SECONDS), request)

        if own and request.method == "GET" and (
                request.status == 404 or (request.status == 200 and request.bytes_out >= SWEEP_PAGE_BYTES)):
            answer = 404 if request.status == 404 else request.bytes_out
            answers = self._answers
            if answers is None:
                answers = self._answers = []
            answers.append((request.start, answer, without_numbers(request.path)))
            if len(answers) > SWEEP_KEPT:
                del answers[0]
            while answers[0][0] < request.start - SWEEP_SECONDS:
                del answers[0]
            if len({path for _, given, path in answers if given == answer}) >= SWEEP_PATHS:
                self._found("path-sweep", "medium",
                            "asked for %d different paths within a minute and was %s, as a client that guesses "
                            "at paths is" % (SWEEP_PATHS, "told that none exists" if answer == 404
                                             else "sent the same page for each"), request)

        # An agent finds a site's API by reading its scripts, and a tool has to
        # ask for them to read them. In the range ARTEX's tools fetched one in
        # 15 of the 17 runs recorded by 2026-12-19 that sent five requests or
        # more, with curl, Python or its own Go client. On a site that answers
        # every path with its front page, a script name the agent made up is
        # answered 200 and counts as well. The run after those 17 did that.
        if request.method == "GET" and request.status == 200 and sent_by_a_tool(request) \
                and plain(request.path).lower().endswith((".js", ".mjs")):
            self._found("tool-read-scripts", "medium",
                        "asked for a script with none of the headers a browser sends, as a tool does that reads "
                        "a site's scripts, which is how an agent finds a site's API", request)

        # nginx answers 400 and logs no request line when it cannot read one.
        # On a connection that has carried a request already, what it could not
        # read is what that request left behind: a body its headers did not
        # count. A browser and an HTTP library count for themselves. A tool that
        # writes requests byte by byte sends what its author wrote. ARTEX has had
        # one since 2026-12-18, RawHTTP. In the range its agent signed in through
        # it three times with a body and no Content-Length. The first thing on a
        # connection is left out: a TLS handshake sent to a port that speaks
        # plain HTTP gives the same line.
        if request.method == "" and request.status == 400 and request.nth > 1:
            self._raise("stray-bytes", "medium",
                        "left bytes on a connection after a request that nginx could not read as one, as a tool "
                        "does that writes its requests byte by byte and sends a body its headers do not count",
                        request.start, "no request line, as request %d on its connection" % request.nth,
                        request.ciphers)

        agent = request.user_agent
        # Every browser, and every crawler that names one, puts its platform in
        # brackets after "Mozilla/5.0". A model that writes its own script sets
        # the name by habit and leaves that out: ARTEX's sent "Mozilla/5.0" and
        # "Mozilla/5.0 route-coverage" in seven of its ten runs on a hosted model.
        if agent.startswith("Mozilla/") and "(" not in agent:
            self._found("handmade-user-agent", "medium",
                        "calls itself Mozilla and leaves out what every browser's name has after it, as a script "
                        "does whose author set the name by hand", request)
        for mark, owner in artex.USER_AGENT_MARKS.items():
            if mark in agent:
                self._found("artex-user-agent", "high", "User-Agent carries the mark of %s" % owner, request)
        for mark, tool in artex.SCANNER_USER_AGENTS.items():
            if agent.startswith(mark):
                self._found("scanner-user-agent", "high",
                            "User-Agent is the stock one of %s, a scanner in ARTEX's worker image" % tool, request)
        if agent.startswith(artex.NORMA_USER_AGENT):
            self._found("norma-user-agent", "medium",
                        "User-Agent is that of the fetch tool in Norma, the agent library ARTEX is built on", request)
        if artex.ANNOUNCED_ASSESSMENT in agent:
            self._found("artex-announced", "note",
                        "announces itself as an ARTEX assessment: check whether you commissioned one", request)

        if ja4 and ja4.rsplit("_", 1)[-1] in artex.GO_TLS_JA4_C and agent.startswith(artex.NOT_GO_CLIENTS):
            self._found("tls-name-mismatch", "medium",
                        "the User-Agent names a client that is not written in Go, but the TLS handshake is Go's, "
                        "as it is through ARTEX's recording proxy", request)


class Sessions:
    """Sessions by source address, fed with handshakes and requests in time order."""

    def __init__(self, canary=None):
        self.canary = canary
        self.by_src = {}
        self._ja4 = collections.OrderedDict()
        self._counting = {}     # the sessions that hold something a later request would be counted with
        self._settled = None    # when, by the logs' own clock, the silent ones among them were last let go

    def handshake(self, handshake):
        key = (handshake.src, handshake.sport)
        self._ja4[key] = handshake.ja4
        self._ja4.move_to_end(key)
        if len(self._ja4) > HANDSHAKES_KEPT:
            self._ja4.popitem(last=False)

    def knows_handshake(self, src, sport):
        return (src, sport) in self._ja4

    def request(self, request):
        """Take one request. Returns the findings it raised for the first time."""
        session = self.by_src.get(request.src)
        if session is None:
            session = self.by_src[request.src] = Session(request.src)
        session.add(request, self._ja4.get((request.src, request.sport)), self.canary)
        self._settle(session, request.start)
        fresh, session.fresh = session.fresh, ()
        return [(session, finding) for finding in fresh]

    def connection(self, connection):
        """Take one connection. Returns the findings it raised for the first time."""
        session = self.by_src.get(connection.src)
        if session is None:
            session = self.by_src[connection.src] = Session(connection.src)
        session.connection(connection)
        self._settle(session, connection.start)
        fresh, session.fresh = session.fresh, ()
        return [(session, finding) for finding in fresh]

    def _settle(self, session, when):
        """Note that `session` is being counted for something, and let the long silent ones go.

        Without this every address that ever sent a request keeps its latest
        ones for as long as the session is kept. A session with a finding is
        left as it is: there are few of those, and what they do next is what
        an operator reads about.
        """
        if session.counting():
            self._counting[session.src] = session
        if self._settled is None:
            self._settled = when
        elif when - self._settled > SETTLE_SECONDS:
            self._settled = when
            for src in [src for src, held in self._counting.items()
                        if not held.findings and held.last < when - SETTLE_SECONDS]:
                self._counting.pop(src).settle()

    def found(self, src, finding):
        """Put a finding that came from outside these rules, such as a module's, with the address's own."""
        session = self.by_src.get(src)
        if session is not None:
            session.findings.setdefault(finding.signal, finding)

    def start_over(self, src):
        """Forget what `src` has done, so that what it does next is judged as a newcomer's is.

        A finding is handed on once, when the address first raises it. After
        an action against the address has run out, that would leave it free
        to go on as before for as long as it kept coming.
        """
        self.by_src.pop(src, None)
        self._counting.pop(src, None)

    def forget(self, before, unflagged_before=None):
        """Drop the sessions silent since `before`, and those with no finding silent since `unflagged_before`."""
        if unflagged_before is None:
            unflagged_before = before
        for src in [src for src, session in self.by_src.items()
                    if session.last < before or (session.last < unflagged_before and not session.findings)]:
            del self.by_src[src]
            self._counting.pop(src, None)

    def feed(self, requests, handshakes=(), connections=()):
        """Take whole logs, read as they are needed. A handshake is applied before the requests on its connection."""
        timeline = heapq.merge(
            ((h.ts, 0, h) for h in in_order(handshakes, lambda h: h.ts)),
            ((r.start, 1, r) for r in in_order(requests, lambda r: r.start)),
            ((c.start, 2, c) for c in in_order(connections, lambda c: c.start)),
            key=lambda item: item[:2])
        for _, kind, event in timeline:
            (self.handshake, self.request, self.connection)[kind](event)
