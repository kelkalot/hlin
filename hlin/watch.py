"""Watch the logs as they are written and report each finding when it first appears."""
import collections
import time

from . import events
from .follow import Follower
from .sessions import Sessions

# Zeek writes a handshake to ssl.log a moment after it happens, so a request
# can reach the access log first. A request over TLS waits this long for its
# handshake before it is judged without one.
HOLD_SECONDS = 3.0
FORGET_AFTER_SECONDS = 24 * 3600


class Watcher:
    def __init__(self, access_log=None, ssl_log=None, canary=None, from_start=False, clock=time.time, conn_log=None):
        self.sessions = Sessions(canary)
        self.skipped = events.Skipped()
        self.skipped_connections = events.Skipped()
        self._access = Follower(access_log, from_start) if access_log else None
        self._ssl = Follower(ssl_log, from_start) if ssl_log else None
        self._conn = Follower(conn_log, from_start) if conn_log else None
        self._clock = clock
        self._waiting = collections.deque()    # (time read, request), in the order read
        self._last_forget = clock()
        self.judged = []                       # the requests the last step passed on
        self.connections = []                  # the connections the last step read

    def step(self):
        """Read what is new and return the findings it raised, as (session, finding) pairs."""
        now = self._clock()
        if self._ssl is not None:
            for handshake in events.read(self._ssl.lines(), events.parse_handshake):
                self.sessions.handshake(handshake)
        if self._access is not None:
            for request in events.read(self._access.lines(), events.parse_request, self.skipped):
                self._waiting.append((now, request))

        found = []
        self.judged = []
        self.connections = []
        if self._conn is not None:
            for connection in events.read(self._conn.lines(), events.parse_connection, self.skipped_connections):
                self.connections.append(connection)
                found += self.sessions.connection(connection)
        # Requests leave in the order they were read. One that is still
        # waiting for its handshake holds back those behind it.
        while self._waiting:
            read_at, request = self._waiting[0]
            waits = (self._ssl is not None and request.tls and request.sport is not None
                     and not self.sessions.knows_handshake(request.src, request.sport)
                     and now - read_at < HOLD_SECONDS)
            if waits:
                break
            self._waiting.popleft()
            self.judged.append(request)
            found += self.sessions.request(request)

        if now - self._last_forget > 3600:
            self.sessions.forget(now - FORGET_AFTER_SECONDS)
            self._last_forget = now
        return found

    def close(self):
        for log in (self._access, self._ssl, self._conn):
            if log is not None:
                log.close()
