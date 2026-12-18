"""Tell a person, through a webhook, what anti-artex did.

The message is the JSON that Slack's incoming webhooks take, {"text": ...},
which Mattermost and most chat relays accept too. Lines are gathered for a few
seconds and sent together, so an attack from a thousand addresses is a handful
of messages and not a thousand.

The lines carry paths and User-Agents the attacker chose. Slack reads <...> in
a message as a link or a mention of the whole channel, so those characters are
escaped the way Slack asks.
"""
import json
import socket
import threading
import urllib.error
import urllib.request

EVERY_SECONDS = 5.0
LINES_SHOWN = 20
TIMEOUT_SECONDS = 10


def escape(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def check(url):
    """Raise ValueError unless `url` is one a webhook can safely be sent to."""
    if url.startswith("https://"):
        return
    if url.startswith(("http://127.0.0.1", "http://localhost", "http://[::1]")):
        return      # a relay on this machine
    raise ValueError('the profile\'s alert webhook has to be an https:// address, '
                     'or http:// on this machine')


def post(url, payload):
    request = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as answer:
        answer.read()


class Alerts:
    def __init__(self, url, name=None, send=post):
        check(url)
        self._url = url
        self._name = name or socket.gethostname()
        self._send = send
        self._lines = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self.problem = None     # why the last message did not go out, if it did not

    def add(self, line):
        with self._lock:
            self._lines.append(line)

    def flush(self):
        """Send what has gathered, as one message. Lines that cannot be sent are dropped, not kept for later:
        the audit log has them, and an alert that arrives an hour late is noise."""
        with self._lock:
            lines, self._lines = self._lines, []
        if not lines:
            return
        shown = [escape(line) for line in lines[:LINES_SHOWN]]
        if len(lines) > LINES_SHOWN:
            shown.append("and %d more, in the audit log" % (len(lines) - LINES_SHOWN))
        text = "anti-artex on %s\n%s" % (escape(self._name), "\n".join(shown))
        try:
            self._send(self._url, {"text": text})
            self.problem = None
        except (OSError, urllib.error.URLError, ValueError) as error:
            # The address holds a secret token, so it stays out of the message.
            self.problem = "an alert could not be sent: %s" % getattr(error, "reason", error)

    def start(self):
        def run():
            while not self._stop.wait(EVERY_SECONDS):
                self.flush()
        self._thread = threading.Thread(target=run, daemon=True)
        self._thread.start()

    def close(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(TIMEOUT_SECONDS + 1)
        self.flush()
