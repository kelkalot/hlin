"""Carry out the gate's actions through nginx.

hlin writes a map of addresses to actions, and conf/http.conf and
conf/server.conf beside this file tell nginx what each action means. The map
is replaced whole and nginx is asked to reload, which it does without dropping
connections.
"""
import os
import re
import subprocess
import tempfile
from pathlib import Path

from . import clients, events
from .events import printable

CONF = Path(__file__).parent / "conf"
# Where the files in conf/ expect nginx to find them.
USUAL_FOLDER = "/etc/nginx/hlin"


# What conf/http.conf and conf/server.conf make of each action, as a request
# in the access log shows it.
SLOW_BYTES_A_SECOND = 512
# nginx takes a moment to reload, and its old workers finish what they had begun.
SETTLE_SECONDS = 5.0
# A reply this large takes a slowed address eight seconds or more.
SLOW_PROOF_BYTES = 4096


def shows(request, kind, since):
    """What `request` shows of an action nginx has had since `since`.

    None if it shows nothing, "" if it shows the action carried out, and
    otherwise what nginx did in its place. A block is seen in the status. For
    a slow, only a large reply tells: it arrives either at the rate set or
    many times faster. Only a reply of 200 to 299 is proof that an action is
    missing. nginx refuses a broken request before it looks the address up,
    and a server block that does nothing but redirect to https may do that
    before the include is reached.
    """
    if request.start < since + SETTLE_SECONDS:
        return None
    asked = "%s %s" % (printable(request.method), printable(request.path))
    served = 200 <= request.status < 300
    if kind == "block":
        if request.status == 403:
            return ""
        return "answered %s with status %d" % (asked, request.status) if served else None
    allowed = request.bytes_out / SLOW_BYTES_A_SECOND
    if request.bytes_out < SLOW_PROOF_BYTES or not served:
        return None
    if request.seconds >= allowed / 2:
        return ""
    if request.seconds < allowed / 4:
        return "sent the %s bytes of %s in %.1f seconds, which take %d at %d bytes a second" % (
            format(request.bytes_out, ","), asked, request.seconds, allowed, SLOW_BYTES_A_SECOND)
    return None


class Proof:
    """Checks in the access log that nginx does what it was told.

    hlin can write its list and reload nginx without error while the
    server block that takes the traffic never includes server.conf. Then an
    address is recorded as blocked and served all the same, and nothing but
    the log shows it.
    """

    def __init__(self, map_file):
        self._map_file = map_file
        self._told = set()
        self.failing = {}       # (address, kind, since) -> what to tell the operator

    def look(self, requests, carried_out):
        """Take in new requests. `carried_out` maps an address to (kind, since
        when nginx has had it). Returns (address, kind, what nginx did, a
        line for the operator) for each action first seen not carried out."""
        live = {(src, kind, since) for src, (kind, since) in carried_out.items()}
        self._told &= live
        self.failing = {key: line for key, line in self.failing.items() if key in live}
        seen = []
        for request in requests:
            if request.src not in carried_out:
                continue
            kind, since = carried_out[request.src]
            key = (request.src, kind, since)
            shown = shows(request, kind, since)
            if shown == "":
                self.failing.pop(key, None)
            elif shown and key not in self._told:
                self._told.add(key)
                self.failing[key] = (
                    "nginx is not carrying out the %s of %s: it %s. The server block that took the request has to "
                    "include hlin's server.conf, and nginx has to read its list of actions from %s"
                    % (kind, request.src, shown, self._map_file))
                seen.append((request.src, kind, shown, self.failing[key]))
        return seen


def write_whole(path, text):
    """Put `text` at `path` in one step, so nginx never reads half a file.

    The watcher, its dashboard and the command line can each be writing, so
    each writes a file of its own before moving it into place.
    """
    path = str(path)
    fd, partial = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=os.path.basename(path) + ".", suffix=".new")
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(text)
            os.fchmod(handle.fileno(), 0o644)   # nginx may run as another user
        os.replace(partial, path)
    except BaseException:
        os.unlink(partial)
        raise


def write_files(folder, served_from=USUAL_FOLDER):
    """Put http.conf and server.conf in `folder`, with an empty actors.map, clients.map,
    exempt.map and marks.map where it has none.

    `served_from` is the path nginx knows the folder by, which differs from
    `folder` when nginx runs in a container. Returns the names written.
    """
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    written = []
    for name in ("http.conf", "server.conf"):
        text = (CONF / name).read_text().replace(USUAL_FOLDER, served_from.rstrip("/"))
        write_whole(folder / name, text)
        written.append(name)
    for name, text in (("actors.map", actors_map([])), ("clients.map", clients.clients_map([])),
                       ("exempt.map", clients.exempt_map([], [])), ("marks.map", marks_map([]))):
        if not (folder / name).exists():
            write_whole(folder / name, text)
            written.append(name)
    return written


def actors_map(actions):
    """The text of actors.map for these actions. An action on a TLS client is not one on an address."""
    lines = ["# Written by hlin. Changes made here are overwritten.\n"]
    kinds = {}
    for action in actions:
        if "client" not in action:
            # The name came from a log line. Only an address or an IPv6 /64 goes into nginx's configuration.
            network = events.network(action["src"])
            # nginx takes one line for a network. Two actions on it are rare, and the block is the one to keep.
            if kinds.get(network) != "block":
                kinds[network] = action["kind"]
    for network in sorted(kinds, key=lambda network: (network.version, network)):
        lines.append("%s %s;\n" % (network if network.version == 6 else network.network_address, kinds[network]))
    return "".join(lines)


def marks_map(marks):
    """The text of marks.map: the User-Agent marks nginx refuses a request for, by itself."""
    lines = ["# Written by hlin. Changes made here are overwritten.\n"]
    # nginx matches a mark anywhere in the User-Agent, as the finding does.
    lines += ['"~%s" block;\n' % re.escape(mark).replace('"', '\\"') for mark in sorted(marks)]
    return "".join(lines)


def enforcer(settings, protected=(), marks=()):
    """A function that puts a list of actions into force.

    `settings` is the profile's "nginx" section: "map_file" is where nginx
    reads the map of addresses from, and "reload" is the command that makes
    it read again. The two files for refused clients and the one for
    refused marks go beside the map. `protected` is the profile's protected
    list, which no refusal of a client or of a mark reaches. `marks` are
    the User-Agent marks nginx is to refuse by itself.
    """
    map_file = settings["map_file"]
    folder = os.path.dirname(map_file) or "."
    clients_file = os.path.join(folder, "clients.map")
    exempt_file = os.path.join(folder, "exempt.map")
    marks_file = os.path.join(folder, "marks.map")
    reload_command = settings["reload"]

    def enforce(actions):
        # The files say what nginx was last given. A command that only
        # lists the actions, or a watcher that starts again, finds its lists
        # already there and leaves nginx alone.
        refused = [action for action in actions if "client" in action]
        wanted = {map_file: actors_map(actions), clients_file: clients.clients_map(refused),
                  exempt_file: clients.exempt_map(protected, refused), marks_file: marks_map(marks)}
        had = {}
        for path in wanted:
            try:
                with open(path) as handle:
                    had[path] = handle.read()
            except OSError:
                had[path] = None
        if had == wanted:
            return

        for path, text in wanted.items():
            if had[path] != text:
                write_whole(path, text)
        try:
            done = subprocess.run(reload_command, timeout=30, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                  text=True)
            if done.returncode != 0:
                said = done.stderr.strip() or "exit status %d" % done.returncode
                raise OSError("%s: %s" % (" ".join(reload_command), said))
        except BaseException:
            # nginx still runs on the lists it had. With those back in the
            # files, the next call sees there is something left to hand over.
            for path, text in wanted.items():
                if had[path] is None:
                    os.unlink(path)
                elif had[path] != text:
                    write_whole(path, had[path])
            raise

    return enforce
