"""Carry out the gate's actions through nginx.

anti-artex writes a map of addresses to actions, and conf/http.conf and
conf/server.conf beside this file tell nginx what each action means. The map
is replaced whole and nginx is asked to reload, which it does without dropping
connections.
"""
import ipaddress
import os
import subprocess
import tempfile
from pathlib import Path

CONF = Path(__file__).parent / "conf"
# Where the files in conf/ expect nginx to find them.
USUAL_FOLDER = "/etc/nginx/anti-artex"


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
    """Put http.conf and server.conf in `folder`, with an empty actors.map if it has none.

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
    if not (folder / "actors.map").exists():
        write_whole(folder / "actors.map", actors_map([]))
        written.append("actors.map")
    return written


def actors_map(actions):
    """The text of actors.map for these actions."""
    lines = ["# Written by anti-artex. Changes made here are overwritten.\n"]
    for action in sorted(actions, key=lambda a: a["src"]):
        # The address came from a log line. Only a real address goes into nginx's configuration.
        lines.append("%s %s;\n" % (ipaddress.ip_address(action["src"]), action["kind"]))
    return "".join(lines)


def enforcer(settings):
    """A function that puts a list of actions into force.

    `settings` is the profile's "nginx" section: "map_file" is where nginx
    reads the map from, and "reload" is the command that makes it read again.
    """
    map_file = settings["map_file"]
    reload_command = settings["reload"]

    def enforce(actions):
        # The map file says what nginx was last given. A command that only
        # lists the actions, or a watcher that starts again, finds its list
        # already there and leaves nginx alone.
        wanted = actors_map(actions)
        try:
            with open(map_file) as handle:
                had = handle.read()
        except OSError:
            had = None
        if had == wanted:
            return

        write_whole(map_file, wanted)
        try:
            done = subprocess.run(reload_command, timeout=30, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                  text=True)
            if done.returncode != 0:
                said = done.stderr.strip() or "exit status %d" % done.returncode
                raise OSError("%s: %s" % (" ".join(reload_command), said))
        except BaseException:
            # nginx still runs on the list it had. With that list back in the
            # file, the next call sees there is something left to hand over.
            if had is None:
                os.unlink(map_file)
            else:
                write_whole(map_file, had)
            raise

    return enforce
