"""Carry out the gate's actions through nginx.

anti-artex writes a map of addresses to actions, and nginx/http.conf and
nginx/server.conf in this repository tell nginx what each action means. The
map is replaced whole and nginx is asked to reload, which it does without
dropping connections.
"""
import ipaddress
import os
import subprocess
import tempfile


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
        # The watcher, its dashboard and the command line can each do this, so
        # each writes a file of its own before putting it in place.
        fd, partial = tempfile.mkstemp(dir=os.path.dirname(map_file) or ".", prefix="actors.", suffix=".new")
        try:
            with os.fdopen(fd, "w") as handle:
                handle.write(actors_map(actions))
                os.fchmod(handle.fileno(), 0o644)   # nginx may run as another user
            os.replace(partial, map_file)
        except BaseException:
            os.unlink(partial)
            raise
        done = subprocess.run(reload_command, timeout=30, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        if done.returncode != 0:
            said = done.stderr.strip() or "exit status %d" % done.returncode
            raise OSError("%s: %s" % (" ".join(reload_command), said))

    return enforce
