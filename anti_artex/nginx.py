"""Carry out the gate's actions through nginx.

anti-artex writes a map of addresses to actions, and nginx/http.conf and
nginx/server.conf in this repository tell nginx what each action means. The
map is replaced whole and nginx is asked to reload, which it does without
dropping connections.
"""
import ipaddress
import os
import subprocess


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
        partial = map_file + ".new"
        with open(partial, "w") as handle:
            handle.write(actors_map(actions))
        os.replace(partial, map_file)
        done = subprocess.run(reload_command, timeout=30, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        if done.returncode != 0:
            said = done.stderr.strip() or "exit status %d" % done.returncode
            raise OSError("%s: %s" % (" ".join(reload_command), said))

    return enforce
