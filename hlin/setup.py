"""Put hlin in place on this machine, and say what is still to do.

`hlin setup` is run again after each step it names. Each run writes hlin's
own files, a file of one line in nginx's conf.d, a profile and a systemd
unit, reloads nginx, starts the service again and ends with what is left for
the operator. It does not edit a server block: which sites hlin protects is
the operator's choice, so setup prints the lines to add and says on its next
run whether they are there.
"""
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import gate, nginx

STATE_FOLDER = "/var/lib/hlin"
UNIT_FILE = "/etc/systemd/system/hlin.service"
CONF_D = "/etc/nginx/conf.d"
ACCESS_LOG = "/var/log/nginx/hlin.log"
RELOAD = ["sh", "-c", "nginx -t -q && nginx -s reload"]
SETTLE_SECONDS = 1.0    # a watcher that cannot start has given up by then
# nginx hands proxy_set_header lines down into a location only if the location
# has none of its own. hlin's file for the location therefore carries none,
# and the operator puts this one where the others are.
UNCOMPRESSED = ("        proxy_set_header Accept-Encoding \"\";\n"
                "    nginx can add the canary script only to a page the application sends uncompressed. Put the\n"
                "    line where that location's other proxy_set_header lines are, or in the location if there are\n"
                "    none anywhere: a first such line inside a location switches off the ones set further out.")

UNIT = """# Written by hlin setup, which writes it again on its next run.
# What hlin finds and does is in the journal: journalctl -u hlin

[Unit]
Description=hlin, watching for agent-driven attacks
After=network.target nginx.service

[Service]
ExecStart=%(command)s
Restart=on-failure
RestartSec=5

# It runs as root, because it reads nginx's log, reloads nginx and loads the
# firewall's table. The rest of this section takes away what it does not
# need. It can write in its own folder and, where nginx is, in the folder
# with the list of actions nginx reads and in nginx's logs, which `nginx -t`
# opens before a reload.
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=%(writable)s
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes

[Install]
WantedBy=multi-user.target
"""


def ask(command):
    """Run a command. Returns (whether it succeeded, what it printed), or None if there is no such program."""
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        return None
    return done.returncode == 0, (done.stdout + done.stderr).strip()


def read_configuration(text, folder):
    """What nginx's whole configuration, as `nginx -T` prints it, says about hlin.

    Comments are left out first, since the sites Debian ships carry server
    blocks that are commented out. This counts lines and does not parse the
    configuration, so it is a hint for the operator and decides nothing.
    """
    text = re.sub(r"(?m)#.*$", "", text)
    folder = re.escape(folder.rstrip("/"))
    return {
        "http": re.search(r"include\s+%s/http\.conf\s*;" % folder, text) is not None,
        "server_blocks": len(re.findall(r"(?m)^\s*server\s*\{", text)),
        "protected": len(re.findall(r"include\s+%s/server\.conf\s*;" % folder, text)),
        "access_logs": sorted(set(re.findall(r"access_log\s+(\S+)\s+hlin\s*;", text))),
        "inject": re.search(r"include\s+%s/canary-inject\*?[^;]*;" % folder, text) is not None,
        # Whether nginx proxies to an application, and whether it asks one for uncompressed pages.
        "proxied": re.search(r"\bproxy_pass\s", text) is not None,
        "uncompressed": re.search(r"proxy_set_header\s+Accept-Encoding\s+(\"\"|'')\s*;", text) is not None,
    }


def unit(program, flags, writable):
    """The unit's text. `flags` are the watch command's, as (flag, value) pairs, one to a line."""
    lines = ["%s watch" % shlex.quote(program)] + ["%s %s" % (flag, shlex.quote(value)) for flag, value in flags]
    return UNIT % {"command": " \\\n    ".join(lines), "writable": " ".join(writable)}


def sensor_logs(unit_text):
    """The sensor's logs an earlier run put into the unit, so that a run without the flags keeps them."""
    words = shlex.split(unit_text.partition("ExecStart=")[2].partition("\nRestart=")[0].replace("\\\n", " "))
    return {flag: value for flag, value in zip(words, words[1:]) if flag in ("--ssl-log", "--conn-log")}


def write_if_changed(path, text, mode=0o644):
    path = Path(path)
    if path.exists() and path.read_text() == text:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".new")
    fd = os.open(str(partial), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as handle:
        handle.write(text)
    os.chmod(str(partial), mode)
    os.replace(str(partial), str(path))
    return True


def run(args, say=print):
    """Do it. Returns the list of things still to do, which it has also printed."""
    nginx_folder = args.nginx_dir.rstrip("/")
    state = Path(args.state_dir)
    profile_file = state / "profile.json"
    unit_file = Path(args.unit_file)
    program = shutil.which("hlin") or shutil.which(sys.argv[0])
    if program is None:
        raise OSError("the service runs the hlin command, and there is none on this machine yet: "
                      "see Install in the README")
    program = os.path.abspath(program)
    todo = []

    dumped = ask(["nginx", "-T"])
    if dumped is not None and not dumped[0]:
        raise OSError("'nginx -T' failed, and setup reads nginx's configuration from it. Run setup as root, "
                      "and put right what nginx says:\n%s" % dumped[1][-600:])

    # The profile, which is checked before anything is written.
    given = json.loads(profile_file.read_text()) if profile_file.exists() else {}
    wanted = json.loads(json.dumps(given))
    wanted.setdefault("actions", "shadow")
    if dumped is not None:
        wanted.setdefault("nginx", {"map_file": "%s/actors.map" % nginx_folder, "reload": RELOAD})
    if args.firewall:
        if shutil.which("nft") is None:
            raise OSError("--firewall needs the nft command, from the nftables package")
        wanted.setdefault("nftables", {})
    if args.protect:
        listed = wanted.setdefault("protected", list(gate.DEFAULTS["protected"]))
        listed += [network for network in args.protect if network not in listed]
    if args.actions:
        wanted["actions"] = args.actions
    profile = gate.check_profile(wanted)

    # nginx, if this machine has one.
    configuration = None
    if dumped is None:
        say("nginx: not on this machine")
    else:
        nginx.write_files(nginx_folder, nginx_folder)
        say("nginx: hlin's files are in %s" % nginx_folder)
        include = Path(args.conf_d) / "hlin.conf"
        if (not read_configuration(dumped[1], nginx_folder)["http"]
                and Path(args.conf_d).is_dir() and not include.exists()):
            # On Debian and Ubuntu nginx reads every file in conf.d inside its http block.
            include.write_text("include %s/http.conf;\n" % nginx_folder)
            tried = ask(["nginx", "-T"])
            if tried[0] and read_configuration(tried[1], nginx_folder)["http"]:
                dumped = tried
                say("nginx: %s includes hlin's http.conf" % include)
            else:
                include.unlink()
                say("nginx: did not take %s, which is removed again%s"
                    % (include, "" if tried[0] else ": " + tried[1][-300:]))
        configuration = read_configuration(dumped[1], nginx_folder)
        reloaded = ask(RELOAD)
        if not reloaded[0]:
            say("nginx: did not reload: %s" % reloaded[1][-300:])
        say("nginx: %d of %d server blocks include hlin's server.conf"
            % (configuration["protected"], configuration["server_blocks"]))
        if len(configuration["access_logs"]) > 1:
            say("nginx: %d logs are written in hlin's format and the service reads one, %s. "
                "Give every server block that one" % (len(configuration["access_logs"]), configuration["access_logs"][0]))
        if not configuration["http"]:
            todo.append("In the http block of nginx's configuration, add:\n"
                        "        include %s/http.conf;" % nginx_folder)
        inject = "        include %s/canary-inject*.conf;" % nginx_folder
        if configuration["proxied"] and not configuration["uncompressed"]:
            inject += "\n    and, because nginx passes requests on to an application:\n" + UNCOMPRESSED
        if not configuration["protected"] or not configuration["access_logs"]:
            todo.append("In each server block hlin is to protect, add:\n"
                        "        include %s/server.conf;\n"
                        "        access_log %s hlin;\n"
                        "    and in the location that serves its pages:\n%s" % (nginx_folder, ACCESS_LOG, inject))
        elif not configuration["inject"]:
            todo.append("In the location that serves your pages, add:\n%s" % inject)
        elif configuration["proxied"] and not configuration["uncompressed"]:
            todo.append("nginx passes requests on to an application. For the location that serves your pages, "
                        "add:\n" + UNCOMPRESSED)

    if wanted != given:
        # The profile may come to hold a webhook's secret address.
        write_if_changed(profile_file, json.dumps(wanted, indent=2) + "\n", 0o600)
    say("profile: %s, %s" % (profile_file, "actions on" if profile["actions"] == "on" else "shadow mode"))

    # The service.
    earlier = sensor_logs(unit_file.read_text()) if unit_file.exists() else {}
    ssl_log = earlier.get("--ssl-log") if args.ssl_log is None else args.ssl_log
    conn_log = earlier.get("--conn-log") if args.conn_log is None else args.conn_log
    access_log = configuration["access_logs"][0] if configuration and configuration["access_logs"] else None
    canary_file = Path(nginx_folder) / "canary.json"
    flags = []
    writable = [str(state)]
    if access_log:
        flags.append(("--access-log", access_log))
        flags += [("--canary", str(canary_file))] if canary_file.exists() else []
    if conn_log:
        flags.append(("--conn-log", conn_log))
    if configuration is not None:
        # `nginx -t` opens nginx's logs before a reload.
        writable += [nginx_folder, str(Path(access_log or ACCESS_LOG).parent)]
    if not flags:
        # The unit is where a later run finds the sensor's logs, and there is none yet.
        say("service: not started, because there is no log to watch yet%s"
            % ("; name --ssl-log again when there is" if ssl_log else ""))
        if configuration is None:
            todo.append("This machine has no nginx. To have its connections watched, run the sensor on it "
                        "and name the sensor's connection log:\n"
                        "        hlin setup --conn-log /var/log/hlin-sensor/conn.log --firewall")
    else:
        flags += [("--ssl-log", ssl_log)] if ssl_log else []
        write_if_changed(unit_file, unit(program, flags + [("--profile", str(profile_file))], writable))
        if ask(["systemctl", "daemon-reload"]) is None:
            say("service: %s is written, and this machine has no systemctl to start it with" % unit_file)
        else:
            ask(["systemctl", "enable", "hlin"])
            started = ask(["systemctl", "restart", "hlin"])
            time.sleep(SETTLE_SECONDS)
            if started[0] and ask(["systemctl", "is-active", "--quiet", "hlin"])[0]:
                say("service: hlin is running on %s. What it finds is in the journal: journalctl -u hlin"
                    % " and ".join(value for flag, value in flags if flag.endswith("-log")))
            else:
                journal = ask(["journalctl", "-u", "hlin", "-n", "5", "--no-pager", "-o", "cat"])
                say("service: hlin did not stay up: %s" % (started[1] or (journal[1] if journal else ""))[-600:])

    # What only the operator can do, in the order to do it.
    if access_log and not canary_file.exists():
        todo.append("When the site has taken a day's traffic, plant the canary routes and read the list "
                    "the command prints:\n"
                    "        hlin canary --access-log %s --secret-file %s/secret --out %s"
                    % (access_log, state, nginx_folder))
    if set(profile["protected"]) <= set(gate.DEFAULTS["protected"]):
        todo.append("Put your monitoring and your own offices on the protected list, which no action reaches:\n"
                    "        hlin setup --protect 203.0.113.0/24")
    if profile["actions"] == "shadow":
        todo.append("After a few days in shadow mode, read what hlin would have done, and turn actions on:\n"
                    "        hlin actions --all --profile %s\n"
                    "        hlin setup --actions on" % profile_file)
    if todo:
        say("\nStill to do. Run 'hlin setup' again after each step: it reloads nginx, starts the service "
            "again and says what is left.")
        for number, what in enumerate(todo, 1):
            say("  %d. %s" % (number, what))
    else:
        say("\nNothing is left to do.")
    return todo
