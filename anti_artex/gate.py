"""From a finding to an action, and the limits every action stays inside.

The playbook is a fixed table: it needs no model. The gate applies it and
enforces the bounds the design sets for anything done automatically: a
protected list that is never touched, a cap per hour, an expiry and an undo.

The gate's state is one JSON file. The watcher and the command line both
change it, under a lock, so an operator can undo an action while the watcher
runs. Everything the gate does or declines to do is appended to an audit log.
"""
import fcntl
import ipaddress
import json
import os
import subprocess
import time
from contextlib import contextmanager

# What each finding leads to. A signal that is not here is reported and
# nothing more.
#   slow:  the proxy queues the address's requests and throttles its replies
#   block: the proxy refuses the address
PLAYBOOK = {
    "canary": "block",
    "artex-user-agent": "slow",
}
STRENGTH = {"slow": 1, "block": 2}

DEFAULTS = {
    # "shadow" records what would be done and does nothing. "on" does it.
    "actions": "shadow",
    "protected": ["127.0.0.0/8", "::1/128"],
    "cap_per_hour": 20,
    "slow_seconds": 3600,
    "block_seconds": 24 * 3600,
}

# An action is in force when its state is "active". The other states:
#   shadow   recorded in shadow mode, never enforced
#   expired, undone, replaced   over
IN_FORCE = "active"
OPEN = (IN_FORCE, "shadow")


def load_profile(path):
    with open(path) as handle:
        given = json.load(handle)
    unknown = set(given) - set(DEFAULTS) - {"nginx"}
    if unknown:
        raise ValueError("unknown profile settings: %s" % ", ".join(sorted(unknown)))
    profile = dict(DEFAULTS, **given)
    if profile["actions"] not in ("shadow", "on"):
        raise ValueError('profile "actions" must be "shadow" or "on"')
    if profile["actions"] == "on" and "nginx" not in profile:
        raise ValueError('profile has "actions": "on" but no "nginx" section to carry them out')
    for network in profile["protected"]:
        ipaddress.ip_network(network)
    return profile


class Gate:
    def __init__(self, profile, state_file, audit_file, enforce=None, clock=time.time):
        self.profile = profile
        self.state_file = state_file
        self.audit_file = audit_file
        self._enforce = enforce      # called with the actions in force; None when nothing is inline
        self._clock = clock
        self._protected = [ipaddress.ip_network(network) for network in profile["protected"]]
        self._enforced = None        # what was last handed to the proxy
        self.problem = None          # why the proxy is out of step, if it is

    # -- state on disk ------------------------------------------------------

    @contextmanager
    def _state(self):
        """The action list, locked while it is read and changed."""
        handle = os.fdopen(os.open(self.state_file, os.O_RDWR | os.O_CREAT, 0o600), "r+")
        try:
            fcntl.flock(handle, fcntl.LOCK_EX)
            text = handle.read()
            actions = json.loads(text) if text.strip() else []
            before = json.dumps(actions)
            yield actions
            if json.dumps(actions) != before:
                handle.seek(0)
                handle.truncate()
                json.dump(actions, handle, indent=2)
                handle.write("\n")
        finally:
            handle.close()

    def _audit(self, event, **fields):
        entry = dict({"ts": self._clock(), "event": event}, **fields)
        with open(self.audit_file, "a") as handle:
            handle.write(json.dumps(entry) + "\n")

    def actions(self):
        with self._state() as actions:
            return list(actions)

    # -- decisions ----------------------------------------------------------

    def consider(self, src, finding):
        """Act on a new finding if the playbook and the bounds allow. Returns the action or None."""
        kind = PLAYBOOK.get(finding.signal)
        if kind is None:
            return None
        now = self._clock()
        if any(ipaddress.ip_address(src) in network for network in self._protected):
            self._audit("skipped", src=src, signal=finding.signal, why="address is on the protected list")
            return None

        with self._state() as actions:
            current = [a for a in actions if a["src"] == src and a["state"] in OPEN]
            if any(STRENGTH[a["kind"]] >= STRENGTH[kind] for a in current):
                return None
            recent = sum(1 for a in actions if now - a["created"] < 3600)
            if recent >= self.profile["cap_per_hour"]:
                self._audit("skipped", src=src, signal=finding.signal,
                            why="%d actions in the last hour, the cap is %d" % (recent, self.profile["cap_per_hour"]))
                return None

            for old in current:
                old["state"] = "replaced"
            action = {
                "id": 1 + max([a["id"] for a in actions], default=0),
                "src": src,
                "kind": kind,
                "signal": finding.signal,
                "why": finding.summary,
                "state": "shadow" if self.profile["actions"] == "shadow" else IN_FORCE,
                "created": now,
                "expires": now + self.profile["%s_seconds" % kind],
            }
            actions.append(action)
        self._audit("action", **action)
        self.sync()
        return action

    def undo(self, action_id):
        """Lift an action. Returns it, or None if no open action has that id."""
        with self._state() as actions:
            found = [a for a in actions if a["id"] == action_id and a["state"] in OPEN]
            for action in found:
                action["state"] = "undone"
        if not found:
            return None
        self._audit("undone", id=action_id, src=found[0]["src"])
        self.sync()
        return found[0]

    # -- keeping the proxy in step ------------------------------------------

    def sync(self):
        """Expire what is due, and hand the proxy the actions in force if they changed.

        Called after every change and regularly by the watcher, which is how an
        action expires and how the watcher learns of an undo made from the
        command line.
        """
        now = self._clock()
        expired = []
        with self._state() as actions:
            for action in actions:
                if action["state"] in OPEN and action["expires"] <= now:
                    action["state"] = "expired"
                    expired.append(action)
            in_force = [a for a in actions if a["state"] == IN_FORCE]
        for action in expired:
            self._audit("expired", id=action["id"], src=action["src"])

        wanted = sorted((a["src"], a["kind"]) for a in in_force)
        if self._enforce is not None and wanted != self._enforced:
            try:
                self._enforce(in_force)
            except (OSError, subprocess.SubprocessError) as error:
                # Left as not enforced, so the next sync tries again.
                self._audit("enforce-failed", why=str(error))
                self.problem = "could not hand the actions to the proxy: %s" % error
                return
            self._enforced = wanted
            self.problem = None
