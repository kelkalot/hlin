"""From a finding to an action, and the limits every action stays inside.

The playbook is a fixed table: it needs no model. The gate applies it and
enforces the bounds the design sets for anything done automatically: a
protected list that is never touched, a cap per hour, an expiry and an undo.

The gate's state is one JSON file. The watcher and the command line both
change it, under a lock, so an operator can undo an action while the watcher
runs. Every finding, and everything the gate does or declines to do about it,
is appended to an audit log, one JSON object a line.
"""
import fcntl
import ipaddress
import json
import os
import subprocess
import time
from contextlib import contextmanager

from .alerts import check as check_webhook
from .sessions import SIGNALS

# What each finding leads to. A signal that is not here is reported and
# nothing more.
#   slow:  the proxy queues the address's requests and throttles its replies
#   block: the proxy refuses the address
# A profile's "playbook" section changes the table for one deployment, with
# "none" to switch a row off.
PLAYBOOK = {
    "canary": "block",
    # ARTEX's own recon skill and nothing else. In the range a slow for it let
    # three files out before the hour was over.
    "artex-user-agent": "block",
    "scanner-user-agent": "slow",
    "secret-file": "slow",
}
STRENGTH = {"slow": 1, "block": 2}

DEFAULTS = {
    # "shadow" records what would be done and does nothing. "on" does it.
    "actions": "shadow",
    "protected": ["127.0.0.0/8", "::1/128"],
    "playbook": {},
    # For slows and for blocks separately, so that a burst of findings that
    # only slow cannot use up the blocks.
    "cap_per_hour": 20,
    "slow_seconds": 3600,
    "block_seconds": 24 * 3600,
}

# An action is in force when its state is "active". The other states:
#   shadow   recorded in shadow mode, never enforced
#   expired, undone, replaced   over
IN_FORCE = "active"
OPEN = (IN_FORCE, "shadow")
# An action that is over stays in the state file this long, for the operator
# to look back on. The audit log keeps it for good.
KEEP_ENDED_SECONDS = 24 * 3600
# How long to wait before handing the proxy its actions again after it refused them.
RETRY_SECONDS = 10
# A finding's confidence, lowest first. A profile's alerts can ask to be told
# of findings that start no action, from one of these up.
CONFIDENCE = ("note", "medium", "high")
NO_ROW = "the playbook has no action for this finding"


def load_profile(path):
    with open(path) as handle:
        given = json.load(handle)
    unknown = set(given) - set(DEFAULTS) - {"nginx", "alerts"}
    if unknown:
        raise ValueError("unknown profile settings: %s" % ", ".join(sorted(unknown)))
    profile = dict(DEFAULTS, **given)
    if profile["actions"] not in ("shadow", "on"):
        raise ValueError('profile "actions" must be "shadow" or "on"')
    if profile["actions"] == "on" and "nginx" not in profile:
        raise ValueError('profile has "actions": "on" but no "nginx" section to carry them out')
    for network in profile["protected"]:
        ipaddress.ip_network(network)
    for signal, kind in profile["playbook"].items():
        if signal not in SIGNALS:
            raise ValueError('the profile\'s "playbook" names "%s"; the signals are %s' % (signal, ", ".join(SIGNALS)))
        if kind not in ("slow", "block", "none"):
            raise ValueError('the profile\'s "playbook" can map a signal to "slow", "block" or "none", not "%s"' % kind)
    if "alerts" in profile:
        webhook = profile["alerts"].get("webhook") if isinstance(profile["alerts"], dict) else None
        if not isinstance(webhook, str):
            raise ValueError('the profile\'s "alerts" section needs "webhook", an address to post to')
        check_webhook(webhook)
        unknown = set(profile["alerts"]) - {"webhook", "findings"}
        if unknown:
            raise ValueError('unknown settings in the profile\'s "alerts" section: %s' % ", ".join(sorted(unknown)))
        if profile["alerts"].get("findings", "high") not in CONFIDENCE:
            raise ValueError('"findings" in the profile\'s "alerts" section says from which confidence up a finding '
                             'that starts no action is alerted: "high", "medium" or "note"')
    if "nginx" in profile:
        settings = profile["nginx"]
        command = settings.get("reload") if isinstance(settings, dict) else None
        if not (isinstance(settings, dict) and isinstance(settings.get("map_file"), str)
                and isinstance(command, list) and command and all(isinstance(word, str) for word in command)):
            raise ValueError('the profile\'s "nginx" section needs "map_file", a path, '
                             'and "reload", a command as a list of words')
    return profile


class Gate:
    def __init__(self, profile, state_file, audit_file, enforce=None, clock=time.time):
        self.profile = profile
        self.state_file = state_file
        self.audit_file = audit_file
        self._enforce = enforce      # called with the actions in force; None when nothing is inline
        self._clock = clock
        self._protected = [ipaddress.ip_network(network) for network in profile["protected"]]
        self._playbook = dict(PLAYBOOK, **profile["playbook"])
        self._enforced = None        # what was last handed to the proxy
        self.problem = None          # why the proxy is out of step, if it is
        self.carried_out = {}        # address -> (kind, since when the proxy has had it)
        self._retry_at = 0
        self.left_alone = None       # why the last finding considered has no action behind it, if it has none

    # -- state on disk ------------------------------------------------------

    @contextmanager
    def _state(self):
        """The state file's contents, locked while they are read and changed."""
        handle = os.fdopen(os.open(self.state_file, os.O_RDWR | os.O_CREAT, 0o600), "r+")
        try:
            fcntl.flock(handle, fcntl.LOCK_EX)
            text = handle.read()
            state = json.loads(text) if text.strip() else {"next_id": 1, "actions": []}
            before = json.dumps(state)
            yield state
            if json.dumps(state) != before:
                handle.seek(0)
                handle.truncate()
                json.dump(state, handle, indent=2)
                handle.write("\n")
        finally:
            handle.close()

    def _audit(self, event, **fields):
        entry = dict({"ts": self._clock(), "event": event}, **fields)
        # It holds addresses and what they asked for, so it starts out private.
        # The mode is only given when the file is made: one set later, to let a
        # log shipper read it, stays.
        fd = os.open(self.audit_file, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a") as handle:
            handle.write(json.dumps(entry) + "\n")

    def actions(self):
        with self._state() as state:
            return list(state["actions"])

    def note(self, event, **fields):
        """Put something the watcher learnt into the audit log."""
        self._audit(event, **fields)

    # -- decisions ----------------------------------------------------------

    def consider(self, src, finding):
        """Record a new finding, and act on it if the playbook and the bounds allow. Returns the action or None.

        When nothing is done and no earlier action covers the address either,
        `left_alone` says why.
        """
        self._audit("finding", src=src, signal=finding.signal, confidence=finding.confidence,
                    summary=finding.summary, seen=finding.first, example=(finding.examples or [None])[0])
        # An address that already has an action at least as strong is not left alone.
        self.left_alone = None
        kind = self._playbook.get(finding.signal, "none")
        shadow = self.profile["actions"] == "shadow"
        if kind == "none":
            if not any(a["src"] == src and a["state"] in OPEN and (shadow or a["state"] == IN_FORCE)
                       for a in self.actions()):
                self.left_alone = NO_ROW
            return None
        now = self._clock()
        if any(ipaddress.ip_address(src) in network for network in self._protected):
            self.left_alone = "the address is on the protected list"
            self._audit("skipped", src=src, signal=finding.signal, why="address is on the protected list")
            return None

        with self._state() as state:
            actions = state["actions"]
            current = [a for a in actions if a["src"] == src and a["state"] in OPEN]
            # What shadow mode recorded was never done. Once actions are on it
            # neither stands in for a real action nor counts towards the cap.
            if any(STRENGTH[a["kind"]] >= STRENGTH[kind] and (shadow or a["state"] == IN_FORCE) for a in current):
                return None
            recent = sum(1 for a in actions
                         if a["kind"] == kind and a.get("shadow", False) == shadow and now - a["created"] < 3600)
            if recent >= self.profile["cap_per_hour"]:
                self.left_alone = "%d %ss in the last hour, the cap is %d" % (recent, kind, self.profile["cap_per_hour"])
                self._audit("skipped", src=src, signal=finding.signal, why=self.left_alone)
                return None

            for old in current:
                if shadow and old["state"] == IN_FORCE:
                    continue    # shadow mode takes nothing away from an action in force
                old["state"] = "replaced"
                old["ended"] = now
            action = {
                "id": state["next_id"],
                "src": src,
                "kind": kind,
                "signal": finding.signal,
                "why": finding.summary,
                "state": "shadow" if shadow else IN_FORCE,
                "created": now,
                "expires": now + self.profile["%s_seconds" % kind],
            }
            if shadow:
                action["shadow"] = True     # kept when the state moves on to expired or replaced
            actions.append(action)
            state["next_id"] += 1
        self._audit("action", **action)
        self.sync()
        return action

    def undo(self, action_id):
        """Lift an action. Returns it, or None if no open action has that id."""
        with self._state() as state:
            found = [a for a in state["actions"] if a["id"] == action_id and a["state"] in OPEN]
            for action in found:
                action["state"] = "undone"
                action["ended"] = self._clock()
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
        with self._state() as state:
            for action in state["actions"]:
                if action["state"] in OPEN and action["expires"] <= now:
                    action["state"] = "expired"
                    action["ended"] = now
                    expired.append(action)
            state["actions"] = [a for a in state["actions"]
                                if a["state"] in OPEN or now - a["ended"] < KEEP_ENDED_SECONDS]
            in_force = [a for a in state["actions"] if a["state"] == IN_FORCE]
        for action in expired:
            self._audit("expired", id=action["id"], src=action["src"])

        wanted = sorted((a["src"], a["kind"]) for a in in_force)
        if self._enforce is not None and wanted != self._enforced and now >= self._retry_at:
            try:
                self._enforce(in_force)
            except (OSError, subprocess.SubprocessError) as error:
                # Left as not enforced, so a later sync tries again.
                problem = "could not hand the actions to the proxy: %s" % error
                if problem != self.problem:
                    self._audit("enforce-failed", why=str(error))
                self.problem = problem
                self._retry_at = now + RETRY_SECONDS
                return
            self._enforced = wanted
            self.problem = None
            # An action the proxy already had keeps the time it was handed over.
            had = self.carried_out
            self.carried_out = {src: had[src] if src in had and had[src][0] == kind else (kind, now)
                                for src, kind in wanted}
