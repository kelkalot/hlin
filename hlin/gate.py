"""From a finding to an action, and the limits every action stays inside.

The playbook is a fixed table: it needs no model. The gate applies it and
enforces the bounds the design sets for anything done automatically: a
protected list that is never touched, a cap per hour, an expiry and an undo.

The gate's state is one JSON file. The watcher and the command line both
change it, under a lock, so an operator can undo an action while the watcher
runs. Every finding, and everything the gate does or declines to do about it,
is appended to an audit log, one JSON object a line.
"""
import collections
import fcntl
import ipaddress
import json
import os
import subprocess
import time
from contextlib import contextmanager

from . import agent, artex, clients, events, modules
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
    # Two findings of medium confidence from one address. Each is something
    # an honest tool does too, so the address is slowed and not blocked.
    "several-signs": "slow",
    # A port scan of a machine. Carried out at the firewall, where the
    # profile has an "nftables" section.
    "port-sweep": "block",
    # What the agent asked for after looking into an address that a check had
    # flagged (agent.py). It is given what it asks, inside the same bounds as
    # every other row.
    "agent-slow": "slow",
    "agent-block": "block",
}
STRENGTH = {"slow": 1, "block": 2}
# Every finding a playbook can have a row for: the checks' and the agent's,
# and beside these what a module names, as "module-" and the module's name.
# What the agent asks for after a patrol has no row unless a profile gives it
# one. In the range it asked for shoppers to be blocked, so it is reported.
# A module's finding has none either: a model wrote the module.
ROWS = SIGNALS + tuple(agent.SIGNALS.values()) + tuple(agent.PATROL_SIGNALS.values())
# The one finding a User-Agent settles by itself: a mark that ARTEX's own
# tools carry and nothing else does.
MARKED = "artex-user-agent"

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
    # A TLS client that raises blocking findings from several addresses at
    # once is changing address, and a block of each address does not hold it.
    # "block" refuses the client from every address but its regulars (see
    # clients.py). "none" leaves it at the blocks of single addresses.
    "moving_client": "block",
    "client_seconds": 3600,
    # Also how often in an hour the access log is read through for the
    # clients' regulars, which is the costly part of the decision.
    "client_cap_per_hour": 4,
}
# A client is taken to be changing address when this many addresses that
# offer its list of ciphers raise a finding that blocks, within this many
# seconds. ARTEX's recon script alone makes seven connections in a second.
# Two scanners that happen to share a TLS library seldom come that close.
MOVING_ADDRESSES = 3
MOVING_SECONDS = 60.0
CLIENTS_WATCHED = 64


def refused_marks(profile):
    """The User-Agent marks the proxy refuses by itself under this profile.

    A block of an address comes after the request that raised the finding,
    and ARTEX's recon script has made all its requests by then. The proxy
    can refuse such a request when it arrives. It does so only where the
    gate would block for the mark anyway: with actions on, and with a
    playbook that still blocks for it.
    """
    if profile["actions"] != "on" or dict(PLAYBOOK, **profile["playbook"]).get(MARKED) != "block":
        return ()
    return tuple(artex.USER_AGENT_MARKS)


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
        return check_profile(json.load(handle))


def check_profile(given):
    """The profile as the gate uses it, with the defaults filled in. Raises ValueError for one it cannot use."""
    unknown = set(given) - set(DEFAULTS) - {"nginx", "nftables", "alerts", "agent"}
    if unknown:
        raise ValueError("unknown profile settings: %s" % ", ".join(sorted(unknown)))
    profile = dict(DEFAULTS, **given)
    if profile["actions"] not in ("shadow", "on"):
        raise ValueError('profile "actions" must be "shadow" or "on"')
    if profile["actions"] == "on" and "nginx" not in profile and "nftables" not in profile:
        raise ValueError('profile has "actions": "on" but no "nginx" or "nftables" section to carry them out')
    for network in profile["protected"]:
        ipaddress.ip_network(network)
    if profile["moving_client"] not in ("block", "none"):
        raise ValueError('profile "moving_client" must be "block" or "none"')
    for signal, kind in profile["playbook"].items():
        if signal not in ROWS and not modules.is_signal(signal):
            raise ValueError('the profile\'s "playbook" names "%s"; the signals are %s, and "%s" with the name of '
                             'a module' % (signal, ", ".join(ROWS), modules.PREFIX))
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
    if "agent" in profile:
        profile["agent"] = agent.check_settings(profile["agent"])
    if "nftables" in profile:
        settings = profile["nftables"]
        command = settings.get("command", ["nft"]) if isinstance(settings, dict) else None
        if not (isinstance(command, list) and command and all(isinstance(word, str) for word in command)
                and not set(settings) - {"command"}):
            raise ValueError('the profile\'s "nftables" section is {} for the nft command as it is, or has '
                             '"command", a command as a list of words that reads the table from its input')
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
        # Called with a time, the addresses hlin has acted on and a function
        # to call before the log is read through, it gives each TLS client's
        # regulars (clients.regulars). Without it nobody knows whom a refusal
        # would hit, and no client is refused.
        self.regulars = None
        self._moving = collections.OrderedDict()    # ciphers -> [address -> when it raised a blocking finding, quiet until]
        self._arriving = collections.OrderedDict()  # the same for addresses new to a client, while another is refused
        self._looked_up = collections.deque()       # when the log was read through for regulars
        self._known = None           # (when the log was read, each client's regulars)
        self._refused = {}           # ciphers -> name, for the clients refused now, or in shadow mode recorded as such
        self.also = None             # the refusal of a client that the last finding considered led to
        self.client_left_alone = None   # why it led to none, if a client was found to be changing address
        self.refused_as = None       # the refusal of a client that already kept the address out
        # The addresses whose action has run out, for the watcher to take: it
        # starts each one over, so that an address still at it is acted on again.
        self.lapsed = []
        self._lapsed_to = clock()    # the latest expiry already put on that list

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
            # Until 2026-12-21 an IPv6 address was acted on singly. What is still open from then goes by its /64.
            for action in state["actions"]:
                if "client" not in action:
                    action["src"] = events.actor(action["src"])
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

    def acted_on(self, since):
        """Whom an action was recorded against since `since`, and whose action a person lifted in that time.

        Read from the audit log, since the state file drops an action a day after it is over.
        """
        acted, lifted = set(), set()
        try:
            with open(self.audit_file, errors="replace") as handle:
                for line in handle:
                    if '"action"' not in line and '"undone"' not in line:
                        continue
                    try:
                        entry = json.loads(line)
                        recent = entry["ts"] >= since
                        src, event = entry["src"], entry["event"]
                    except (ValueError, KeyError, TypeError):
                        continue
                    if recent and isinstance(src, str) and event in ("action", "undone"):
                        (acted if event == "action" else lifted).add(events.actor(src))
        except OSError:
            pass
        return acted, lifted

    # -- decisions ----------------------------------------------------------

    def consider(self, src, finding):
        """Record a new finding, and act on it if the playbook and the bounds allow. Returns the action or None.

        When nothing is done and no earlier action covers the address either,
        `left_alone` says why.
        """
        self._audit("finding", src=src, signal=finding.signal, confidence=finding.confidence,
                    summary=finding.summary, seen=finding.first, example=(finding.examples or [None])[0])
        kind = self._playbook.get(finding.signal, "none")
        shadow = self.profile["actions"] == "shadow"
        self.left_alone = self.also = self.client_left_alone = self.refused_as = None
        if kind != "none" and not self.is_protected(src):
            # An address that comes with a refused client is kept out already.
            # An action of its own would use up the cap on an address that
            # the attacker has most likely left by now.
            client = getattr(finding, "client", "")
            self.refused_as = next((a for a in self.actions() if a.get("client") == client and a["state"] in OPEN
                                    and (shadow or a["state"] == IN_FORCE) and src not in a["except"]), None)
            if self.refused_as:
                return None
        action = self._act_on_address(src, finding, kind, shadow)
        if kind == "block" and not self.is_protected(src):
            self.also = self._act_on_client(src, finding, shadow)
        if action or self.also:
            self.sync()
        return action

    def is_protected(self, src):
        # An IPv6 /64 that holds a protected address is protected whole, since an action on it would reach that address.
        named = ipaddress.ip_network(src)
        return any(named.version == network.version and named.overlaps(network) for network in self._protected)

    def _act_on_address(self, src, finding, kind, shadow):
        # An address that already has an action at least as strong is not left alone.
        if kind == "none":
            if not any(a["src"] == src and a["state"] in OPEN and (shadow or a["state"] == IN_FORCE)
                       for a in self.actions()):
                self.left_alone = NO_ROW
            return None
        now = self._clock()
        if self.is_protected(src):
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
            recent = sum(1 for a in actions if a["kind"] == kind and "client" not in a
                         and a.get("shadow", False) == shadow and now - a["created"] < 3600)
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
        return action

    def _act_on_client(self, src, finding, shadow):
        """Note that `src` raised a blocking finding, and refuse its TLS client if enough
        addresses with that client have done so within MOVING_SECONDS. Returns the action or None."""
        ciphers = getattr(finding, "client", "")
        if self.profile["moving_client"] == "none" or self.regulars is None or not clients.usable(ciphers):
            return None
        seen = self._together(self._moving, ciphers, src, finding.first)
        if seen is None:
            return None
        return self._refuse(ciphers, seen, finding.first, shadow, finding.signal,
                            "%s share one TLS client and each raised a finding that blocks, within %d seconds"
                            % (", ".join(sorted(seen)), MOVING_SECONDS))

    def passing(self, requests):
        """Take in the requests the watcher has read. Returns the refusals of clients they led to.

        While a client is refused, an attacker is known to be changing address
        and has just lost a tool. Three addresses that then arrive within
        MOVING_SECONDS with another client, which none of them used before,
        are taken for the same attacker with the next tool.
        """
        if not self._refused or self.profile["moving_client"] == "none" or self.regulars is None:
            return []
        arrivals = [r for r in requests if r.ciphers not in self._refused and clients.usable(r.ciphers)
                    and not self.is_protected(r.src)]
        if not arrivals:
            return []
        try:
            known = self._regulars_at(arrivals[0].start, self._clock())
        except clients.TooYoung:
            known = None
        if known is None:
            return []       # nobody can say which of them are new
        shadow = self.profile["actions"] == "shadow"
        made = []
        for request in arrivals:
            ciphers = request.ciphers
            if request.src in known.get(ciphers, ()):
                continue
            seen = self._together(self._arriving, ciphers, request.src, request.start)
            if seen is None:
                continue
            action = self._refuse(ciphers, seen, request.start, shadow, "another-client",
                                  "%s had not used this TLS client before and came with it within %d seconds, "
                                  "while %s was refused" % (", ".join(sorted(seen)), MOVING_SECONDS,
                                                            ", ".join(sorted(self._refused.values()))))
            if action:
                made.append(action)
        if made:
            self.sync()
        return made

    def _together(self, watched, ciphers, src, when):
        """Note that `src` came with this client at `when`. Returns the addresses that did so within
        MOVING_SECONDS of it, if they are enough to decide about the client and it has not just been decided."""
        entry = watched.setdefault(ciphers, [{}, 0.0])
        watched.move_to_end(ciphers)
        while len(watched) > CLIENTS_WATCHED:
            watched.popitem(last=False)
        seen = entry[0]
        # The minute is counted in the log's time, so that a watcher reading an
        # old log from its start does not take a day's requests for one burst.
        seen[src] = when
        for address in [address for address, at in seen.items() if abs(when - at) > MOVING_SECONDS]:
            del seen[address]
        # Once decided, the rest of the same burst is not decided again.
        if len(seen) < MOVING_ADDRESSES or when < entry[1]:
            return None
        entry[1] = when + MOVING_SECONDS
        return seen

    def _regulars_at(self, when, now):
        """Each client's regulars at `when`, from the log, or None if the log has been read too often.

        It is read through once for as long as a refusal lasts. An address
        hlin acted on in the last day, whether the action is open or over,
        is no regular.

        Neither is one that first came after a client was refused, for as
        long as that refusal is remembered, which is a day. The addresses an
        attacker came from while refused got no action of their own, and when
        the refusal has lapsed they would pass for regulars of that client.
        So the regulars are those of the time of the first refusal remembered.
        """
        if self._known and now - self._known[0] < self.profile["client_seconds"]:
            return self._known[1]
        while self._looked_up and now - self._looked_up[0] >= 3600:
            self._looked_up.popleft()
        if len(self._looked_up) >= self.profile["client_cap_per_hour"]:
            return None
        actions = self.actions()
        acted_on = {a["src"] for a in actions if "client" not in a}
        refused = [a["created"] for a in actions if "client" in a and a["state"] != "undone"]

        def reading(_):
            self._looked_up.append(now)
        try:
            known = self.regulars(min([when] + refused), acted_on, reading)
        except clients.TooYoung:
            if not refused or min(refused) >= when:
                raise
            # The log starts after that refusal. Who was here half an hour ago is the best it can say.
            known = self.regulars(when, acted_on, reading)
        self._known = (now, known)
        return known

    def _refuse(self, ciphers, seen, when, shadow, signal, reason):
        """Refuse a TLS client that `seen` came with, if the bounds allow. Returns the action or None."""
        now = self._clock()
        name = clients.label(ciphers)
        with self._state() as state:
            actions = state["actions"]
            if any(a.get("client") == ciphers and a["state"] in OPEN and (shadow or a["state"] == IN_FORCE)
                   for a in actions):
                return None
            recent = sum(1 for a in actions
                         if "client" in a and a.get("shadow", False) == shadow and now - a["created"] < 3600)
            # An operator who lifted the refusal of this client has decided about it for now.
            undone = any(a.get("client") == ciphers and a["state"] == "undone"
                         and now - a["ended"] < self.profile["client_seconds"] for a in actions)
            acted_on = {a["src"] for a in actions if "client" not in a}
        cap = self.profile["client_cap_per_hour"]
        why = None
        regular = set()
        if undone:
            why = "its refusal was undone less than %d minutes ago" % (self.profile["client_seconds"] // 60)
        elif recent >= cap:
            why = "%d clients refused in the last hour, the cap is %d" % (recent, cap)
        else:
            try:
                known = self._regulars_at(when, now)
            except clients.TooYoung:
                why = ("the access log does not go back %d minutes, so the client's regulars are not known"
                       % (clients.REGULAR_SECONDS // 60))
            else:
                if known is None:
                    why = "the access log was read for regulars %d times in the last hour, the cap is %d" % (
                        len(self._looked_up), cap)
                else:
                    # An address that hlin has acted on since the log was read, or
                    # that is among those seen now, is no regular.
                    regular = known.get(ciphers, set()) - acted_on - set(seen)
                    if len(known.get(ciphers, ())) > clients.COMMON:
                        why = ("more than %d addresses have used this TLS client and raised nothing, so it is "
                               "one the site's visitors use" % clients.COMMON)
                        # And it stays one for a while.
                        for watched in (self._moving, self._arriving):
                            if ciphers in watched:
                                watched[ciphers][1] = when + 3600
        if why:
            self._audit("skipped", src=name, signal=signal, why=why, seen_from=sorted(seen))
            self.client_left_alone = why
            return None

        with self._state() as state:
            action = {
                "id": state["next_id"],
                "src": name,
                "kind": "block",
                "client": ciphers,
                "signal": signal,
                "why": reason,
                "seen_from": sorted(seen),
                "except": sorted(regular, key=lambda src: (ipaddress.ip_network(src).version,
                                                           ipaddress.ip_network(src))),
                "state": "shadow" if shadow else IN_FORCE,
                "created": now,
                "expires": now + self.profile["client_seconds"],
            }
            if shadow:
                action["shadow"] = True
            state["actions"].append(action)
            state["next_id"] += 1
        self._audit("action", **action)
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

    def undo_all(self):
        """Lift every open action in one step, with one change to the proxy. Returns them."""
        with self._state() as state:
            found = [a for a in state["actions"] if a["state"] in OPEN]
            for action in found:
                action["state"] = "undone"
                action["ended"] = self._clock()
        for action in found:
            self._audit("undone", id=action["id"], src=action["src"])
        self.sync()
        return found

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
            # Read from the state and not from `expired`, because the command
            # line expires actions too. One that was undone, or that refused a
            # TLS client, starts no address over.
            ran_out = [a for a in state["actions"]
                       if a["state"] == "expired" and "client" not in a and a["ended"] > self._lapsed_to]
            self.lapsed += [a["src"] for a in ran_out]
            self._lapsed_to = max([self._lapsed_to] + [a["ended"] for a in ran_out])
            state["actions"] = [a for a in state["actions"]
                                if a["state"] in OPEN or now - a["ended"] < KEEP_ENDED_SECONDS]
            in_force = [a for a in state["actions"] if a["state"] == IN_FORCE]
            shadow = self.profile["actions"] == "shadow"
            self._refused = {a["client"]: a["src"] for a in state["actions"]
                             if "client" in a and a["state"] in OPEN and (shadow or a["state"] == IN_FORCE)}
        for action in expired:
            self._audit("expired", id=action["id"], src=action["src"])

        wanted = sorted((a["src"], a["kind"]) for a in in_force)
        if self._enforce is not None and wanted != self._enforced and now >= self._retry_at:
            try:
                self._enforce(in_force)
            except (OSError, subprocess.SubprocessError) as error:
                # Left as not enforced, so a later sync tries again.
                problem = "could not hand the actions over: %s" % error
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
