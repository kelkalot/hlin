"""Blocks at a machine's own firewall, for what does not pass through nginx.

nginx can refuse a request. It cannot keep an address away from SSH, a
database or any other port of the machine. nftables can, so a block goes
there as well when the profile has an "nftables" section.

Hlín owns one table, `inet hlin`, and hands nft the whole of it each time
the blocks change. nft takes a file as one transaction, so there is no
moment when the table is half written, and no other table is touched. The
table drops everything a blocked address sends, to this machine and through
it to its containers, connections already open included. It is gone after a
restart of the machine until the watcher starts and hands it over again.

A slow stays with nginx: a firewall that delays packets would hold up the
connection of whoever shares the address, and the playbook only slows
findings that come from web requests.
"""
import subprocess

from . import events

# The chains run before the machine's own filter rules, which have priority
# 0. A packet has to pass every chain on a hook, so a drop here stands
# whatever those rules accept. Loopback is let through: a machine talks to
# itself under its own addresses, and a block of one of those, however it
# came about, must not cut the machine off from itself.
TABLE = """table inet hlin
delete table inet hlin
table inet hlin {
    set blocked4 {
        type ipv4_addr%s
    }
    set blocked6 {
        type ipv6_addr
        flags interval%s
    }
    chain input {
        type filter hook input priority -10; policy accept;
        iif "lo" accept
        ip saddr @blocked4 drop
        ip6 saddr @blocked6 drop
    }
    chain forward {
        type filter hook forward priority -10; policy accept;
        ip saddr @blocked4 drop
        ip6 saddr @blocked6 drop
    }
}
"""
USUAL_COMMAND = ["nft", "-f", "-"]
# nft puts a table into force at once. The watcher's clock and the sensor's
# are not read at the same instant, so a connection this soon after a block
# shows nothing.
SETTLE_SECONDS = 2.0
# How Zeek names a connection the machine took part in: one it opened, in
# whatever way it ended, and one it refused. "S0" is a connection nobody
# answered, which is what a dropped one looks like.
ANSWERED = ("SF", "S1", "S2", "S3", "RSTO", "RSTR", "RSTRH", "SHR")
REFUSED = "REJ"


def ruleset(actions):
    """What nft is handed for these actions: the whole table, with the blocked addresses in it."""
    blocked = {4: set(), 6: set()}
    for action in actions:
        if "client" in action or action["kind"] != "block":
            continue
        # The name came from a log line. Only an address or an IPv6 /64 goes into the firewall.
        network = events.network(action["src"])
        blocked[network.version].add(network.network_address if network.version == 4 else network)

    def elements(named):
        return "\n        elements = { %s }" % ", ".join(str(one) for one in sorted(named)) if named else ""

    return TABLE % (elements(blocked[4]), elements(blocked[6]))


class Proof:
    """Checks in the sensor's connection log that the firewall does what it was told.

    nft can take the table without error on a machine other than the one the
    traffic reaches, or in another network namespace. Then an address is
    recorded as blocked and answered all the same. The sensor sees a packet
    before the firewall drops it, so a blocked address shows as connections
    that got no answer. One that was answered, or refused by the machine
    itself, got through. This holds for a sensor on the machine that has
    the firewall, which is where sensor/README.md puts it.
    """

    def __init__(self):
        self._told = set()
        self.failing = {}       # (address, since) -> what to tell the operator

    def look(self, connections, carried_out):
        """Take in new connections. `carried_out` maps an address to (kind,
        since when it was handed over). Returns (address, kind, what was seen,
        a line for the operator) for each block first seen not carried out."""
        live = {(src, since) for src, (kind, since) in carried_out.items() if kind == "block"}
        self._told &= live
        self.failing = {key: line for key, line in self.failing.items() if key in live}
        seen = []
        for connection in connections:
            kind, since = carried_out.get(connection.src, (None, 0))
            if kind != "block" or connection.proto != "tcp" or connection.start < since + SETTLE_SECONDS:
                continue
            key = (connection.src, since)
            if connection.state == "S0":
                self.failing.pop(key, None)
            elif connection.state not in ANSWERED and connection.state != REFUSED:
                continue
            elif key not in self._told:
                self._told.add(key)
                shown = "its connection to port %d of %s was %s" % (
                    connection.dport, connection.dst, "refused by the machine" if connection.state == REFUSED
                    else "answered")
                self.failing[key] = (
                    "nftables is not carrying out the block of %s: %s. The table inet hlin has to be on the "
                    "machine the sensor watches, put there by nft running as root" % (connection.src, shown))
                seen.append((connection.src, kind, shown, self.failing[key]))
        return seen


def enforcer(settings):
    """A function that puts the blocks among a list of actions into force at the firewall.

    `settings` is the profile's "nftables" section. Its "command" is what
    reads the table from its standard input, `nft -f -` unless given.
    """
    command = settings.get("command", USUAL_COMMAND)

    def enforce(actions):
        done = subprocess.run(command, input=ruleset(actions), timeout=30, stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE, text=True)
        if done.returncode != 0:
            said = done.stderr.strip() or "exit status %d" % done.returncode
            raise OSError("%s: %s" % (" ".join(command), said))

    return enforce
