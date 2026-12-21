import os
import tempfile
import unittest

from hlin import events, nftables


def action(src, kind="block", **more):
    return dict({"src": src, "kind": kind}, **more)


class Ruleset(unittest.TestCase):
    def test_no_actions_give_a_table_with_empty_sets(self):
        text = nftables.ruleset([])
        self.assertTrue(text.startswith("table inet hlin\ndelete table inet hlin\ntable inet hlin {\n"))
        self.assertNotIn("elements", text)
        self.assertIn("type ipv4_addr\n", text)

    def test_a_blocked_address_goes_into_the_set_of_its_kind(self):
        text = nftables.ruleset([action("203.0.113.9"), action("2001:db8:1:2::/64"), action("198.51.100.5"),
                                 action("2001:db8::/64")])
        self.assertIn("type ipv4_addr\n        elements = { 198.51.100.5, 203.0.113.9 }\n", text)
        # An IPv6 client is blocked by its /64, which a set holds only if it is one of intervals.
        self.assertIn("type ipv6_addr\n        flags interval\n        elements = { 2001:db8::/64, 2001:db8:1:2::/64 }\n",
                      text)

    def test_a_slow_and_a_refused_client_are_nginxs_and_not_the_firewalls(self):
        text = nftables.ruleset([action("203.0.113.9", "slow"),
                                 action("client-4c53af1c", client="AES128-SHA:AES256-SHA", **{"except": []})])
        self.assertNotIn("elements", text)

    def test_only_a_real_address_goes_into_the_firewall(self):
        # The address is text from a log line.
        with self.assertRaises(ValueError):
            nftables.ruleset([action("203.0.113.9 } ; flush ruleset ; add table x { set y { type ipv4_addr")])
        # Nor a network wider than hlin acts on, whatever a file of actions says.
        for src in ("0.0.0.0/0", "203.0.113.0/24", "::/0", "2001:db8::/32"):
            with self.assertRaises(ValueError, msg=src):
                nftables.ruleset([action(src)])

    def test_both_hooks_drop_and_loopback_is_let_through(self):
        text = nftables.ruleset([action("203.0.113.9")])
        self.assertEqual(text.count("ip saddr @blocked4 drop"), 2)
        self.assertEqual(text.count("ip6 saddr @blocked6 drop"), 2)
        self.assertLess(text.index('iif "lo" accept'), text.index("ip saddr @blocked4 drop"))
        self.assertIn("hook input priority -10", text)
        self.assertIn("hook forward priority -10", text)


class Enforcer(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.given = os.path.join(self.folder.name, "given")

    def test_the_command_is_handed_the_whole_table_on_its_input(self):
        enforce = nftables.enforcer({"command": ["sh", "-c", "cat > %s" % self.given]})
        enforce([action("203.0.113.9")])
        with open(self.given) as handle:
            self.assertEqual(handle.read(), nftables.ruleset([action("203.0.113.9")]))

    def test_a_command_that_fails_is_an_error_with_what_it_said(self):
        enforce = nftables.enforcer({"command": ["sh", "-c", "echo no such table >&2; exit 1"]})
        with self.assertRaisesRegex(OSError, "no such table"):
            enforce([])

    def test_without_a_command_it_is_nft_reading_its_input(self):
        self.assertEqual(nftables.USUAL_COMMAND, ["nft", "-f", "-"])


def connection(port, state, start, src="198.51.100.5"):
    return events.Connection(start=start, src=src, dst="203.0.113.10", dport=port, proto="tcp", state=state)


class ProofOfABlock(unittest.TestCase):
    BLOCKED = {"198.51.100.5": ("block", 1000.0)}

    def test_a_blocked_address_that_gets_no_answer_shows_the_block(self):
        proof = nftables.Proof()
        self.assertEqual(proof.look([connection(22, "S0", 1010.0)], self.BLOCKED), [])
        self.assertEqual(proof.failing, {})

    def test_one_that_is_answered_after_the_block_is_reported_once(self):
        proof = nftables.Proof()
        seen = proof.look([connection(22, "SF", 1010.0), connection(6379, "SF", 1011.0)], self.BLOCKED)
        self.assertEqual([(src, kind, shown) for src, kind, shown, _ in seen],
                         [("198.51.100.5", "block", "its connection to port 22 of 203.0.113.10 was answered")])
        self.assertIn("nftables is not carrying out the block of 198.51.100.5", seen[0][3])
        self.assertEqual(proof.look([connection(22, "SF", 1020.0)], self.BLOCKED), [])
        self.assertEqual(len(proof.failing), 1)

    def test_a_port_the_machine_itself_refused_got_through_as_well(self):
        seen = nftables.Proof().look([connection(81, "REJ", 1010.0)], self.BLOCKED)
        self.assertIn("was refused by the machine", seen[0][2])

    def test_a_connection_from_before_the_block_or_right_after_it_shows_nothing(self):
        proof = nftables.Proof()
        self.assertEqual(proof.look([connection(22, "SF", 990.0), connection(22, "SF", 1001.0)], self.BLOCKED), [])

    def test_a_connection_zeek_saw_only_half_of_shows_nothing(self):
        proof = nftables.Proof()
        self.assertEqual(proof.look([connection(22, state, 1010.0) for state in ("OTH", "SH", "RSTOS0")],
                                    self.BLOCKED), [])

    def test_once_the_block_shows_the_failure_is_over(self):
        proof = nftables.Proof()
        proof.look([connection(22, "SF", 1010.0)], self.BLOCKED)
        proof.look([connection(22, "S0", 1030.0)], self.BLOCKED)
        self.assertEqual(proof.failing, {})

    def test_an_address_that_is_slowed_or_not_acted_on_is_left_alone(self):
        proof = nftables.Proof()
        self.assertEqual(proof.look([connection(22, "SF", 1010.0)], {"198.51.100.5": ("slow", 1000.0)}), [])
        self.assertEqual(proof.look([connection(22, "SF", 1010.0, src="203.0.113.77")], self.BLOCKED), [])


if __name__ == "__main__":
    unittest.main()
