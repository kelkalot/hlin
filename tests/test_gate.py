"""The gate: what a finding leads to, and the bounds on it."""
import collections
import json
import os
import tempfile
import unittest

from hlin import clients, gate, nginx
from hlin.sessions import Finding

ATTACKER = "198.51.100.5"
# What Python and curl offer, and what the tools written in Go offer.
PYTHON = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:ECDHE-ECDSA-AES256-GCM-SHA384"
GO = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:TLS_AES_128_GCM_SHA256"
CHROME = "0x1a1a:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:ECDHE-ECDSA-AES128-GCM-SHA256"


def finding(signal, confidence="high", client="", first=1000.0):
    return Finding(signal, confidence, "a finding for the test", first, client=client)


class GateCase(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.now = 1000.0
        self.enforced = []

    def gate(self, **settings):
        profile = dict(gate.DEFAULTS, **dict({"actions": "on"}, **settings))
        return gate.Gate(profile, os.path.join(self.folder.name, "state.json"), os.path.join(self.folder.name, "audit.log"),
                         enforce=lambda actions: self.enforced.append(sorted((a["src"], a["kind"]) for a in actions)),
                         clock=lambda: self.now)

    def audit(self):
        with open(os.path.join(self.folder.name, "audit.log")) as handle:
            return [json.loads(line) for line in handle]


class Playbook(GateCase):
    def test_a_canary_blocks(self):
        action = self.gate().consider(ATTACKER, finding("canary"))
        self.assertEqual((action["kind"], action["state"]), ("block", "active"))
        self.assertEqual(self.enforced[-1], [(ATTACKER, "block")])

    def test_the_recon_scripts_user_agent_blocks(self):
        action = self.gate().consider(ATTACKER, finding("artex-user-agent"))
        self.assertEqual((action["kind"], action["state"]), ("block", "active"))

    def test_a_stock_scanner_slows(self):
        action = self.gate().consider(ATTACKER, finding("scanner-user-agent"))
        self.assertEqual((action["kind"], action["state"]), ("slow", "active"))

    def test_a_port_sweep_blocks(self):
        action = self.gate().consider(ATTACKER, finding("port-sweep"))
        self.assertEqual((action["kind"], action["state"]), ("block", "active"))

    def test_several_signs_slow_and_can_be_switched_off(self):
        action = self.gate().consider(ATTACKER, finding("several-signs"))
        self.assertEqual((action["kind"], action["state"]), ("slow", "active"))
        quiet = self.gate(playbook={"several-signs": "none"})
        self.assertIsNone(quiet.consider("198.51.100.6", finding("several-signs")))

    def test_a_medium_finding_alone_leads_to_nothing(self):
        self.assertIsNone(self.gate().consider(ATTACKER, finding("tls-name-mismatch", "medium")))
        self.assertEqual(self.gate().actions(), [])

    def test_a_block_replaces_a_slow_and_not_the_other_way_round(self):
        g = self.gate()
        g.consider(ATTACKER, finding("scanner-user-agent"))
        g.consider(ATTACKER, finding("canary"))
        self.assertIsNone(g.consider(ATTACKER, finding("scanner-user-agent")))
        self.assertEqual([(a["kind"], a["state"]) for a in g.actions()], [("slow", "replaced"), ("block", "active")])
        self.assertEqual(self.enforced[-1], [(ATTACKER, "block")])

    def test_a_profile_can_change_the_table(self):
        g = self.gate(playbook={"tls-name-mismatch": "slow", "artex-user-agent": "none"})
        self.assertEqual(g.consider(ATTACKER, finding("tls-name-mismatch", "medium"))["kind"], "slow")
        self.assertIsNone(g.consider("198.51.100.6", finding("artex-user-agent")))
        self.assertEqual(g.consider("198.51.100.6", finding("canary"))["kind"], "block")

    def test_a_finding_is_written_down_whether_or_not_it_leads_to_an_action(self):
        g = self.gate()
        g.consider(ATTACKER, finding("tls-name-mismatch", "medium"))
        g.consider(ATTACKER, finding("canary"))
        self.assertEqual([(e["event"], e.get("signal")) for e in self.audit()],
                         [("finding", "tls-name-mismatch"), ("finding", "canary"), ("action", "canary")])
        self.assertEqual(self.audit()[0]["src"], ATTACKER)

    def test_the_audit_log_starts_private_and_keeps_a_mode_set_later(self):
        path = os.path.join(self.folder.name, "audit.log")
        the_gate = self.gate()
        the_gate.consider(ATTACKER, finding("canary"))
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        os.chmod(path, 0o640)
        the_gate.consider("198.51.100.6", finding("canary"))
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o640)
        self.assertEqual(len(self.audit()), 4)

    def test_the_same_finding_twice_is_one_action(self):
        g = self.gate()
        g.consider(ATTACKER, finding("canary"))
        self.assertIsNone(g.consider(ATTACKER, finding("canary")))
        self.assertEqual(len(g.actions()), 1)


class Bounds(GateCase):
    def test_a_protected_address_is_never_acted_on(self):
        g = self.gate(protected=["198.51.100.0/28"])
        self.assertIsNone(g.consider(ATTACKER, finding("canary")))
        self.assertEqual(g.actions(), [])
        self.assertEqual(self.audit()[-1]["why"], "address is on the protected list")

    def test_a_64_with_a_protected_address_in_it_is_never_acted_on(self):
        # An action on the /64 would reach the protected address too.
        g = self.gate(protected=["2001:db8:1:2::53/128", "2001:db8:7::/48"])
        self.assertIsNone(g.consider("2001:db8:1:2::/64", finding("canary")))
        self.assertIsNone(g.consider("2001:db8:7:9::/64", finding("canary")))
        self.assertEqual(g.actions(), [])
        self.assertTrue(g.is_protected("2001:db8:1:2::/64"))
        self.assertFalse(g.is_protected("203.0.113.9"))
        self.assertEqual(g.consider("2001:db8:1:3::/64", finding("canary"))["src"], "2001:db8:1:3::/64")
        self.assertEqual(self.enforced[-1], [("2001:db8:1:3::/64", "block")])

    def test_the_hourly_cap_stops_new_actions_and_lifts_after_an_hour(self):
        g = self.gate(cap_per_hour=2)
        self.assertIsNotNone(g.consider("203.0.113.1", finding("canary")))
        self.assertIsNotNone(g.consider("203.0.113.2", finding("canary")))
        self.assertIsNone(g.consider("203.0.113.3", finding("canary")))
        self.assertIn("the cap is 2", self.audit()[-1]["why"])
        self.now += 3601
        self.assertIsNotNone(g.consider("203.0.113.3", finding("canary")))

    def test_the_gate_says_why_a_finding_is_left_with_no_action(self):
        g = self.gate(cap_per_hour=1, protected=["198.51.100.0/28"])
        g.consider("203.0.113.1", finding("norma-user-agent", "medium"))
        self.assertEqual(g.left_alone, gate.NO_ROW)
        g.consider(ATTACKER, finding("canary"))
        self.assertEqual(g.left_alone, "the address is on the protected list")
        self.assertIsNotNone(g.consider("203.0.113.1", finding("canary")))
        self.assertIsNone(g.left_alone)
        g.consider("203.0.113.2", finding("canary"))
        self.assertEqual(g.left_alone, "1 blocks in the last hour, the cap is 1")

    def test_an_address_that_is_blocked_already_is_not_left_alone(self):
        g = self.gate()
        g.consider(ATTACKER, finding("canary"))
        self.assertIsNone(g.consider(ATTACKER, finding("scanner-user-agent")))
        self.assertIsNone(g.left_alone)
        self.assertIsNone(g.consider(ATTACKER, finding("norma-user-agent", "medium")))
        self.assertIsNone(g.left_alone)

    def test_what_shadow_mode_recorded_does_not_cover_an_address_once_actions_are_on(self):
        self.gate(actions="shadow").consider(ATTACKER, finding("canary"))
        g = self.gate()
        g.consider(ATTACKER, finding("norma-user-agent", "medium"))
        self.assertEqual(g.left_alone, gate.NO_ROW)

    def test_slows_cannot_use_up_the_blocks(self):
        g = self.gate(cap_per_hour=2)
        for last in (1, 2, 3):
            g.consider("203.0.113.%d" % last, finding("scanner-user-agent"))
        self.assertEqual([a["kind"] for a in g.actions()], ["slow", "slow"])
        self.assertEqual(g.consider("203.0.113.9", finding("canary"))["kind"], "block")

    def test_an_action_expires(self):
        g = self.gate(slow_seconds=60)
        g.consider(ATTACKER, finding("scanner-user-agent"))
        self.now += 61
        g.sync()
        self.assertEqual(g.actions()[0]["state"], "expired")
        self.assertEqual(self.enforced[-1], [])

    def test_an_address_whose_action_ran_out_is_listed_once_for_the_watcher_to_start_over(self):
        g = self.gate(slow_seconds=60)
        g.consider(ATTACKER, finding("scanner-user-agent"))
        g.consider("203.0.113.9", finding("canary"))
        self.assertEqual(g.lapsed, [])
        self.now += 61
        g.sync()
        self.assertEqual(g.lapsed, [ATTACKER])
        g.lapsed.clear()
        g.sync()
        self.assertEqual(g.lapsed, [], "an expiry is listed once")
        # Starting over means the address can be slowed again, inside the same bounds.
        again = g.consider(ATTACKER, finding("scanner-user-agent"))
        self.assertEqual((again["kind"], again["state"]), ("slow", "active"))

    def test_an_expiry_the_command_line_made_is_listed_for_the_watcher_too(self):
        watcher = self.gate(slow_seconds=60)
        watcher.consider(ATTACKER, finding("scanner-user-agent"))
        self.now += 61
        self.gate(slow_seconds=60).sync()       # as the actions command does
        self.assertEqual(watcher.actions()[0]["state"], "expired")
        watcher.sync()
        self.assertEqual(watcher.lapsed, [ATTACKER])

    def test_an_action_that_was_undone_starts_no_address_over(self):
        g = self.gate(slow_seconds=60)
        g.undo(g.consider(ATTACKER, finding("scanner-user-agent"))["id"])
        self.now += 61
        g.sync()
        self.assertEqual(g.lapsed, [])

    def test_shadow_mode_lists_the_address_as_well_so_that_it_records_what_would_happen_next(self):
        g = self.gate(actions="shadow", slow_seconds=60)
        g.consider(ATTACKER, finding("scanner-user-agent"))
        self.now += 61
        g.sync()
        self.assertEqual(g.lapsed, [ATTACKER])

    def test_undo_lifts_an_action(self):
        g = self.gate()
        action = g.consider(ATTACKER, finding("canary"))
        self.assertEqual(g.undo(action["id"])["state"], "undone")
        self.assertEqual(self.enforced[-1], [])
        self.assertIsNone(g.undo(action["id"]))

    def test_it_says_whom_an_action_was_recorded_against_lately_and_whose_was_lifted(self):
        g = self.gate()
        self.assertEqual(g.acted_on(0), (set(), set()))
        g.consider("203.0.113.8", finding("canary"))
        self.now += 3600
        g.consider(ATTACKER, finding("canary"))
        g.undo(g.consider("203.0.113.9", finding("scanner-user-agent"))["id"])
        self.assertEqual(g.acted_on(0), ({"203.0.113.8", ATTACKER, "203.0.113.9"}, {"203.0.113.9"}))
        self.assertEqual(g.acted_on(self.now), ({ATTACKER, "203.0.113.9"}, {"203.0.113.9"}))
        # An action that ran out by itself was lifted by nobody.
        self.now += 30 * 24 * 3600
        g.sync()
        self.assertEqual(g.acted_on(0)[1], {"203.0.113.9"})

    def test_every_open_action_can_be_lifted_in_one_step(self):
        g = self.gate()
        g.consider(ATTACKER, finding("canary"))
        g.consider("203.0.113.9", finding("scanner-user-agent"))
        g.undo(g.consider("203.0.113.10", finding("canary"))["id"])
        handed_over = len(self.enforced)
        lifted = g.undo_all()
        self.assertEqual([a["src"] for a in lifted], [ATTACKER, "203.0.113.9"])
        self.assertEqual([a["state"] for a in g.actions()], ["undone"] * 3)
        self.assertEqual(self.enforced[handed_over:], [[]], "the proxy is handed the empty list once")
        self.assertEqual([e["id"] for e in self.audit() if e["event"] == "undone"], [3, 1, 2])
        self.assertEqual(g.undo_all(), [])

    def test_shadow_mode_records_and_enforces_nothing(self):
        g = self.gate(actions="shadow")
        action = g.consider(ATTACKER, finding("canary"))
        self.assertEqual(action["state"], "shadow")
        self.assertEqual([e for e in self.enforced if e], [])
        self.assertIsNone(g.consider(ATTACKER, finding("canary")))


class MovingClient(GateCase):
    """An attacker behind a rotating proxy: one TLS client, another address for each connection."""

    def gate(self, regulars=None, **settings):
        """A gate that is told `regulars`, a dict from a client to its regulars, when it asks who they are."""
        g = super().gate(**settings)
        self.asked = []

        def lookup(when, flagged, reading):
            if isinstance(regulars, Exception):
                raise regulars
            reading(when)
            self.asked.append((when, sorted(flagged)))
            return {client: set(addresses) - set(flagged) for client, addresses in (regulars or {}).items()}
        g.regulars = lookup
        return g

    MANY = ["203.0.%d.%d" % (third, last) for third in (114, 115) for last in range(1, 52)]
    Arrival = collections.namedtuple("Arrival", "src ciphers start")

    def arrive(self, g, count=3, client=GO, first=60):
        """Requests that raise nothing, each from another address."""
        return g.passing([self.Arrival("203.0.113.%d" % last, client, self.now) for last in range(first, first + count)])

    def found(self, signal="canary", client=PYTHON):
        """A finding raised by a request the log has at this moment."""
        return finding(signal, client=client, first=self.now)

    def burst(self, g, count=3, client=PYTHON, signal="canary", first=1):
        return [g.consider("203.0.113.%d" % last, self.found(signal, client))
                for last in range(first, first + count)]

    def refusals(self, g):
        return [a for a in g.actions() if "client" in a]

    def test_three_addresses_with_one_client_within_a_minute_get_the_client_refused(self):
        g = self.gate()
        g.consider("203.0.113.1", self.found())
        self.now += 20
        g.consider("203.0.113.2", self.found("artex-user-agent"))
        self.assertIsNone(g.also)
        self.now += 20
        action = g.consider("203.0.113.3", self.found())
        self.assertEqual(action["src"], "203.0.113.3")      # the address is blocked as before
        refusal = g.also
        self.assertEqual((refusal["src"], refusal["kind"], refusal["state"]),
                         (clients.label(PYTHON), "block", "active"))
        self.assertEqual(refusal["client"], PYTHON)
        self.assertEqual(refusal["seen_from"], ["203.0.113.1", "203.0.113.2", "203.0.113.3"])
        self.assertEqual(refusal["expires"], self.now + 3600)
        self.assertIn("203.0.113.1, 203.0.113.2, 203.0.113.3 share one TLS client", refusal["why"])
        self.assertEqual(self.enforced[-1], sorted([("203.0.113.1", "block"), ("203.0.113.2", "block"),
                                                    ("203.0.113.3", "block"), (clients.label(PYTHON), "block")]))
        self.assertEqual(self.audit()[-1]["client"], PYTHON)

    def test_who_came_after_a_refusal_is_no_regular_while_it_is_remembered(self):
        g = self.gate()
        self.burst(g)
        first = self.now
        self.assertEqual([when for when, _ in self.asked], [first])
        self.now += 3 * 3600        # the refusal has lapsed, and so have the blocks' places in the cap
        g.sync()
        self.assertEqual([a["state"] for a in self.refusals(g)], ["expired"])
        self.burst(g, first=11)
        # The regulars asked for are those of the first refusal, three hours back.
        self.assertEqual(self.asked[1][0], first)
        self.assertEqual([a["state"] for a in self.refusals(g)], ["expired", "active"])

    def test_a_refusal_older_than_a_day_is_forgotten(self):
        g = self.gate()
        self.burst(g)
        self.now += 3600
        g.sync()                    # the watcher does this every round, and here the refusal ends
        self.now += 25 * 3600
        g.sync()
        self.assertEqual(self.refusals(g), [])
        self.burst(g, first=11)
        self.assertEqual(self.asked[1][0], self.now)

    def test_a_refusal_that_was_undone_does_not_count(self):
        g = self.gate()
        self.burst(g)
        g.undo(self.refusals(g)[0]["id"])
        self.now += 3 * 3600
        self.burst(g, first=11)
        self.assertEqual(self.asked[1][0], self.now)

    def test_a_log_that_starts_after_the_first_refusal_gives_the_regulars_of_half_an_hour_ago(self):
        g = self.gate()
        self.burst(g)
        first = self.now
        asked = []

        def lookup(when, flagged, reading):
            asked.append(when)
            if when == first:
                raise clients.TooYoung()
            reading(when)
            return {PYTHON: {"203.0.113.200"}}
        g.regulars = lookup
        self.now += 3 * 3600
        g.sync()
        self.burst(g, first=11)
        self.assertEqual(asked, [first, self.now])
        self.assertEqual(self.refusals(g)[-1]["except"], ["203.0.113.200"])

    def test_two_addresses_are_not_enough(self):
        g = self.gate()
        self.burst(g, 2)
        self.burst(g, 2)        # the same two again
        self.assertEqual(self.refusals(g), [])
        self.assertIsNone(g.client_left_alone)

    def test_three_addresses_spread_over_more_than_a_minute_are_not_one_client_moving(self):
        g = self.gate()
        for last in (1, 2, 3, 4):
            g.consider("203.0.113.%d" % last, self.found())
            self.now += 31
        self.assertEqual(self.refusals(g), [])

    def test_the_minute_is_the_logs_and_not_the_time_the_log_was_read(self):
        # A watcher that reads a day-old log from its start considers it all at once.
        g = self.gate()
        for last, seen in ((1, 100.0), (2, 4000.0), (3, 9000.0)):
            g.consider("203.0.113.%d" % last, finding("canary", client=PYTHON, first=seen))
        self.assertEqual(self.refusals(g), [])

    def test_each_client_is_counted_by_itself(self):
        g = self.gate()
        self.burst(g, 2, client=PYTHON)
        self.burst(g, 2, client=GO, first=3)
        self.assertEqual(self.refusals(g), [])

    def test_findings_that_do_not_block_do_not_count(self):
        g = self.gate()
        self.burst(g, 5, signal="scanner-user-agent")
        self.burst(g, 5, signal="norma-user-agent", first=10)
        self.assertEqual(self.refusals(g), [])

    def test_a_protected_address_does_not_count(self):
        g = self.gate(protected=["203.0.113.1/32"])
        self.burst(g, 3)
        self.assertEqual(self.refusals(g), [])

    def test_a_browser_that_changes_its_list_and_a_request_without_one_cannot_be_refused(self):
        g = self.gate()
        self.burst(g, 5, client=CHROME)
        self.burst(g, 5, client="", first=10)
        self.assertEqual(self.refusals(g), [])
        self.assertEqual(self.asked, [])

    def test_a_profile_can_switch_it_off(self):
        g = self.gate(moving_client="none")
        self.burst(g, 5)
        self.assertEqual(self.refusals(g), [])
        with self.assertRaises(ValueError):
            path = os.path.join(self.folder.name, "profile.json")
            with open(path, "w") as handle:
                json.dump({"moving_client": "slow"}, handle)
            gate.load_profile(path)

    def test_without_an_access_log_to_learn_the_regulars_from_no_client_is_refused(self):
        g = self.gate()
        g.regulars = None
        self.burst(g, 5)
        self.assertEqual(self.refusals(g), [])

    def test_the_clients_regulars_stay_served(self):
        g = self.gate(regulars={PYTHON: ["203.0.113.200", "203.0.113.2"], GO: ["203.0.113.201"]})
        self.burst(g)
        self.assertEqual(g.also["except"], ["203.0.113.200"])
        # 203.0.113.2 raised one of the findings and is no regular, whatever it did before.
        self.assertEqual(self.asked, [(self.now, ["203.0.113.1", "203.0.113.2", "203.0.113.3"])])
        # A regular that raises a finding itself is blocked by its address.
        action = g.consider("203.0.113.200", self.found())
        self.assertEqual((action["src"], action["kind"]), ("203.0.113.200", "block"))
        self.assertIsNone(g.refused_as)

    def test_a_client_the_sites_visitors_use_is_not_refused(self):
        g = self.gate(regulars={PYTHON: self.MANY})
        self.burst(g)
        self.assertEqual(self.refusals(g), [])
        self.assertIn("more than 100 addresses have used this TLS client", g.client_left_alone)
        skipped = self.audit()[-1]
        self.assertEqual((skipped["event"], skipped["src"]), ("skipped", clients.label(PYTHON)))
        self.assertEqual(skipped["seen_from"], ["203.0.113.1", "203.0.113.2", "203.0.113.3"])
        # And the log is not read for it again within the hour.
        self.now += 600
        self.burst(g, first=10)
        self.assertIsNone(g.client_left_alone)
        self.assertEqual(len(g._looked_up), 1)

    def test_a_log_that_does_not_go_back_half_an_hour_refuses_no_client(self):
        g = self.gate(regulars=clients.TooYoung())
        self.burst(g)
        self.assertEqual(self.refusals(g), [])
        self.assertIn("does not go back 30 minutes", g.client_left_alone)
        self.assertEqual(len(g._looked_up), 0)

    def test_the_rest_of_a_burst_is_not_decided_again(self):
        g = self.gate(regulars=clients.TooYoung())
        self.burst(g, 6)
        self.assertEqual([e["event"] for e in self.audit()].count("skipped"), 1)
        self.assertIsNone(g.client_left_alone)

    def test_an_address_that_comes_with_a_refused_client_gets_no_action_of_its_own(self):
        g = self.gate(cap_per_hour=4)
        self.burst(g)
        before = len(g.actions())
        for last in range(10, 20):
            self.assertIsNone(g.consider("203.0.113.%d" % last, self.found()))
            self.assertEqual(g.refused_as["src"], clients.label(PYTHON))
            self.assertIsNone(g.left_alone)
        self.assertEqual(len(g.actions()), before)
        # So the cap on blocks is still there for an attacker with another client.
        self.assertIsNotNone(g.consider("203.0.113.50", self.found(client=GO)))

    def test_refusing_a_client_does_not_use_up_the_blocks(self):
        g = self.gate(cap_per_hour=4)
        self.burst(g)
        self.assertIsNotNone(g.consider("203.0.113.50", self.found(client=GO)))
        self.assertIsNone(g.consider("203.0.113.51", self.found(client=GO)))
        self.assertIn("4 blocks in the last hour", g.left_alone)

    def test_at_most_four_clients_are_refused_in_an_hour(self):
        g = self.gate(cap_per_hour=100)
        for number in range(5):
            self.burst(g, client="AES%d-SHA" % number, first=10 * number + 1)
        self.assertEqual(len(self.refusals(g)), 4)
        self.assertEqual(g.client_left_alone, "4 clients refused in the last hour, the cap is 4")
        self.now += 3601
        self.burst(g, client="AES128-SHA", first=100)
        self.assertEqual(len([a for a in self.refusals(g) if a["state"] == "active"]), 1)

    def test_the_log_is_read_through_once_for_as_long_as_a_refusal_lasts(self):
        g = self.gate(cap_per_hour=100)
        for number in range(3):
            self.burst(g, client="AES%d-SHA" % number, first=10 * number + 1)
            self.now += 600
        self.assertEqual(len(self.refusals(g)), 3)
        self.assertEqual(len(self.asked), 1)
        self.now += 3600
        self.burst(g, client="AES128-SHA", first=100)
        self.assertEqual(len(self.asked), 2)

    def test_the_log_is_read_through_at_most_four_times_in_an_hour(self):
        g = self.gate(regulars={"AES%d-SHA" % number: self.MANY for number in range(6)}, cap_per_hour=100,
                      client_seconds=60)
        for number in range(6):
            self.burst(g, client="AES%d-SHA" % number, first=10 * number + 1)
            self.now += 61
        self.assertEqual(len(self.asked), 4)
        self.assertEqual(self.audit()[-1]["why"],
                         "the access log was read for regulars 4 times in the last hour, the cap is 4")

    def test_a_refusal_ends_after_an_hour(self):
        g = self.gate()
        self.burst(g)
        self.now += 3601
        g.sync()
        self.assertEqual(self.refusals(g)[0]["state"], "expired")
        self.assertNotIn((clients.label(PYTHON), "block"), self.enforced[-1])
        # The addresses' own blocks last their day.
        self.assertEqual(len(self.enforced[-1]), 3)

    def test_a_refusal_can_be_undone(self):
        g = self.gate()
        self.burst(g)
        self.assertEqual(g.undo(g.also["id"])["src"], clients.label(PYTHON))
        self.assertNotIn((clients.label(PYTHON), "block"), self.enforced[-1])
        # With the refusal gone, the next address is blocked by itself again.
        self.now += 120
        self.assertIsNotNone(g.consider("203.0.113.9", self.found()))
        # The operator's undo stands for the hour, however the attack goes on.
        self.burst(g, first=10)
        self.assertEqual(len(self.refusals(g)), 1)
        self.assertEqual([e["why"] for e in self.audit() if e["event"] == "skipped"],
                         ["its refusal was undone less than 60 minutes ago"])
        self.now += 3600
        self.burst(g, first=20)
        self.assertEqual([a["state"] for a in self.refusals(g)], ["undone", "active"])

    def test_shadow_mode_records_the_refusal_and_enforces_nothing(self):
        g = self.gate(actions="shadow")
        self.burst(g)
        self.assertEqual((g.also["state"], g.also["shadow"]), ("shadow", True))
        self.assertEqual(self.enforced, [[]])
        self.assertIsNone(g.consider("203.0.113.9", self.found()))
        self.assertEqual(g.refused_as["state"], "shadow")
        # What shadow mode recorded keeps no address out once actions are on.
        on = self.gate()
        self.assertIsNotNone(on.consider("203.0.113.9", self.found()))
        self.assertIsNone(on.refused_as)


    # -- the attacker's next tool ------------------------------------------------

    def test_while_a_client_is_refused_another_that_comes_from_three_new_addresses_is_refused_too(self):
        g = self.gate(regulars={GO: ["203.0.113.201"]})
        self.burst(g)
        self.now += 30
        made = self.arrive(g)
        self.assertEqual(len(made), 1)
        self.assertEqual((made[0]["client"], made[0]["signal"], made[0]["state"]), (GO, "another-client", "active"))
        self.assertEqual(made[0]["seen_from"], ["203.0.113.60", "203.0.113.61", "203.0.113.62"])
        self.assertEqual(made[0]["except"], ["203.0.113.201"])
        self.assertIn("had not used this TLS client before and came with it within 60 seconds, while %s was refused"
                      % clients.label(PYTHON), made[0]["why"])
        self.assertIn((clients.label(GO), "block"), self.enforced[-1])
        # The addresses themselves raised nothing and are not blocked one by one.
        self.assertEqual(len([a for a in g.actions() if "client" not in a]), 3)

    def test_with_no_client_refused_requests_that_raise_nothing_lead_to_nothing(self):
        g = self.gate()
        self.assertEqual(self.arrive(g, 10), [])
        self.burst(g, 2)
        self.assertEqual(self.arrive(g, 10, first=80), [])
        self.assertEqual(self.refusals(g), [])
        # And what came before the refusal is not counted afterwards.
        self.burst(g, first=3)
        self.now += 120
        self.assertEqual(self.arrive(g, 2, first=90), [])

    def test_a_regular_of_the_other_client_is_not_the_attacker_arriving(self):
        g = self.gate(regulars={GO: ["203.0.113.60", "203.0.113.61"]})
        self.burst(g)
        self.assertEqual(self.arrive(g, 4), [])     # two regulars and two that are new
        self.assertEqual(len(self.arrive(g, 1, first=70)), 1)
        self.assertEqual(self.refusals(g)[-1]["seen_from"], ["203.0.113.62", "203.0.113.63", "203.0.113.70"])

    def test_addresses_that_arrive_over_more_than_a_minute_are_not_taken_together(self):
        g = self.gate()
        self.burst(g)
        for last in (60, 61, 62, 63):
            self.now += 31
            self.assertEqual(self.arrive(g, 1, first=last), [])

    def test_a_browser_a_protected_address_and_the_refused_client_itself_are_passed_over(self):
        g = self.gate(protected=["203.0.113.64/30"])
        self.burst(g)
        self.assertEqual(self.arrive(g, 5, client=CHROME), [])
        self.assertEqual(self.arrive(g, 5, client=""), [])
        self.assertEqual(self.arrive(g, 4, first=64), [])
        self.assertEqual(self.arrive(g, 5, client=PYTHON, first=80), [])
        self.assertEqual(len(self.refusals(g)), 1)

    def test_another_client_that_the_sites_visitors_use_is_left_alone(self):
        g = self.gate(regulars={GO: self.MANY})
        self.burst(g)
        self.assertEqual(self.arrive(g, 5), [])
        self.assertEqual(self.audit()[-1]["src"], clients.label(GO))
        self.assertIn("more than 100 addresses", self.audit()[-1]["why"])
        self.now += 600
        self.assertEqual(self.arrive(g, 5, first=80), [])
        self.assertEqual([e["event"] for e in self.audit()].count("skipped"), 1)

    def test_the_cap_on_clients_holds_for_the_next_tools_as_well(self):
        g = self.gate()
        self.burst(g)
        for number in range(5):
            self.arrive(g, client="AES%d-SHA" % number, first=60 + 10 * number)
        self.assertEqual(len(self.refusals(g)), 4)

    def test_a_watcher_that_starts_while_a_client_is_refused_carries_on(self):
        self.burst(self.gate())
        g = self.gate(regulars={GO: ["203.0.113.60"]})
        g.sync()
        self.assertEqual(self.arrive(g, 3), [])     # one of the three turns out to be a regular
        self.assertEqual(len(self.arrive(g, 1, first=70)), 1)
        self.assertEqual(self.refusals(g)[-1]["seen_from"], ["203.0.113.61", "203.0.113.62", "203.0.113.70"])

    def test_shadow_mode_records_the_next_tool_as_well(self):
        g = self.gate(actions="shadow")
        self.burst(g)
        made = self.arrive(g)
        self.assertEqual((made[0]["state"], made[0]["shadow"]), ("shadow", True))
        self.assertEqual(self.enforced, [[]])

    def test_switched_off_no_next_tool_is_looked_for(self):
        on = self.gate()
        self.burst(on)
        off = self.gate(moving_client="none")
        off.sync()
        self.assertEqual(self.arrive(off, 5), [])


class TurningActionsOn(GateCase):
    """A shadow period, and then the same state file with actions on."""

    def test_what_shadow_mode_recorded_does_not_stand_in_for_an_action(self):
        recorded = self.gate(actions="shadow").consider(ATTACKER, finding("canary"))
        self.assertEqual(recorded["state"], "shadow")
        # The watcher starts again with actions on, and the address comes back.
        action = self.gate().consider(ATTACKER, finding("canary"))
        self.assertEqual((action["kind"], action["state"]), ("block", "active"))
        self.assertEqual(self.enforced[-1], [(ATTACKER, "block")])
        self.assertEqual([a["state"] for a in self.gate().actions()], ["replaced", "active"])

    def test_what_shadow_mode_recorded_does_not_use_up_the_cap(self):
        shadow = self.gate(actions="shadow", cap_per_hour=2)
        shadow.consider("203.0.113.1", finding("canary"))
        shadow.consider("203.0.113.2", finding("canary"))
        self.assertIsNone(shadow.consider("203.0.113.3", finding("canary")))
        self.assertIsNotNone(self.gate(cap_per_hour=2).consider(ATTACKER, finding("canary")))

    def test_shadow_mode_takes_nothing_away_from_an_action_in_force(self):
        self.gate().consider(ATTACKER, finding("scanner-user-agent"))
        shadow = self.gate(actions="shadow")
        recorded = shadow.consider(ATTACKER, finding("canary"))
        self.assertEqual((recorded["kind"], recorded["state"]), ("block", "shadow"))
        self.assertEqual(self.enforced[-1], [(ATTACKER, "slow")])
        self.assertEqual(sorted((a["kind"], a["state"]) for a in shadow.actions()),
                         [("block", "shadow"), ("slow", "active")])


class Housekeeping(GateCase):
    def test_an_ended_action_leaves_the_state_file_after_a_day_and_its_id_is_not_reused(self):
        g = self.gate()
        first = g.consider(ATTACKER, finding("canary"))
        g.undo(first["id"])
        self.now += 23 * 3600
        g.sync()
        self.assertEqual([a["state"] for a in g.actions()], ["undone"])
        self.now += 2 * 3600
        g.sync()
        self.assertEqual(g.actions(), [])
        second = g.consider(ATTACKER, finding("canary"))
        self.assertEqual(second["id"], first["id"] + 1)
        self.assertEqual([e["id"] for e in self.audit() if e["event"] == "action"], [first["id"], second["id"]])


    def test_an_open_action_on_a_single_ipv6_address_from_an_older_watcher_goes_by_its_64(self):
        state = os.path.join(self.folder.name, "state.json")
        with open(state, "w") as handle:
            json.dump({"next_id": 3, "actions": [
                {"id": 1, "src": "2001:db8:1:2::9", "kind": "block", "signal": "canary", "why": "x",
                 "state": "active", "created": 900.0, "expires": 90000.0},
                {"id": 2, "src": "client-4c53af1c", "kind": "block", "client": PYTHON, "signal": "moving-client",
                 "why": "x", "seen_from": [], "except": ["2001:db8:5::1"], "state": "active", "created": 900.0,
                 "expires": 90000.0}]}, handle)
        g = self.gate()
        self.assertEqual([a["src"] for a in g.actions()], ["2001:db8:1:2::/64", "client-4c53af1c"])
        g.sync()
        self.assertEqual(self.enforced[-1], [("2001:db8:1:2::/64", "block"), ("client-4c53af1c", "block")])
        with open(state) as handle:
            self.assertEqual(json.load(handle)["actions"][0]["src"], "2001:db8:1:2::/64")
        # A request from another address of the /64 finds the action there and starts no second one.
        self.assertIsNone(g.consider("2001:db8:1:2::/64", finding("canary")))


class TwoProcesses(GateCase):
    def test_an_undo_from_the_command_line_reaches_the_watchers_proxy(self):
        watcher = self.gate()
        action = watcher.consider(ATTACKER, finding("canary"))
        command_line = self.gate()
        command_line.undo(action["id"])
        self.enforced.clear()
        watcher.sync()
        self.assertEqual(self.enforced, [[]])

    def test_a_failed_reload_is_tried_again(self):
        calls = []

        def failing(actions):
            calls.append(len(actions))
            if len(calls) == 1:
                raise OSError("nginx is not running")

        g = gate.Gate(dict(gate.DEFAULTS, actions="on"), os.path.join(self.folder.name, "state.json"),
                      os.path.join(self.folder.name, "audit.log"), enforce=failing, clock=lambda: self.now)
        g.consider(ATTACKER, finding("canary"))
        self.assertIn("nginx is not running", g.problem)
        g.sync()
        self.assertEqual(calls, [1], "no second try within ten seconds")
        self.now += gate.RETRY_SECONDS
        g.sync()
        self.assertIsNone(g.problem)
        self.assertEqual(calls, [1, 1])

    def test_a_reload_that_keeps_failing_is_written_to_the_audit_log_once(self):
        def failing(actions):
            raise OSError("nginx is not running")

        g = gate.Gate(dict(gate.DEFAULTS, actions="on"), os.path.join(self.folder.name, "state.json"),
                      os.path.join(self.folder.name, "audit.log"), enforce=failing, clock=lambda: self.now)
        g.consider(ATTACKER, finding("canary"))
        for _ in range(3):
            self.now += gate.RETRY_SECONDS
            g.sync()
        self.assertEqual([e["event"] for e in self.audit()], ["finding", "action", "enforce-failed"])


class Profile(GateCase):
    def write(self, settings):
        path = os.path.join(self.folder.name, "profile.json")
        with open(path, "w") as handle:
            json.dump(settings, handle)
        return path

    def test_defaults_are_shadow_mode(self):
        self.assertEqual(gate.load_profile(self.write({}))["actions"], "shadow")

    def test_actions_on_needs_somewhere_to_carry_them_out(self):
        with self.assertRaises(ValueError):
            gate.load_profile(self.write({"actions": "on"}))

    def test_the_nginx_section_needs_a_map_file_and_a_reload_command(self):
        with self.assertRaises(ValueError):
            gate.load_profile(self.write({"nginx": {"map_file": "/etc/nginx/hlin/actors.map", "reload": "nginx -s reload"}}))
        profile = gate.load_profile(self.write({"nginx": {"map_file": "/etc/nginx/hlin/actors.map",
                                                           "reload": ["nginx", "-s", "reload"]}}))
        self.assertEqual(profile["actions"], "shadow")

    def test_the_nftables_section_may_be_empty_or_name_a_command(self):
        for section in ({}, {"command": ["docker", "exec", "-i", "box", "nft", "-f", "-"]}):
            profile = gate.load_profile(self.write({"actions": "on", "nftables": section}))
            self.assertEqual(profile["nftables"], section)
        for section in ({"command": "nft -f -"}, {"command": []}, {"table": "inet other"}, ["nft"]):
            with self.assertRaisesRegex(ValueError, "nftables"):
                gate.load_profile(self.write({"nftables": section}))

    def test_a_playbook_row_has_to_name_a_real_signal_and_a_real_action(self):
        with self.assertRaisesRegex(ValueError, "tls-mismatch"):
            gate.load_profile(self.write({"playbook": {"tls-mismatch": "slow"}}))
        with self.assertRaisesRegex(ValueError, "tarpit"):
            gate.load_profile(self.write({"playbook": {"canary": "tarpit"}}))

    def test_alerts_can_ask_for_findings_from_a_confidence_up(self):
        webhook = "https://hooks.example/secret"
        profile = gate.load_profile(self.write({"alerts": {"webhook": webhook, "findings": "medium"}}))
        self.assertEqual(profile["alerts"]["findings"], "medium")
        with self.assertRaisesRegex(ValueError, '"high", "medium" or "note"'):
            gate.load_profile(self.write({"alerts": {"webhook": webhook, "findings": "all"}}))
        with self.assertRaisesRegex(ValueError, "finding"):
            gate.load_profile(self.write({"alerts": {"webhook": webhook, "finding": "medium"}}))

    def test_a_misspelt_setting_is_refused(self):
        with self.assertRaises(ValueError):
            gate.load_profile(self.write({"aproval": True}))


class NginxMap(unittest.TestCase):
    def test_one_line_per_action(self):
        text = nginx.actors_map([{"src": "198.51.100.5", "kind": "block"}, {"src": "2001:db8:1:2::/64", "kind": "slow"}])
        self.assertEqual(text.splitlines()[1:], ["198.51.100.5 block;", "2001:db8:1:2::/64 slow;"])

    def test_two_actions_on_one_actor_give_one_line_and_the_block_is_the_one_kept(self):
        # nginx warns about a network named twice and keeps one of the lines.
        for kinds in (("slow", "block"), ("block", "slow")):
            text = nginx.actors_map([{"src": "2001:db8:1:2::/64", "kind": kind} for kind in kinds])
            self.assertEqual(text.splitlines()[1:], ["2001:db8:1:2::/64 block;"])

    def test_no_wider_network_and_no_single_ipv6_address_is_a_line(self):
        for src in ("198.51.100.0/24", "0.0.0.0/0", "2001:db8::/32", "::/0", "2001:db8:1:2::9"):
            with self.assertRaises(ValueError, msg=src):
                nginx.actors_map([{"src": src, "kind": "block"}])

    def test_only_an_address_can_reach_nginxs_configuration(self):
        with self.assertRaises(ValueError):
            nginx.actors_map([{"src": "198.51.100.5 block; } server {", "kind": "slow"}])

    def test_the_refusal_of_a_client_is_not_a_line_in_the_map_of_addresses(self):
        text = nginx.actors_map([{"src": clients.label(PYTHON), "kind": "block", "client": PYTHON, "except": []},
                                 {"src": "198.51.100.5", "kind": "slow"}])
        self.assertEqual(text.splitlines()[1:], ["198.51.100.5 slow;"])

    def test_the_enforcer_writes_the_refused_clients_and_who_stays_served_beside_the_map(self):
        with tempfile.TemporaryDirectory() as folder:
            refusal = {"src": clients.label(PYTHON), "kind": "block", "client": PYTHON, "except": ["203.0.113.8"]}
            enforce = nginx.enforcer({"map_file": os.path.join(folder, "actors.map"),
                                      "reload": ["sh", "-c", "echo x >> %s/reloads" % folder]}, ["127.0.0.0/8"])
            enforce([refusal, {"src": "198.51.100.5", "kind": "block"}])
            with open(os.path.join(folder, "clients.map")) as handle:
                self.assertIn('"~^%s$" block;' % PYTHON, handle.read())
            with open(os.path.join(folder, "exempt.map")) as handle:
                self.assertEqual(handle.read().splitlines()[1:], ["127.0.0.0/8 1;", "203.0.113.8/32 1;"])
            with open(os.path.join(folder, "actors.map")) as handle:
                self.assertEqual(handle.read().splitlines()[1:], ["198.51.100.5 block;"])
            enforce([refusal, {"src": "198.51.100.5", "kind": "block"}])
            with open(os.path.join(folder, "reloads")) as handle:
                self.assertEqual(len(handle.readlines()), 1)     # one reload for the three files, none for no change
            enforce([{"src": "198.51.100.5", "kind": "block"}])
            with open(os.path.join(folder, "clients.map")) as handle:
                self.assertNotIn("block;", handle.read())
            with open(os.path.join(folder, "exempt.map")) as handle:
                self.assertEqual(handle.read().splitlines()[1:], ["127.0.0.0/8 1;"])

    def test_the_enforcer_writes_the_marks_nginx_is_to_refuse_by_itself(self):
        with tempfile.TemporaryDirectory() as folder:
            settings = {"map_file": os.path.join(folder, "actors.map"), "reload": ["sh", "-c", "echo x >> %s/reloads" % folder]}
            nginx.enforcer(settings, [], ["spa-api-recon"])([])
            with open(os.path.join(folder, "marks.map")) as handle:
                self.assertEqual(handle.read().splitlines()[1:], ['"~spa\\-api\\-recon" block;'])
            nginx.enforcer(settings, [], ["spa-api-recon"])([])
            with open(os.path.join(folder, "reloads")) as handle:
                self.assertEqual(len(handle.readlines()), 1)
            # A profile that no longer has nginx refuse the mark takes it out again.
            nginx.enforcer(settings, [], [])([])
            with open(os.path.join(folder, "marks.map")) as handle:
                self.assertEqual(handle.read().splitlines()[1:], [])
            with open(os.path.join(folder, "reloads")) as handle:
                self.assertEqual(len(handle.readlines()), 2)

    def test_a_mark_is_matched_as_text_and_cannot_end_its_line(self):
        self.assertEqual(nginx.marks_map(['a.b"; } server {']).splitlines()[1:],
                         ['"~a\\.b\\";\\ \\}\\ server\\ \\{" block;'])

    def test_the_marks_are_refused_only_where_the_gate_would_block_for_them(self):
        def profile(**settings):
            return dict(gate.DEFAULTS, **settings)

        self.assertEqual(gate.refused_marks(profile(actions="on")), ("spa-api-recon",))
        self.assertEqual(gate.refused_marks(profile(actions="shadow")), ())
        self.assertEqual(gate.refused_marks(profile(actions="on", playbook={"artex-user-agent": "slow"})), ())
        self.assertEqual(gate.refused_marks(profile(actions="on", playbook={"artex-user-agent": "none"})), ())

    def test_a_reload_that_fails_takes_the_refused_client_back_out_of_the_files(self):
        with tempfile.TemporaryDirectory() as folder:
            nginx.write_files(folder)
            refusal = {"src": clients.label(PYTHON), "kind": "block", "client": PYTHON, "except": ["203.0.113.8"]}
            with self.assertRaises(OSError):
                self.counting(folder, then="exit 1")([refusal])
            for name in ("clients.map", "exempt.map", "actors.map"):
                with open(os.path.join(folder, name)) as handle:
                    self.assertEqual(handle.read().splitlines()[1:], [], name)

    def test_the_enforcer_writes_the_map_and_runs_the_reload(self):
        with tempfile.TemporaryDirectory() as folder:
            map_file = os.path.join(folder, "actors.map")
            marker = os.path.join(folder, "reloaded")
            enforce = nginx.enforcer({"map_file": map_file, "reload": ["touch", marker]})
            enforce([{"src": "198.51.100.5", "kind": "slow"}])
            with open(map_file) as handle:
                self.assertIn("198.51.100.5 slow;", handle.read())
            self.assertTrue(os.path.exists(marker))

    def counting(self, folder, then="true"):
        """An enforcer whose reload command leaves a mark each time it runs."""
        self.marks = os.path.join(folder, "reloads")
        return nginx.enforcer({"map_file": os.path.join(folder, "actors.map"),
                               "reload": ["sh", "-c", "echo x >> %s; %s" % (self.marks, then)]})

    def reloads(self):
        with open(self.marks) as handle:
            return len(handle.readlines())

    def test_a_list_nginx_already_has_does_not_reload_it(self):
        with tempfile.TemporaryDirectory() as folder:
            slowed = [{"src": "198.51.100.5", "kind": "slow"}]
            self.counting(folder)(slowed)
            self.counting(folder)(slowed)       # as a second process would
            self.assertEqual(self.reloads(), 1)
            self.counting(folder)([])
            self.assertEqual(self.reloads(), 2)

    def test_a_fresh_folder_already_holds_the_empty_list(self):
        with tempfile.TemporaryDirectory() as folder:
            nginx.write_files(folder)
            self.counting(folder)([])
            self.assertFalse(os.path.exists(self.marks))

    def test_a_reload_that_fails_leaves_the_list_nginx_still_has(self):
        with tempfile.TemporaryDirectory() as folder:
            map_file = os.path.join(folder, "actors.map")
            with self.assertRaises(OSError):
                self.counting(folder, then="exit 1")([{"src": "198.51.100.5", "kind": "slow"}])
            self.assertFalse(os.path.exists(map_file))

            self.counting(folder)([{"src": "198.51.100.5", "kind": "slow"}])
            with self.assertRaises(OSError):
                self.counting(folder, then="exit 1")([{"src": "198.51.100.5", "kind": "block"}])
            with open(map_file) as handle:
                self.assertIn("198.51.100.5 slow;", handle.read())
            # So the next try has something to hand over, and does.
            self.counting(folder)([{"src": "198.51.100.5", "kind": "block"}])
            with open(map_file) as handle:
                self.assertIn("198.51.100.5 block;", handle.read())
            # The files for refused clients and marks are written with it, and no file is left half made.
            self.assertEqual(sorted(os.listdir(folder)),
                             ["actors.map", "clients.map", "exempt.map", "marks.map", "reloads"])

    def test_the_files_for_nginx_are_written_and_an_existing_map_is_kept(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(nginx.write_files(folder),
                             ["http.conf", "server.conf", "actors.map", "clients.map", "exempt.map", "marks.map"])
            with open(os.path.join(folder, "actors.map"), "w") as handle:
                handle.write("198.51.100.5 block;\n")
            self.assertEqual(nginx.write_files(folder), ["http.conf", "server.conf"])
            with open(os.path.join(folder, "actors.map")) as handle:
                self.assertEqual(handle.read(), "198.51.100.5 block;\n")

    def test_a_file_is_replaced_whole_and_stays_readable_by_nginx(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "server.conf")
            nginx.write_whole(path, "first\n")
            before = os.stat(path).st_ino
            nginx.write_whole(path, "second\n")
            with open(path) as handle:
                self.assertEqual(handle.read(), "second\n")
            # A new file took the old one's place, so a reader that had the old
            # one open still has all of it.
            self.assertNotEqual(os.stat(path).st_ino, before)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)
            self.assertEqual(os.listdir(folder), ["server.conf"])

    def test_the_files_name_the_folder_as_nginx_sees_it(self):
        with tempfile.TemporaryDirectory() as folder:
            nginx.write_files(folder, "/opt/nginx/conf/aa/")
            for name in ("http.conf", "server.conf"):
                with open(os.path.join(folder, name)) as handle:
                    text = handle.read()
                self.assertIn("/opt/nginx/conf/aa/", text)
                self.assertNotIn("/etc/nginx/hlin", text)

    def test_a_reload_that_fails_says_what_nginx_said(self):
        with tempfile.TemporaryDirectory() as folder:
            enforce = nginx.enforcer({"map_file": os.path.join(folder, "actors.map"),
                                      "reload": ["sh", "-c", "echo 'nginx: [emerg] no such file' >&2; exit 1"]})
            with self.assertRaisesRegex(OSError, "no such file"):
                enforce([])


if __name__ == "__main__":
    unittest.main()
