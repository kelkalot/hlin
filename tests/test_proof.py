"""That nginx does what it was told, as far as the access log can show."""
import os
import tempfile
import unittest

from anti_artex import events, gate, nginx
from tests.test_gate import finding

ATTACKER = "198.51.100.5"
SINCE = 1000.0


def request(start, status=200, size=4858, seconds=0.02, src=ATTACKER, path="/rest/languages"):
    return events.Request(start=start, src=src, sport=40000, method="GET", host="shop.example", path=path, query="",
                          status=status, bytes_in=40, bytes_out=size, seconds=seconds, user_agent="curl/7.88.1",
                          proto="HTTP/1.1", tls="TLSv1.3")


class OneRequest(unittest.TestCase):
    def test_a_blocked_address_that_is_answered_shows_the_block_missing(self):
        self.assertEqual(nginx.shows(request(SINCE + 6), "block", SINCE), "answered GET /rest/languages with status 200")

    def test_a_refusal_shows_the_block_in_place(self):
        self.assertEqual(nginx.shows(request(SINCE + 6, status=403, size=153, seconds=0.0), "block", SINCE), "")

    def test_redirects_and_other_errors_show_nothing_about_a_block(self):
        for status in (301, 302, 400, 401, 404, 408, 499, 500):
            self.assertIsNone(nginx.shows(request(SINCE + 6, status=status), "block", SINCE))

    def test_a_request_from_before_nginx_had_the_action_shows_nothing(self):
        self.assertIsNone(nginx.shows(request(SINCE - 30), "block", SINCE))
        self.assertIsNone(nginx.shows(request(SINCE + 4), "block", SINCE))
        # A slowed download that began before the block and ended two minutes after it.
        self.assertIsNone(nginx.shows(request(SINCE - 1, size=75111, seconds=146.0), "block", SINCE))

    def test_a_large_reply_at_the_rate_set_shows_the_slow_in_place(self):
        # The numbers nginx 1.27 logged for a slowed address in the range.
        self.assertEqual(nginx.shows(request(SINCE + 6, seconds=10.074), "slow", SINCE), "")

    def test_a_large_reply_sent_at_once_shows_the_slow_missing(self):
        shown = nginx.shows(request(SINCE + 6, size=75111, seconds=0.02), "slow", SINCE)
        self.assertEqual(shown, "sent the 75,111 bytes of GET /rest/languages in 0.0 seconds, "
                                "which take 146 at 512 bytes a second")

    def test_a_small_reply_shows_nothing_about_a_slow(self):
        self.assertIsNone(nginx.shows(request(SINCE + 6, size=47, seconds=0.0), "slow", SINCE))
        self.assertIsNone(nginx.shows(request(SINCE + 6, status=401, size=24, seconds=0.0), "slow", SINCE))

    def test_a_path_is_made_safe_to_print(self):
        shown = nginx.shows(request(SINCE + 6, path="/a\x1b[2Jb"), "block", SINCE)
        self.assertEqual(shown, "answered GET /a\\x1b[2Jb with status 200")


class OverTime(unittest.TestCase):
    def setUp(self):
        self.proof = nginx.Proof("/etc/nginx/anti-artex/actors.map")
        self.had = {ATTACKER: ("block", SINCE)}

    def test_it_tells_of_an_action_once(self):
        seen = self.proof.look([request(SINCE + 6), request(SINCE + 7)], self.had)
        self.assertEqual([(src, kind) for src, kind, _, _ in seen], [(ATTACKER, "block")])
        self.assertIn("nginx is not carrying out the block of %s: it answered GET /rest/languages with status 200"
                      % ATTACKER, seen[0][3])
        self.assertIn("/etc/nginx/anti-artex/actors.map", seen[0][3])
        self.assertEqual(self.proof.look([request(SINCE + 8)], self.had), [])
        self.assertEqual(len(self.proof.failing), 1)

    def test_other_addresses_are_not_its_business(self):
        self.assertEqual(self.proof.look([request(SINCE + 6, src="203.0.113.9")], self.had), [])

    def test_a_refusal_afterwards_clears_what_it_shows_as_failing(self):
        self.proof.look([request(SINCE + 6)], self.had)
        self.proof.look([request(SINCE + 60, status=403)], self.had)
        self.assertEqual(self.proof.failing, {})

    def test_it_forgets_an_action_that_has_ended_and_tells_of_the_next(self):
        self.proof.look([request(SINCE + 6)], self.had)
        self.proof.look([], {})
        self.assertEqual(self.proof.failing, {})
        later = {ATTACKER: ("block", SINCE + 100)}
        self.assertEqual(self.proof.look([request(SINCE + 50)], later), [])
        self.assertEqual(len(self.proof.look([request(SINCE + 106)], later)), 1)


class WhatTheGateRemembers(unittest.TestCase):
    """Since when the proxy has had each action."""

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.now = 5000.0
        self.fails = False
        self.gate = gate.Gate(dict(gate.DEFAULTS, actions="on"), os.path.join(self.folder.name, "actions.json"),
                              os.path.join(self.folder.name, "audit.log"), self.enforce, clock=lambda: self.now)

    def enforce(self, actions):
        if self.fails:
            raise OSError("nginx said no")

    def test_an_action_handed_over_is_remembered_with_the_time(self):
        self.gate.consider(ATTACKER, finding("artex-user-agent"))
        self.assertEqual(self.gate.carried_out, {ATTACKER: ("slow", 5000.0)})

    def test_it_keeps_its_time_when_another_address_is_added(self):
        self.gate.consider(ATTACKER, finding("artex-user-agent"))
        self.now = 5100.0
        self.gate.consider("203.0.113.9", finding("secret-file"))
        self.assertEqual(self.gate.carried_out, {ATTACKER: ("slow", 5000.0), "203.0.113.9": ("slow", 5100.0)})

    def test_a_block_that_replaces_a_slow_has_its_own_time(self):
        self.gate.consider(ATTACKER, finding("artex-user-agent"))
        self.now = 5200.0
        self.gate.consider(ATTACKER, finding("canary"))
        self.assertEqual(self.gate.carried_out, {ATTACKER: ("block", 5200.0)})

    def test_an_action_the_proxy_refused_is_not_remembered_until_it_takes_it(self):
        self.fails = True
        self.gate.consider(ATTACKER, finding("canary"))
        self.assertEqual(self.gate.carried_out, {})
        self.fails = False
        self.now = 5000.0 + gate.RETRY_SECONDS + 1
        self.gate.sync()
        self.assertEqual(self.gate.carried_out, {ATTACKER: ("block", self.now)})

    def test_an_action_undone_is_forgotten(self):
        action = self.gate.consider(ATTACKER, finding("canary"))
        self.gate.undo(action["id"])
        self.assertEqual(self.gate.carried_out, {})


if __name__ == "__main__":
    unittest.main()
