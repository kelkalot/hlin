"""The TLS client behind a request, and who its regulars are."""
import json
import os
import tempfile
import unittest

from hlin import clients

# As nginx's $ssl_ciphers gave them in the range: Python and curl offer the
# first, and Chrome's begins with a value that changes with every connection.
PYTHON = ("TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:"
          "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384")
GO = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:TLS_AES_128_GCM_SHA256"
CHROME = "0x1a1a:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:ECDHE-ECDSA-AES128-GCM-SHA256"

NOW = 100000.0
EARLIER = NOW - clients.REGULAR_SECONDS - 60


def entry(src, when, ciphers=PYTHON, status="200"):
    return json.dumps({"ts": when, "src": src, "status": status, "ciphers": ciphers}, separators=(",", ":")) + "\n"


class Usable(unittest.TestCase):
    def test_a_list_nginx_logged_stands_for_a_client(self):
        self.assertTrue(clients.usable(PYTHON))
        self.assertTrue(clients.usable("0x00ff:AES128-SHA"))

    def test_plain_http_and_an_old_log_give_none(self):
        self.assertFalse(clients.usable(""))

    def test_a_list_with_a_random_value_cannot_be_matched(self):
        for where in (CHROME, "AES128-SHA:0xdada:AES256-SHA", "AES128-SHA:0x0a0a"):
            self.assertFalse(clients.usable(where), where)

    def test_only_cipher_names_reach_nginxs_configuration(self):
        for text in ('AES128-SHA" block; } server {', "AES128-SHA AES256-SHA", "AES128-SHA;", "AES128-SHA\n", "~.*",
                     "AES128-SHA:", "A" * (clients.LONGEST + 1)):
            self.assertFalse(clients.usable(text), text)

    def test_a_client_has_a_short_name_that_stays_the_same(self):
        self.assertEqual(clients.label(PYTHON), clients.label(PYTHON))
        self.assertNotEqual(clients.label(PYTHON), clients.label(GO))
        self.assertRegex(clients.label(PYTHON), r"^client-[0-9a-f]{8}$")


class Regulars(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.log = os.path.join(folder.name, "access.log")

    def write(self, *lines, path=None):
        with open(path or self.log, "w") as handle:
            handle.writelines(lines)

    def test_an_address_that_used_the_client_half_an_hour_before_is_a_regular(self):
        self.write(entry("203.0.113.8", EARLIER), entry("203.0.113.9", EARLIER + 1, GO),
                   entry("203.0.113.10", NOW - 5), entry("2001:db8::1", EARLIER + 2))
        self.assertEqual(clients.regulars([self.log], NOW),
                         {PYTHON: {"203.0.113.8", "2001:db8::/64"}, GO: {"203.0.113.9"}})

    def test_an_address_hlin_has_acted_on_is_no_regular(self):
        self.write(entry("203.0.113.8", EARLIER), entry("203.0.113.9", EARLIER))
        self.assertEqual(clients.regulars([self.log], NOW, flagged=["203.0.113.9"]), {PYTHON: {"203.0.113.8"}})

    def test_an_address_that_was_only_ever_refused_is_no_regular(self):
        # nginx answers a refused client with 403. The edge logs the status in quotes, older logs as a number.
        self.write(entry("203.0.113.8", EARLIER, status="403"), entry("203.0.113.9", EARLIER, status=403),
                   entry("203.0.113.10", EARLIER, status="403"), entry("203.0.113.10", EARLIER + 1, status="404"))
        self.assertEqual(clients.regulars([self.log], NOW), {PYTHON: {"203.0.113.10"}})

    def test_a_log_that_starts_too_late_knows_no_regulars(self):
        self.write(entry("203.0.113.8", NOW - 60))
        told = []
        with self.assertRaises(clients.TooYoung):
            clients.regulars([self.log], NOW, reading=told.append)
        self.assertEqual(told, [])      # the first line was enough to know

    def test_no_log_knows_no_regulars(self):
        with self.assertRaises(clients.TooYoung):
            clients.regulars([self.log], NOW)
        self.write("")
        with self.assertRaises(clients.TooYoung):
            clients.regulars([self.log], NOW)

    def test_no_more_regulars_are_collected_than_it_takes_to_call_a_client_common(self):
        self.write(*[entry("203.0.%d.%d" % (third, last), EARLIER) for third in (113, 114) for last in range(1, 101)])
        self.assertEqual(len(clients.regulars([self.log], NOW)[PYTHON]), clients.COMMON + 1)

    def test_a_browser_whose_list_changes_and_a_request_without_one_have_no_regulars(self):
        self.write(entry("203.0.113.8", EARLIER, CHROME), entry("203.0.113.9", EARLIER, ""),
                   entry("203.0.113.10", EARLIER, 'x" block; }'))
        self.assertEqual(clients.regulars([self.log], NOW), {})

    def test_made_up_lists_cannot_fill_the_readers_memory(self):
        self.write(*[entry("203.0.113.8", EARLIER, "AES%d-SHA" % number) for number in range(clients.CLIENTS + 50)])
        self.assertEqual(len(clients.regulars([self.log], NOW)), clients.CLIENTS)

    def test_the_log_put_away_by_logrotate_is_read_first(self):
        self.assertEqual(clients.logs_behind(self.log), [self.log])
        self.write(entry("203.0.113.8", EARLIER), path=self.log + ".1")
        self.write(entry("203.0.113.9", NOW - 5))
        self.assertEqual(clients.logs_behind(self.log), [self.log + ".1", self.log])
        told = []
        self.assertEqual(clients.regulars(clients.logs_behind(self.log), NOW, reading=told.append),
                         {PYTHON: {"203.0.113.8"}})
        self.assertEqual(told, [NOW])

    def test_a_line_that_is_not_a_request_is_passed_over(self):
        self.write("not json\n", entry("203.0.113.8", EARLIER),
                   '{"ts":"soon","src":"203.0.113.9","ciphers":"%s"}\n' % PYTHON,
                   '{"ts":%r,"src":"an address","ciphers":"%s"}\n' % (EARLIER, PYTHON),
                   # the list in a place where the client could put it itself
                   '{"ts":%r,"src":"203.0.113.11","user_agent":"\\"ciphers\\":\\"%s\\"","ciphers":""}\n' % (EARLIER, PYTHON))
        self.assertEqual(clients.regulars([self.log], NOW), {PYTHON: {"203.0.113.8"}})


class Maps(unittest.TestCase):
    def test_one_line_for_each_client_refused(self):
        text = clients.clients_map([{"client": PYTHON}, {"client": GO}, {"client": PYTHON}])
        self.assertEqual(text.count("block;"), 2)
        self.assertIn('"~^%s$" block;\n' % PYTHON, text)

    def test_what_is_no_list_of_ciphers_is_left_out(self):
        text = clients.clients_map([{"client": 'x" block; } server {'}, {"client": CHROME}])
        self.assertNotIn("block;", text)

    def test_the_protected_list_and_each_clients_regulars_stay_served(self):
        text = clients.exempt_map(["127.0.0.0/8", "::1/128"], [{"client": PYTHON, "except": ["203.0.113.8"]},
                                                              {"client": GO, "except": ["2001:db8::1", "203.0.113.8"]}])
        self.assertEqual(sorted(text.splitlines()[1:]),
                         ["127.0.0.0/8 1;", "2001:db8::1/128 1;", "203.0.113.8/32 1;", "::1/128 1;"])

    def test_only_an_address_can_reach_nginxs_configuration(self):
        with self.assertRaises(ValueError):
            clients.exempt_map([], [{"client": PYTHON, "except": ["203.0.113.8 1; } server {"]}])


if __name__ == "__main__":
    unittest.main()
