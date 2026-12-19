"""The report on one address: what it was sent, what it was refused, and in what order."""
import gzip
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from hlin import canary, events, incident
from hlin.sessions import Sessions

DATA = Path(__file__).parent / "data"
REPO = Path(__file__).parent.parent
ATTACKER = "198.51.100.5"


def line(path, when=1000.0, status=200, size=100, agent="curl/7.88.1", method="GET", src=ATTACKER):
    return ('{"ts":%f,"src":"%s","sport":"1","method":"%s","proto":"HTTP/1.1","host":"h","uri":"%s","status":"%d",'
            '"bytes_in":50,"bytes_out":%d,"rt":0.0,"ua":"%s","tls":""}' % (when, src, method, path, status, size, agent))


def request(*args, **kwargs):
    return events.parse_request(line(*args, **kwargs))


class WhatItWasSent(unittest.TestCase):
    def test_one_answer_for_many_paths_is_the_sites_answer_to_any_path(self):
        # A single-page site answers a path it does not know with its front page.
        shell = [request(path, size=75111) for path in ("/", "/.env", "/backup.sql")]
        real = [request("/api/Users/", size=14386)]
        any_path = incident.any_path_answers(shell + real)
        self.assertEqual(any_path, {(200, 75111)})
        self.assertEqual(incident.given(shell + real, any_path), [("GET", "/api/Users/", 1, 14386)])

    def test_two_paths_with_one_large_answer_are_one_document_and_two_small_ones_are_not(self):
        large = [request("/js/main.js", size=9032), request("/js/vendor.js", size=9032)]
        small = [request("/api/a", size=2), request("/api/b", size=2)]
        self.assertEqual(incident.any_path_answers(large + small), {(200, 9032)})

    def test_refusals_and_empty_answers_are_not_something_it_was_sent(self):
        requests = [request("/admin", status=403, size=150), request("/ping", status=204, size=0),
                    request("/api/config", size=500), request("/api/config", size=900)]
        self.assertEqual(incident.given(requests, set()), [("GET", "/api/config", 2, 900)])

    def test_what_hlin_planted_is_marked_as_its_own(self):
        planted = canary.load('{"script_path": "/assets/routes.0a0a0a0a.js", "routes": ["/rest/keys"], '
                              '"chunks": ["/assets/494.0b0b0b0b.js", "/assets/admin.0b0b0b0b.js"], "chunk_id": 494}')
        requests = [request("/assets/routes.0a0a0a0a.js", size=614), request("/assets/routes.0a0a0a0a.js", size=614),
                    request("/assets/494.0b0b0b0b.js", size=59), request("/main.js", size=9032)]
        text = "\n".join(incident.describe(ATTACKER, requests, planted=planted))
        self.assertIn("GET  /assets/routes.0a0a0a0a.js  (2 times)  (hlin's canary script)", text)
        self.assertIn("GET  /assets/494.0b0b0b0b.js  (hlin's script that nothing loads)", text)
        self.assertIn("GET  /main.js\n", text)
        self.assertNotIn("hlin's", "\n".join(incident.describe(ATTACKER, requests)))

    def test_what_was_refused_is_counted_by_path(self):
        requests = [request("/rest/user/login", status=401, method="POST")] * 3 + [request("/x", status=500)]
        self.assertEqual(incident.refused(requests),
                         [(401, "POST", "/rest/user/login", 3), (500, "GET", "/x", 1)])


class InOrder(unittest.TestCase):
    def test_a_scanners_burst_is_one_run(self):
        burst = [request("/%d" % n, when=1000 + n / 100, agent="Fuzz Faster U Fool v2.3.0") for n in range(50)]
        later = [request("/", when=1010.0, agent="Fuzz Faster U Fool v2.3.0")]
        other = [request("/", when=1010.5)]
        self.assertEqual([len(run) for run in incident.runs(burst + later + other)], [50, 1, 1])

    def test_the_ffuf_requests_from_the_range_are_one_line_with_their_answers(self):
        requests = list(events.read((DATA / "access.ffuf.log").read_text().splitlines(), events.parse_request))
        sessions = Sessions()
        sessions.feed(requests)
        text = "\n".join(incident.describe(ATTACKER, requests, sessions.by_src[ATTACKER].findings.values()))
        self.assertIn("6 requests in 0.1 s  [Fuzz Faster U Fool v2.3.0]", text)
        self.assertIn("5 requests for 5 paths got what the site answers to any path (11,945 bytes)", text)
        self.assertIn("for /sitemap.xml, /robots.txt, /README.md, /.git/HEAD and 2 more paths", text)
        self.assertIn("HIGH   User-Agent is the stock one of ffuf", text)

    def test_an_attackers_text_is_printed_safely(self):
        requests = [request("/a", agent="x\\u001b[2Jy")]
        text = "\n".join(incident.describe(ATTACKER, requests))
        self.assertTrue(all(part.isprintable() for part in text.split("\n")), text)
        self.assertIn("\\x1b[2J", text)

    def test_what_hlin_did_is_shown_from_the_audit_log(self):
        audit = [{"ts": 1001.0, "event": "action", "src": ATTACKER, "kind": "block", "state": "active", "expires": 87401.0},
                 {"ts": 1002.0, "event": "undone", "src": ATTACKER, "id": 1}]
        text = "\n".join(incident.describe(ATTACKER, [request("/a")], audit=audit))
        self.assertIn("block, until 1970-01-02 00:16:41 UTC", text)
        self.assertIn("action 1 undone", text)

    def test_the_refusal_of_its_tls_client_is_shown_too(self):
        refusal = {"ts": 1001.0, "event": "action", "src": "client-2268e9ba", "kind": "block", "client": "AES128-SHA",
                   "seen_from": [ATTACKER], "except": [], "state": "active", "expires": 4601.0}
        text = "\n".join(incident.describe(ATTACKER, [request("/a")], audit=[refusal]))
        self.assertIn("refused its TLS client from every address, as client-2268e9ba, until 1970-01-01 01:16:41 UTC", text)
        text = "\n".join(incident.describe(ATTACKER, [request("/a")], audit=[dict(refusal, state="shadow")]))
        self.assertIn("would refuse its TLS client from every address, as client-2268e9ba", text)
        skipped = {"ts": 1001.0, "event": "skipped", "src": "client-2268e9ba", "seen_from": [ATTACKER],
                   "why": "more than 100 addresses have used this TLS client and raised nothing"}
        text = "\n".join(incident.describe(ATTACKER, [request("/a")], audit=[skipped]))
        self.assertIn("its TLS client is not refused: more than 100 addresses", text)


class Command(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.old = os.path.join(self.folder.name, "access.log.2.gz")
        self.new = os.path.join(self.folder.name, "access.log")
        # 2026-12-18 at 21:00 and at 23:00 UTC
        with gzip.open(self.old, "wt") as handle:
            handle.write(line("/rest/admin/application-configuration", when=1797627600.0, size=21730) + "\n")
            handle.write(line("/shop", when=1797627601.0, src="198.51.100.128") + "\n")
        with open(self.new, "w") as handle:
            handle.write(line("/api/Users/", when=1797634800.0, size=14386) + "\n")

    def incident(self, *words):
        return subprocess.run([sys.executable, "-m", "hlin", "incident"] + list(words)
                              + ["--access-log", self.old, self.new], cwd=str(REPO), capture_output=True, text=True)

    def test_it_reads_a_rotated_and_compressed_log_with_the_current_one(self):
        done = self.incident(ATTACKER)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("%s: 2 requests, 2026-12-18 21:00:00 to 2026-12-18 23:00:00 UTC" % ATTACKER, done.stdout)
        self.assertIn("21,730 bytes  GET  /rest/admin/application-configuration", done.stdout)
        self.assertNotIn("/shop", done.stdout)

    def test_since_leaves_out_what_came_before(self):
        done = self.incident(ATTACKER, "--since", "2026-12-18 22:00")
        self.assertIn("%s: 1 request," % ATTACKER, done.stdout)
        self.assertNotIn("application-configuration", done.stdout)

    def test_until_leaves_out_what_came_after(self):
        done = self.incident(ATTACKER, "--until", "2026-12-18 22:00:00")
        self.assertIn("%s: 1 request," % ATTACKER, done.stdout)
        self.assertNotIn("/api/Users/", done.stdout)

    def test_the_refusal_of_a_tls_client_is_in_the_report_of_each_address_it_kept_out(self):
        ciphers = "TLS_AES_256_GCM_SHA384:AES128-SHA"
        with open(self.new, "a") as handle:
            for src, when in (("203.0.113.1", 1797634900.0), ("203.0.113.7", 1797635000.0),
                              ("203.0.113.8", 1797635000.0), ("203.0.113.9", 1797640000.0)):
                handle.write(line("/api/Users/", when=when, status=403, src=src)[:-1] + ',"ciphers":"%s"}\n' % ciphers)
        profile = os.path.join(self.folder.name, "profile.json")
        with open(profile, "w") as handle:
            handle.write("{}")
        with open(os.path.join(self.folder.name, "audit.log"), "w") as handle:
            handle.write(json.dumps({"ts": 1797634901.0, "event": "action", "id": 4, "src": "client-0a1b2c3d",
                                     "kind": "block", "client": ciphers, "seen_from": ["203.0.113.1"],
                                     "except": ["203.0.113.8"], "state": "active", "expires": 1797638501.0}) + "\n")
        said = "refused its TLS client from every address, as client-0a1b2c3d"
        # One of the addresses that set it off, and one that came with the client while it was refused.
        self.assertIn(said, self.incident("203.0.113.1", "--profile", profile).stdout)
        self.assertIn(said, self.incident("203.0.113.7", "--profile", profile).stdout)
        # A regular of the client was served, and so was an address that came after the hour.
        self.assertNotIn(said, self.incident("203.0.113.8", "--profile", profile).stdout)
        self.assertNotIn(said, self.incident("203.0.113.9", "--profile", profile).stdout)

    def test_an_address_with_no_requests_says_so(self):
        self.assertIn("203.0.113.1: no requests in the log", self.incident("203.0.113.1").stdout)

    def test_something_that_is_not_an_address_is_refused(self):
        done = self.incident("shop.example")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("does not appear to be an IPv4 or IPv6 address", done.stderr)


if __name__ == "__main__":
    unittest.main()
