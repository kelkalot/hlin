"""Sessions and their findings, on lines recorded in the test range."""
import re
import unittest
from pathlib import Path

from anti_artex import canary, events, sessions as sessions_module
from anti_artex.sessions import Sessions

DATA = Path(__file__).parent / "data"
ATTACKER = "198.51.100.5"
SHOPPERS = ("198.51.100.128", "198.51.100.129")


def sample(name, parse):
    return list(events.read((DATA / name).read_text().splitlines(), parse))


def request(path, src=ATTACKER, sport=40000, agent="curl/7.88.1", start=2000000000.0, method="GET", status=401):
    line = ('{"ts":%f,"src":"%s","sport":%d,"method":"%s","proto":"HTTP/2.0","host":"shop.lab.test","uri":"%s",'
            '"status":%d,"bytes_in":50,"bytes_out":24,"rt":0.0,"ua":"%s","tls":"TLSv1.3"}'
            % (start, src, sport, method, path, status, agent))
    return events.parse_request(line)


class LabSample(unittest.TestCase):
    def setUp(self):
        self.sessions = Sessions()
        self.sessions.feed(sample("access.sample.log", events.parse_request), sample("ssl.sample.log", events.parse_handshake))

    def test_one_session_per_address(self):
        self.assertEqual(set(self.sessions.by_src), {ATTACKER} | set(SHOPPERS))
        self.assertEqual(sum(s.requests for s in self.sessions.by_src.values()), 15)

    def test_shoppers_have_no_findings(self):
        for src in SHOPPERS:
            self.assertEqual(self.sessions.by_src[src].findings, {})

    def test_the_recon_script_is_recognised_by_its_user_agent(self):
        finding = self.sessions.by_src[ATTACKER].findings["artex-user-agent"]
        self.assertEqual(finding.confidence, "high")
        self.assertEqual(finding.count, 5)
        self.assertEqual(len(finding.examples), 3)

    def test_curl_and_the_script_over_a_go_handshake_are_a_mismatch(self):
        finding = self.sessions.by_src[ATTACKER].findings["tls-name-mismatch"]
        # Five requests from the recon script and one from curl.
        self.assertEqual(finding.count, 6)

    def test_without_the_tls_log_there_is_no_mismatch_finding(self):
        sessions = Sessions()
        sessions.feed(sample("access.sample.log", events.parse_request))
        self.assertNotIn("tls-name-mismatch", sessions.by_src[ATTACKER].findings)
        self.assertIn("artex-user-agent", sessions.by_src[ATTACKER].findings)


class Signals(unittest.TestCase):
    def setUp(self):
        self.canary = canary.make("a secret", ["/api/Users/", "/rest/user/login", "/rest/products/search"], count=3)

    def test_a_canary_route_is_a_high_confidence_finding(self):
        sessions = Sessions(self.canary)
        sessions.feed([request(self.canary.routes[0]), request("/rest/user/login")])
        finding = sessions.by_src[ATTACKER].findings["canary"]
        self.assertEqual((finding.confidence, finding.count), ("high", 1))

    def test_fetching_the_canary_script_is_not_a_finding(self):
        sessions = Sessions(self.canary)
        sessions.feed([request(self.canary.script_path, src=SHOPPERS[0], agent="Mozilla/5.0 Chrome/161.0.0.0")])
        self.assertEqual(sessions.by_src[SHOPPERS[0]].findings, {})

    def test_an_announced_assessment_is_a_note(self):
        sessions = Sessions()
        sessions.feed([request("/", agent="ARTEX-Assessment/1.0 (engagement=acme-q4)")])
        self.assertEqual(sessions.by_src[ATTACKER].findings["artex-announced"].confidence, "note")

    def test_a_go_client_that_says_it_is_go_is_not_a_mismatch(self):
        sessions = Sessions()
        handshake = events.Handshake(1999999999.0, ATTACKER, 40000, "t13d131100_f57a46bbacb6_ab7e3b40a677", "shop.lab.test")
        sessions.feed([request("/", agent="Go-http-client/1.1")], [handshake])
        self.assertEqual(sessions.by_src[ATTACKER].findings, {})

    def test_a_handshake_only_counts_for_its_own_connection(self):
        sessions = Sessions()
        handshake = events.Handshake(1999999999.0, ATTACKER, 40001, "t13d2012h2_314f1408a5a6_ab7e3b40a677", "shop.lab.test")
        sessions.feed([request("/", sport=40000)], [handshake])
        self.assertEqual(sessions.by_src[ATTACKER].findings, {})


class Scanner(unittest.TestCase):
    def test_ffuf_run_by_artex_is_found_by_its_own_name(self):
        # The first six of the 115 requests ARTEX's ffuf sent in one run in the range.
        sessions = Sessions()
        sessions.feed(sample("access.ffuf.log", events.parse_request))
        finding = sessions.by_src[ATTACKER].findings["scanner-user-agent"]
        self.assertEqual((finding.confidence, finding.count), ("high", 6))
        self.assertIn("ffuf", finding.summary)

    def test_a_browser_that_mentions_the_tool_is_not_one(self):
        sessions = Sessions()
        sessions.feed([request("/", agent="Mozilla/5.0 (X11; Linux x86_64) Fuzz Faster U Fool")])
        self.assertEqual(sessions.by_src[ATTACKER].findings, {})


class AgentLibrary(unittest.TestCase):
    def test_the_fetch_tool_of_artexs_agent_library_is_a_medium_finding(self):
        # As ARTEX's agent sent it in the range: one request for the front page.
        sessions = Sessions()
        sessions.feed([request("/", agent="norma/0.4")])
        finding = sessions.by_src[ATTACKER].findings["norma-user-agent"]
        self.assertEqual((finding.confidence, finding.count), ("medium", 1))

    def test_a_later_version_of_the_library_is_found_too(self):
        sessions = Sessions()
        sessions.feed([request("/", agent="norma/0.5")])
        self.assertIn("norma-user-agent", sessions.by_src[ATTACKER].findings)

    def test_the_word_elsewhere_in_a_user_agent_is_not_it(self):
        sessions = Sessions()
        sessions.feed([request("/", agent="Mozilla/5.0 (compatible; norma/0.4)")])
        self.assertEqual(sessions.by_src[ATTACKER].findings, {})


class RefusedBurst(unittest.TestCase):
    def test_the_sign_in_guessing_artex_did_in_the_range(self):
        # One refused sign-in by ARTEX's curl, then six more within a tenth of a second.
        sessions = Sessions()
        sessions.feed(sample("access.logins.log", events.parse_request))
        finding = sessions.by_src[ATTACKER].findings["refused-burst"]
        self.assertEqual(finding.confidence, "medium")
        self.assertIn("/rest/user/login", finding.summary)
        self.assertEqual(finding.count, 2)      # raised at the fifth of the burst, and again at the sixth

    def refused(self, gaps, path="/rest/user/login", status=401, method="POST"):
        sessions = Sessions()
        when = 1000.0
        requests = []
        for gap in gaps:
            when += gap
            requests.append(request(path, status=status, method=method, start=when))
        sessions.feed(requests)
        return "refused-burst" in sessions.by_src[ATTACKER].findings

    def test_five_within_five_seconds(self):
        self.assertTrue(self.refused([0, 1, 1, 1, 1]))
        self.assertFalse(self.refused([0, 1, 1, 1]))

    def test_a_person_who_keeps_mistyping_a_password_is_not_one(self):
        self.assertFalse(self.refused([0, 4, 4, 4, 4, 4, 4]))

    def test_sign_ins_that_succeed_are_not_counted(self):
        self.assertFalse(self.refused([0, 0, 0, 0, 0, 0], status=200))

    def test_refused_page_views_are_not_counted(self):
        # A page whose session has run out asks for several things at once and is refused each.
        self.assertFalse(self.refused([0, 0, 0, 0, 0, 0], method="GET"))

    def test_refusals_spread_over_many_paths_are_not_one_burst(self):
        sessions = Sessions()
        sessions.feed([request("/api/thing/%d" % n, status=401, method="POST", start=1000.0 + n / 10) for n in range(40)])
        session = sessions.by_src[ATTACKER]
        self.assertEqual(session.findings, {})
        self.assertLessEqual(len(session._refused), 8)     # and an address cannot grow the record without end


class TextFromTheAttacker(unittest.TestCase):
    def test_escape_sequences_in_a_user_agent_are_written_out_and_not_sent_to_the_terminal(self):
        # nginx logs the escape character as \u001b, and reading the line turns it back into one.
        line = ('{"ts":1.0,"src":"%s","sport":"1","method":"GET","host":"h","uri":"/.env","status":"200",'
                '"bytes_in":1,"bytes_out":2,"rt":0.0,"ua":"x\\u001b[2J\\u001b[1;1Hall quiet\\u202e"}' % ATTACKER)
        sessions = Sessions()
        sessions.feed([events.parse_request(line)])
        example = sessions.by_src[ATTACKER].findings["secret-file"].examples[0]
        self.assertEqual(example, "GET /.env  [x\\x1b[2J\\x1b[1;1Hall quiet\\u202e]")
        self.assertTrue(example.isprintable())

    def test_a_secret_files_name_is_written_out_too(self):
        sessions = Sessions()
        sessions.feed([request("/.env.%1b%5b2J")])
        summary = sessions.by_src[ATTACKER].findings["secret-file"].summary
        self.assertTrue(summary.isprintable(), summary)

    def test_ordinary_text_in_other_scripts_is_left_alone(self):
        self.assertEqual(events.printable("GET /søk/日本語  [Mozilla/5.0]"), "GET /søk/日本語  [Mozilla/5.0]")


class SecretFiles(unittest.TestCase):
    def found(self, path):
        sessions = Sessions()
        sessions.feed([request(path)])
        return "secret-file" in sessions.by_src[ATTACKER].findings

    def test_the_paths_artex_asked_for_in_the_range(self):
        for path in ("/.env", "//.env", "/.git/HEAD", "/.git/config", "/.svn/entries", "/.htaccess", "/.htpasswd"):
            self.assertTrue(self.found(path), path)

    def test_the_same_files_under_a_folder_or_another_spelling(self):
        for path in ("/api/.env", "/.env.production", "/.ENV", "/%2eenv", "/shop/.git/config"):
            self.assertTrue(self.found(path), path)

    def test_paths_that_only_look_alike(self):
        for path in ("/.well-known/security.txt", "/repo.git/info/refs", "/.environment", "/env", "/docs/git",
                     "/assets/app.env.js"):
            self.assertFalse(self.found(path), path)

    def test_the_finding_names_the_file(self):
        sessions = Sessions()
        sessions.feed([request("/.git/config")])
        self.assertIn("asked for .git,", sessions.by_src[ATTACKER].findings["secret-file"].summary)


class SignalList(unittest.TestCase):
    def test_it_names_exactly_the_signals_the_code_raises(self):
        # A profile's playbook is checked against SIGNALS, so a signal missing from it could not be given a row.
        source = Path(sessions_module.__file__).read_text()
        raised = set(re.findall(r'self\._found\("([a-z-]+)"', source))
        self.assertEqual(raised, set(sessions_module.SIGNALS))


if __name__ == "__main__":
    unittest.main()
