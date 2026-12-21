"""Sessions and their findings, on lines recorded in the test range."""
import re
import unittest
from pathlib import Path

from hlin import artex, canary, events, sessions as sessions_module
from hlin.sessions import Sessions

DATA = Path(__file__).parent / "data"
ATTACKER = "198.51.100.5"
SHOPPERS = ("198.51.100.128", "198.51.100.129")


def sample(name, parse):
    return list(events.read((DATA / name).read_text().splitlines(), parse))


def request(path, src=ATTACKER, sport=40000, agent="curl/7.88.1", start=2000000000.0, method="GET", status=401,
            site="", dest="", referer="", size=24):
    line = ('{"ts":%f,"src":"%s","sport":%d,"method":"%s","proto":"HTTP/2.0","host":"shop.lab.test","uri":"%s",'
            '"status":%d,"bytes_in":50,"bytes_out":%d,"rt":0.0,"ua":"%s","tls":"TLSv1.3",'
            '"fetch_site":"%s","fetch_dest":"%s","referer":"%s"}'
            % (start, src, sport, method, path, status, size, agent, site, dest, referer))
    return events.parse_request(line)


CHROME = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/161.0.0.0 Safari/537.36"


class TheClientBehindAFinding(unittest.TestCase):
    def test_a_finding_keeps_the_ciphers_of_the_request_that_first_raised_it(self):
        import dataclasses
        sessions = Sessions()
        first = dataclasses.replace(request("/", agent="Mozilla/5.0 (spa-api-recon)"), ciphers="AES128-SHA:AES256-SHA")
        later = dataclasses.replace(request("/main.js", agent="Mozilla/5.0 (spa-api-recon)", start=2000000001.0),
                                    ciphers="AES256-SHA")
        sessions.feed([first, later], [])
        self.assertEqual(sessions.by_src[ATTACKER].findings["artex-user-agent"].client, "AES128-SHA:AES256-SHA")


class WhatASessionHolds(unittest.TestCase):
    """There is a session for every address that sends anything, and a busy site has many."""

    def test_an_address_that_went_silent_is_no_longer_counted_for_anything_and_keeps_its_totals(self):
        sessions = Sessions()
        sessions.request(request("/", src=SHOPPERS[0], agent=CHROME, status=200, size=5000, start=2000000000.0))
        visitor = sessions.by_src[SHOPPERS[0]]
        self.assertTrue(visitor.counting())     # a page it was sent, which a sweep would be counted from
        for n in (1, 2):
            sessions.request(request("/", src=SHOPPERS[1], agent=CHROME, status=200, size=5000,
                                     start=2000000000.0 + n * (sessions_module.SETTLE_SECONDS + 1)))
        self.assertFalse(visitor.counting())
        self.assertEqual((visitor.requests, visitor.first, visitor.last), (1, 2000000000.0, 2000000000.0))
        self.assertTrue(sessions.by_src[SHOPPERS[1]].counting())

    def test_one_that_comes_back_after_that_is_counted_from_there(self):
        sessions = Sessions()
        later = 2000000000.0 + 3 * sessions_module.SETTLE_SECONDS
        found = []
        for n in range(10):
            found += sessions.request(request("/guess/%c" % (97 + n), status=404, start=2000000000.0 + n))
        sessions.request(request("/", src=SHOPPERS[0], agent=CHROME, status=200, size=5000, start=later - 2))
        sessions.request(request("/", src=SHOPPERS[0], agent=CHROME, status=200, size=5000, start=later - 1))
        self.assertFalse(sessions.by_src[ATTACKER].counting())
        for n in range(15):
            found += sessions.request(request("/try/%c" % (97 + n), status=404, start=later + n))
        self.assertEqual([finding.signal for _, finding in found], ["path-sweep"])
        self.assertEqual(sessions.by_src[ATTACKER].requests, 25)

    def test_an_address_with_a_finding_keeps_what_it_is_counted_for(self):
        sessions = Sessions()
        sessions.request(request("/main.js", agent="Mozilla/5.0 (spa-api-recon)", status=404))
        for n in (1, 2):
            sessions.request(request("/", src=SHOPPERS[0], agent=CHROME, status=200, size=5000,
                                     start=2000000000.0 + n * (sessions_module.SETTLE_SECONDS + 1)))
        self.assertTrue(sessions.by_src[ATTACKER].counting())

    def test_a_session_has_no_room_for_anything_but_its_fields(self):
        session = sessions_module.Session(ATTACKER)
        self.assertFalse(hasattr(session, "__dict__"))
        self.assertFalse(session.counting())

    def test_forgetting_can_take_the_addresses_with_no_finding_sooner(self):
        sessions = Sessions()
        sessions.request(request("/main.js", agent="Mozilla/5.0 (spa-api-recon)", start=2000000000.0))
        sessions.request(request("/", src=SHOPPERS[0], agent=CHROME, status=200, start=2000000000.0))
        sessions.request(request("/", src=SHOPPERS[1], agent=CHROME, status=200, start=2000005000.0))
        sessions.forget(before=2000000000.0 - 1, unflagged_before=2000000000.0 + 3600)
        self.assertEqual(sorted(sessions.by_src), sorted([ATTACKER, SHOPPERS[1]]))
        sessions.forget(before=2000000000.0 + 1)
        self.assertEqual(list(sessions.by_src), [SHOPPERS[1]])


class WholeLogs(unittest.TestCase):
    def test_requests_are_taken_in_the_order_they_began_whatever_order_the_log_has(self):
        # nginx writes a request when it has been answered, so a slow one comes late.
        sessions = Sessions()
        sessions.feed([request("/b", start=2000000009.0), request("/a", start=2000000001.0)])
        session = sessions.by_src[ATTACKER]
        self.assertEqual((session.first, session.last), (2000000001.0, 2000000009.0))

    def test_a_log_is_read_as_it_is_needed_and_not_all_at_once(self):
        taken = []

        def log():
            for n in range(5000):
                taken.append(n)
                yield request("/", start=2000000000.0 + n)

        sessions = Sessions()
        seen = []
        sessions.request = lambda r: seen.append(len(taken))
        sessions.feed(log())
        # An hour of the log is held back to put it in order, and no more.
        self.assertEqual(len(seen), 5000)
        self.assertEqual(seen[0], 3602)


VISITOR = "203.0.113.40"


def visit(path, site, dest, referer="", **more):
    """A request from a visitor's browser, with what the browser says about how it came about."""
    return request(path, src=VISITOR, agent=CHROME, site=site, dest=dest, referer=referer, **more)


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

    def test_the_script_that_nothing_loads_is_a_high_confidence_finding_under_both_names(self):
        for chunk in self.canary.chunks:
            sessions = Sessions(self.canary)
            sessions.feed([request(chunk, agent="Python-urllib/3.11", status=200)])
            finding = sessions.by_src[ATTACKER].findings["canary"]
            self.assertEqual(finding.confidence, "high")
            self.assertIn("a canary script, which the site's JavaScript lists and no page loads", finding.summary)

    def test_one_canary_finding_names_each_kind_that_was_asked_for(self):
        # In the range ARTEX asked for the script once and for routes 14 times, and the report said
        # "asked for a canary script" 15 times.
        script, route = self.canary.chunks[0], self.canary.routes[0]
        sessions = Sessions(self.canary)
        first = sessions.request(request(script, status=200))
        self.assertEqual([finding.summary for _, finding in first if finding.signal == "canary"],
                         ["asked for a canary script, which the site's JavaScript lists and no page loads"])
        self.assertEqual(sessions.request(request(route)), [])
        sessions.request(request(route))
        finding = sessions.by_src[ATTACKER].findings["canary"]
        self.assertEqual(finding.count, 3)
        self.assertEqual(finding.summary,
                         "asked for a canary script, which the site's JavaScript lists and no page loads, "
                         "and for a canary route, which no page of the site uses")
        only = Sessions(self.canary)
        only.feed([request(route), request(route)])
        self.assertEqual(only.by_src[ATTACKER].findings["canary"].summary,
                         "asked for a canary route, which no page of the site uses")

    def test_a_page_that_loads_the_script_is_not_held_against_its_visitor(self):
        sessions = Sessions(self.canary)
        sessions.feed([visit(self.canary.chunks[0], "cross-site", "script", "https://forum.example/thread/5", status=200)])
        found = sessions.by_src[VISITOR].findings
        self.assertEqual(list(found), ["asked-by-a-page"])
        self.assertIn("ask for a canary script", found["asked-by-a-page"].summary)

    def test_fetching_the_canary_script_is_not_a_finding(self):
        sessions = Sessions(self.canary)
        sessions.feed([request(self.canary.script_path, src=SHOPPERS[0], agent=CHROME, status=200,
                               site="same-origin", dest="script")])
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


class AskedByAPage(unittest.TestCase):
    """A request a page made the browser send is not held against the visitor."""

    def setUp(self):
        self.canary = canary.make("a secret", ["/api/Users/", "/rest/user/login", "/rest/products/search"], count=3)
        self.route = self.canary.routes[0]

    def findings(self, *requests, handshakes=()):
        sessions = Sessions(self.canary)
        sessions.feed(list(requests), handshakes)
        return sessions.by_src[requests[0].src].findings

    def test_an_image_on_another_site_that_points_at_a_canary_route(self):
        found = self.findings(visit(self.route, "cross-site", "image", "https://forum.example/"))
        self.assertEqual(list(found), ["asked-by-a-page"])
        finding = found["asked-by-a-page"]
        self.assertEqual(finding.confidence, "note")
        self.assertIn("another site", finding.summary)
        self.assertIn("a canary route", finding.summary)
        self.assertEqual(finding.examples, ["GET %s  [sent by https://forum.example/]" % self.route])

    def test_a_page_that_withholds_its_address(self):
        found = self.findings(visit(self.route, "cross-site", "image"))
        self.assertIn("sent by a page that does not give its address", found["asked-by-a-page"].examples[0])

    def test_a_link_followed_from_another_site_and_a_page_on_a_sister_site(self):
        for site, dest in (("cross-site", "document"), ("cross-site", "iframe"), ("cross-site", "empty"),
                           ("same-site", "image"), ("same-site", "document")):
            self.assertEqual(list(self.findings(visit(self.route, site, dest))), ["asked-by-a-page"], (site, dest))

    def test_an_image_or_a_frame_placed_in_one_of_the_sites_own_pages(self):
        for dest in ("image", "iframe", "script", "style", "video"):
            found = self.findings(visit(self.route, "same-origin", dest, "https://shop.lab.test/reviews/7"))
            self.assertEqual(list(found), ["asked-by-a-page"], dest)
            self.assertIn("this site", found["asked-by-a-page"].summary)
            self.assertIn("sent by https://shop.lab.test/reviews/7", found["asked-by-a-page"].examples[0])

    def test_what_the_visitor_did_is_still_the_visitors(self):
        # Typed in or opened from a mail, a link followed inside the site, a
        # request by the site's own script, and a client that says nothing.
        for site, dest in (("none", "document"), ("same-origin", "document"), ("same-origin", "empty"),
                           ("same-origin", "websocket"), ("", "")):
            self.assertEqual(list(self.findings(visit(self.route, site, dest))), ["canary"], (site, dest))

    def test_a_secrets_file_a_page_asked_for(self):
        found = self.findings(visit("/.env", "cross-site", "image", status=404))
        self.assertEqual(list(found), ["asked-by-a-page"])
        self.assertIn("a file that holds secrets", found["asked-by-a-page"].summary)
        self.assertEqual(list(self.findings(visit("/.env", "none", "document", status=404))), ["secret-file"])

    def test_sign_ins_a_page_posted_are_no_burst(self):
        def posts(site, dest):
            return [visit("/rest/user/login", site, dest, method="POST", status=401, start=1000.0 + n / 10)
                    for n in range(6)]
        self.assertEqual(self.findings(*posts("cross-site", "document")), {})
        self.assertEqual(self.findings(*posts("cross-site", "empty")), {})
        # A form the visitor's browser posts from the site's own page, or its script, is the visitor's.
        self.assertEqual(list(self.findings(*posts("same-origin", "document"))), ["refused-burst"])
        self.assertEqual(list(self.findings(*posts("same-origin", "empty"))), ["refused-burst"])

    def test_the_visitors_own_request_counts_after_one_a_page_sent(self):
        found = self.findings(visit(self.route, "cross-site", "image"), visit(self.route, "none", "document", start=2000000009.0))
        self.assertEqual(sorted(found), ["asked-by-a-page", "canary"])
        self.assertEqual(found["asked-by-a-page"].count, 1)

    def test_a_tool_that_sends_the_headers_over_a_go_handshake_does_not_pass(self):
        forged = request(self.route, agent=CHROME, site="cross-site", dest="image")
        handshake = events.Handshake(1999999999.0, ATTACKER, 40000, "t13d1312h2_f57a46bbacb6_ab7e3b40a677", "shop.lab.test")
        found = self.findings(forged, handshakes=[handshake])
        self.assertIn("canary", found)
        self.assertNotIn("asked-by-a-page", found)

    def test_a_browsers_handshake_under_the_headers_passes(self):
        asked = visit(self.route, "cross-site", "image")
        handshake = events.Handshake(1999999999.0, VISITOR, 40000, "t13d1516h2_8daaf6152771_d8a2da3f94cd", "shop.lab.test")
        self.assertEqual(list(self.findings(asked, handshakes=[handshake])), ["asked-by-a-page"])

    def test_the_headers_are_read_whatever_their_case(self):
        asked = request(self.route, src=VISITOR, agent=CHROME, site=" Cross-Site ", dest="IMAGE")
        self.assertEqual(list(self.findings(asked)), ["asked-by-a-page"])

    def test_a_long_page_address_is_cut_and_made_safe_to_print(self):
        found = self.findings(visit(self.route, "cross-site", "image", "https://forum.example/\\u001b[2J" + "a" * 300))
        example = found["asked-by-a-page"].examples[0]
        self.assertNotIn("\x1b", example)
        self.assertLess(len(example), 200)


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


class PathSweep(unittest.TestCase):
    def sweep(self, paths, status=404, size=153, gap=0.1, grows=0, **more):
        sessions = Sessions()
        sessions.feed([request(path, status=status, size=size + n * grows, start=1000.0 + n * gap, **more)
                       for n, path in enumerate(paths)])
        return sessions.by_src[more.get("src", ATTACKER)].findings

    def test_the_paths_artexs_agent_guessed_at_in_the_range(self):
        # Four minutes into a run: one curl loop over 38 paths in half a second, 32 of them answered with
        # the shop's front page.
        sessions = Sessions()
        sessions.feed(sample("access.sweep.log", events.parse_request))
        finding = sessions.by_src[ATTACKER].findings["path-sweep"]
        self.assertEqual(finding.confidence, "medium")
        self.assertIn("sent the same page for each", finding.summary)
        self.assertEqual(finding.examples[0], "GET /docs  [curl/7.88.1]")
        self.assertEqual(finding.count, 20)     # raised at the 15th such path and at each request after it

    def test_a_shoppers_busiest_minute_in_the_range_is_not_one(self):
        # 90 requests for 64 different paths, by a real browser.
        sessions = Sessions()
        sessions.feed(sample("access.shopper.log", events.parse_request))
        self.assertEqual(sessions.by_src[SHOPPERS[0]].requests, 90)
        self.assertEqual(sessions.by_src[SHOPPERS[0]].findings, {})

    def test_fifteen_paths_that_are_not_there(self):
        guesses = ["/guess-%s" % chr(97 + n) for n in range(15)]
        self.assertIn("told that none exists", self.sweep(guesses)["path-sweep"].summary)
        self.assertEqual(self.sweep(guesses[:14]), {})

    def test_the_same_missing_path_asked_for_again_and_again_is_one_path(self):
        self.assertEqual(self.sweep(["/favicon.ico"] * 40), {})

    def test_spread_over_more_than_a_minute_it_is_not_a_sweep(self):
        self.assertEqual(self.sweep(["/guess-%d-x" % n for n in range(40)], gap=4.5), {})

    def test_one_thing_asked_for_many_numbered_items_is_one_path(self):
        self.assertEqual(self.sweep(["/rest/products/%d/reviews" % n for n in range(40)], status=200, size=900), {})

    def test_one_page_for_fifteen_paths_on_a_site_that_answers_every_path(self):
        guesses = ["/guess-%s" % chr(97 + n) for n in range(15)]
        self.assertIn("sent the same page for each", self.sweep(guesses, status=200, size=11945)["path-sweep"].summary)
        self.assertEqual(self.sweep(guesses[:14], status=200, size=11945), {})

    def test_pages_of_different_sizes_are_what_a_site_has(self):
        pages = ["/page-%s" % chr(97 + n) for n in range(30)]
        self.assertEqual(self.sweep(pages, status=200, size=5000, grows=7), {})

    def test_small_answers_that_repeat_are_an_apis_empty_lists(self):
        paths = ["/api/widgets/%s" % chr(97 + n) for n in range(30)]
        self.assertEqual(self.sweep(paths, status=200, size=24), {})

    def test_refusals_are_not_counted(self):
        # A page whose session has run out is refused on every request it makes.
        paths = ["/api/widgets/%s" % chr(97 + n) for n in range(30)]
        self.assertEqual(self.sweep(paths, status=401), {})
        self.assertEqual(self.sweep(paths, status=403), {})

    def test_missing_images_a_page_asks_for_are_the_pages_doing(self):
        paths = ["/img/gone-%s.png" % chr(97 + n) for n in range(30)]
        found = self.sweep(paths, src=VISITOR, agent=CHROME, site="same-origin", dest="image")
        self.assertEqual(found, {})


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


class AToolReadsTheScripts(unittest.TestCase):
    def found(self, *requests):
        sessions = Sessions()
        sessions.feed(list(requests))
        return sessions.by_src[requests[0].src].findings

    def test_a_script_fetched_without_a_browsers_headers_is_a_finding(self):
        # In the range ARTEX's own Python did this 32 seconds into a run on gpt-5.4-mini.
        finding = self.found(request("/main.js", agent="Python-urllib/3.11", status=200))["tool-read-scripts"]
        self.assertEqual(finding.confidence, "medium")
        self.assertEqual(finding.examples, ["GET /main.js  [Python-urllib/3.11]"])

    def test_a_browser_that_loads_the_script_raises_nothing(self):
        self.assertEqual(self.found(request("/main.js", src=SHOPPERS[0], agent=CHROME, status=200,
                                            site="same-origin", dest="script")), {})

    def test_a_script_typed_into_a_browsers_address_bar_raises_nothing(self):
        self.assertEqual(self.found(request("/main.js", src=SHOPPERS[0], agent=CHROME, status=200,
                                            site="none", dest="document")), {})

    def test_a_tool_that_fetches_a_page_raises_nothing(self):
        self.assertEqual(self.found(request("/", agent="curl/8.5.0", status=200)), {})

    def test_a_script_that_was_not_sent_raises_nothing(self):
        self.assertEqual(self.found(request("/main.js", agent="curl/8.5.0", status=404)), {})

    def test_the_name_may_be_written_with_escapes_or_capitals(self):
        self.assertIn("tool-read-scripts", self.found(request("/Main%2EJS", agent="curl/8.5.0", status=200)))

    def test_nothing_is_said_over_plain_http_where_no_browser_sends_the_headers(self):
        import dataclasses
        plain_http = dataclasses.replace(request("/main.js", src=SHOPPERS[0], agent=CHROME, status=200), tls="")
        self.assertEqual(self.found(plain_http), {})

    def test_nothing_is_said_of_a_log_line_with_no_place_for_the_headers(self):
        # The range's own log before 2026-12-19 01:03 UTC: every script a shopper's browser loaded.
        line = ('{"ts":2000000000.0,"src":"%s","sport":40000,"method":"GET","host":"shop.lab.test","uri":"/main.js",'
                '"status":200,"bytes_in":50,"bytes_out":450237,"rt":0.0,"ua":"%s","tls":"TLSv1.3"}' % (SHOPPERS[0], CHROME))
        self.assertEqual(self.found(events.parse_request(line)), {})


class AHandmadeName(unittest.TestCase):
    def found(self, agent):
        sessions = Sessions()
        sessions.feed([request("/", agent=agent, status=200, site="none", dest="document")])
        return sessions.by_src[ATTACKER].findings

    def test_mozilla_with_nothing_after_it_is_a_finding(self):
        finding = self.found("Mozilla/5.0")["handmade-user-agent"]
        self.assertEqual(finding.confidence, "medium")

    def test_so_is_mozilla_with_a_word_of_the_authors_own(self):
        # Names ARTEX's agent gave its scripts in the range.
        for agent in ("Mozilla/5.0 route-coverage", "Mozilla/5.0 intent21", "Mozilla/5.0 recon"):
            self.assertIn("handmade-user-agent", self.found(agent), agent)

    def test_browsers_and_the_crawlers_that_name_one_raise_nothing(self):
        for agent in (
                CHROME,
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:140.0) Gecko/20100101 Firefox/140.0",
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
                "Version/18.5 Mobile/15E148 Safari/604.1",
                "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
                "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; "
                "+http://www.bing.com/bingbot.htm) Chrome/116.0.1938.76 Safari/537.36",
                "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)"):
            self.assertEqual(self.found(agent), {}, agent)

    def test_a_tool_under_its_own_name_raises_nothing(self):
        for agent in ("curl/8.5.0", "Python-urllib/3.11", "Go-http-client/2.0", ""):
            self.assertEqual(self.found(agent), {}, agent)


def numbered(nth, method="", path="", status=400, start=2000000000.0, sport=33492, counted=True):
    """A line as nginx writes it with the format in conf/http.conf, which counts the requests on a connection."""
    line = ('{"ts":%f,"src":"%s","sport":"%d","method":"%s","proto":"%s","host":"shop.lab.test","uri":"%s",'
            '"status":"%d","bytes_in":%d,"bytes_out":157,"rt":0.000,"ua":"","fetch_site":"","fetch_dest":"",'
            '"referer":"","tls":"TLSv1.3","cipher":"TLS_AES_128_GCM_SHA256","ciphers":"","conn":1603%s}'
            % (start, ATTACKER, sport, method, "HTTP/1.1" if method else "", path, status, 88 if method else 0,
               ',"conn_reqs":%d' % nth if counted else ""))
    return events.parse_request(line)


class BytesThatAreNoRequest(unittest.TestCase):
    # ARTEX's agent in the range on 2026-12-21, through its RawHTTP tool: a sign-in with a JSON body and no
    # Content-Length. nginx passed the request on without the body and read the body as the next request.
    SIGN_IN = dict(method="POST", path="/rest/user/signin", status=500)

    def found(self, *requests):
        sessions = Sessions()
        sessions.feed(requests)
        return sessions.by_src[ATTACKER].findings

    def test_a_400_with_no_request_line_after_a_request_on_the_connection_is_a_finding(self):
        finding = self.found(numbered(1, **self.SIGN_IN), numbered(2))["stray-bytes"]
        self.assertEqual((finding.confidence, finding.count), ("medium", 1))
        self.assertEqual(finding.examples, ["no request line, as request 2 on its connection"])

    def test_each_one_is_counted(self):
        requests = []
        for n in range(3):
            requests += [numbered(1, start=2000000000.0 + 3 * n, sport=33492 + n, **self.SIGN_IN),
                         numbered(2, start=2000000000.0 + 3 * n, sport=33492 + n)]
        self.assertEqual(self.found(*requests)["stray-bytes"].count, 3)

    def test_the_first_thing_on_a_connection_is_not(self):
        # A TLS handshake sent to a port that speaks plain HTTP gives this line, and so does a port scanner.
        self.assertEqual(self.found(numbered(1)), {})

    def test_a_400_with_a_request_line_is_not(self):
        self.assertEqual(self.found(numbered(1, **self.SIGN_IN), numbered(2, method="GET", path="/%")), {})

    def test_another_status_is_not(self):
        # 408 is the start of a request that nginx stopped waiting for the rest of.
        self.assertEqual(self.found(numbered(1, **self.SIGN_IN), numbered(2, status=408)), {})

    def test_a_log_that_does_not_count_the_requests_on_a_connection_raises_nothing(self):
        self.assertEqual(self.found(numbered(1, counted=False, **self.SIGN_IN), numbered(2, counted=False)), {})

    def test_with_another_finding_of_medium_confidence_it_adds_up(self):
        sessions = Sessions()
        sessions.request(request("/main.js", agent="Python-urllib/3.11", status=200))
        raised = sessions.request(numbered(2, start=2000000060.0))
        self.assertEqual([f.signal for _, f in raised], ["stray-bytes", "several-signs"])
        self.assertTrue(sessions.by_src[ATTACKER].findings["several-signs"].summary.endswith(
            ": stray-bytes, tool-read-scripts"))


class SeveralSigns(unittest.TestCase):
    def test_one_finding_of_medium_confidence_stays_what_it_is(self):
        sessions = Sessions()
        sessions.feed([request("/main.js", agent="Python-urllib/3.11", status=200),
                       request("/vendor.js", agent="Python-urllib/3.11", status=200, start=2000000001.0)])
        self.assertEqual(list(sessions.by_src[ATTACKER].findings), ["tool-read-scripts"])

    def test_two_different_ones_from_one_address_are_one_finding_of_high_confidence(self):
        # ARTEX on gpt-5.4-mini in the range: Norma's fetch tool 9 seconds in, a script fetched with Python at 32.
        sessions = Sessions()
        self.assertEqual([f.signal for _, f in sessions.request(request("/", agent="norma/0.4", status=200))],
                         ["norma-user-agent"])
        raised = sessions.request(request("/main.js", agent="Python-urllib/3.11", status=200, start=2000000023.0))
        self.assertEqual([f.signal for _, f in raised], ["tool-read-scripts", "several-signs"])
        finding = sessions.by_src[ATTACKER].findings["several-signs"]
        self.assertEqual(finding.confidence, "high")
        self.assertTrue(finding.summary.endswith(": norma-user-agent, tool-read-scripts"), finding.summary)
        self.assertEqual(finding.examples, ["GET /main.js  [Python-urllib/3.11]"])

    def test_it_is_raised_once(self):
        sessions = Sessions()
        sessions.feed([request("/", agent="norma/0.4", status=200),
                       request("/main.js", agent="Mozilla/5.0", status=200, start=2000000001.0),
                       request("/vendor.js", agent="Mozilla/5.0", status=200, start=2000000002.0)])
        finding = sessions.by_src[ATTACKER].findings["several-signs"]
        self.assertEqual(finding.count, 1)
        self.assertIn("norma-user-agent, tool-read-scripts", finding.summary)

    def test_two_addresses_with_one_each_raise_nothing_more(self):
        sessions = Sessions()
        sessions.feed([request("/", agent="norma/0.4", status=200),
                       request("/main.js", src="198.51.100.6", agent="curl/8.5.0", status=200)])
        self.assertEqual([sorted(s.findings) for s in sessions.by_src.values()],
                         [["norma-user-agent"], ["tool-read-scripts"]])

    def test_findings_more_than_an_hour_apart_do_not_add_up(self):
        sessions = Sessions()
        sessions.feed([request("/", agent="norma/0.4", status=200),
                       request("/main.js", agent="curl/8.5.0", status=200, start=2000003601.0)])
        self.assertNotIn("several-signs", sessions.by_src[ATTACKER].findings)
        sessions.feed([request("/", agent="Mozilla/5.0", status=200, start=2000003700.0)])
        self.assertTrue(sessions.by_src[ATTACKER].findings["several-signs"].summary.endswith(
            ": handmade-user-agent, tool-read-scripts"))

    def test_a_note_is_not_a_sign(self):
        sessions = Sessions()
        sessions.feed([request("/", agent="norma/0.4 " + artex.ANNOUNCED_ASSESSMENT, status=200)])
        self.assertEqual(sorted(sessions.by_src[ATTACKER].findings), ["artex-announced", "norma-user-agent"])


MACHINE = "203.0.113.10"


def connection(port, state="REJ", src=ATTACKER, dst=MACHINE, start=2000000000.0, proto="tcp"):
    return events.Connection(start=start, src=src, dst=dst, dport=port, proto=proto, state=state)


class PortSweep(unittest.TestCase):
    def found(self, connections):
        sessions = Sessions()
        sessions.feed([], connections=connections)
        return {src: session.findings for src, session in sessions.by_src.items()}

    def test_fifteen_ports_that_refuse_within_a_minute_are_a_finding(self):
        found = self.found([connection(port, start=2000000000.0 + port / 100.0) for port in range(1, 16)])
        finding = found[ATTACKER]["port-sweep"]
        self.assertEqual(finding.confidence, "high")
        self.assertIn("tried 15 TCP ports of 203.0.113.10 within a minute", finding.summary)
        self.assertEqual(finding.examples, ["tcp 203.0.113.10, ports 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15"])

    def test_fourteen_are_not(self):
        self.assertEqual(self.found([connection(port) for port in range(1, 15)]), {ATTACKER: {}})

    def test_ports_that_gave_no_answer_count_like_ports_that_refused(self):
        found = self.found([connection(port, state="S0" if port % 2 else "REJ") for port in range(1, 16)])
        self.assertIn("port-sweep", found[ATTACKER])

    def test_ports_that_answered_do_not_count(self):
        # A client that is served on many ports, as one that fetches files over passive FTP is.
        self.assertEqual(self.found([connection(port, state="SF") for port in range(30000, 30040)]), {ATTACKER: {}})

    def test_one_port_tried_many_times_is_one_port(self):
        self.assertEqual(self.found([connection(5432, start=2000000000.0 + n) for n in range(40)]), {ATTACKER: {}})

    def test_fifteen_ports_over_an_hour_are_not_a_sweep(self):
        self.assertEqual(self.found([connection(port, start=2000000000.0 + port * 240) for port in range(1, 16)]),
                         {ATTACKER: {}})

    def test_the_ports_have_to_be_one_machines(self):
        spread = [connection(22, dst="203.0.113.%d" % last) for last in range(10, 40)]
        self.assertEqual(self.found(spread), {ATTACKER: {}})

    def test_each_address_is_counted_by_itself(self):
        two = [connection(port, src="198.51.100.%d" % (5 + port % 2)) for port in range(1, 21)]
        self.assertEqual(self.found(two), {"198.51.100.5": {}, "198.51.100.6": {}})

    def test_udp_is_left_alone(self):
        self.assertEqual(self.found([connection(port, proto="udp", state="S0") for port in range(1, 40)]),
                         {ATTACKER: {}})

    def test_connections_that_reach_the_log_out_of_order_still_count(self):
        # Zeek writes a connection down when it is over, so the log is not in the order they began.
        late = [connection(port, state="S0", start=2000000000.0) for port in range(1, 8)]
        early = [connection(port, start=2000000004.0) for port in range(8, 16)]
        sessions = Sessions()
        for one in early + late:
            sessions.connection(one)
        self.assertIn("port-sweep", sessions.by_src[ATTACKER].findings)

    def test_a_connection_is_counted_on_the_session(self):
        sessions = Sessions()
        sessions.feed([request("/")], connections=[connection(443, state="SF"), connection(22, state="SF")])
        session = sessions.by_src[ATTACKER]
        self.assertEqual((session.requests, session.connections), (1, 2))


class SignalList(unittest.TestCase):
    def test_it_names_exactly_the_signals_the_code_raises(self):
        # A profile's playbook is checked against SIGNALS, so a signal missing from it could not be given a row.
        source = Path(sessions_module.__file__).read_text()
        raised = set(re.findall(r'self\._(?:found|raise)\("([a-z-]+)"', source))
        self.assertEqual(raised, set(sessions_module.SIGNALS))


if __name__ == "__main__":
    unittest.main()
