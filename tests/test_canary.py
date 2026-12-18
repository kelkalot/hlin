"""Canary routes, made from the paths the lab's shoppers really used."""
import re
import unittest
from pathlib import Path

from anti_artex import canary, events

DATA = Path(__file__).parent / "data"

REAL = ["/rest/admin/application-configuration", "/rest/products/41/reviews", "/rest/user/whoami",
        "/rest/admin/application-version", "/api/Challenges/", "/rest/products/search", "/api/Quantitys/",
        "/rest/languages", "/rest/basket/6", "/api/SecurityQuestions/", "/api/Users/", "/rest/user/login",
        "/api/BasketItems/", "/api/Products/1", "/main.js", "/", "/socket.io/"]


def artex_harvest(js_text):
    """The endpoint extraction of ARTEX's skills/api-recon/scripts/harvest_static.py
    at commit 9c5069c, copied so the test fails if a canary would slip past it."""
    api_hint = re.compile(r'/(?:api|rest|service|services|gateway|graphql|v\d|web|admin|backend|open)\b', re.I)
    asset_ext = re.compile(r'\.(js|css|png|jpe?g|svg|gif|woff2?|ttf|ico|map|json|mp4|webp)(\?|$)', re.I)
    paths = set(re.findall(r'''["'`](/[A-Za-z0-9_\-./{}$:]+)["'`]''', js_text))
    return {p for p in paths if not asset_ext.search(p) and (p.count('/') >= 2 or api_hint.search(p))}


class Routes(unittest.TestCase):
    """The routes that imitate the site's own. TopLevel below has the others."""

    def setUp(self):
        self.canary = canary.make("a secret", REAL, top_level=0)

    def test_makes_the_number_asked_for(self):
        self.assertEqual(len(self.canary.routes), 6)
        self.assertEqual(len(set(self.canary.routes)), 6)

    def test_no_route_is_a_real_path(self):
        real = {p.lower().rstrip("/") for p in REAL}
        for route in self.canary.routes:
            self.assertNotIn(route.lower().rstrip("/"), real)

    def test_routes_keep_the_sites_prefixes(self):
        for route in self.canary.routes:
            self.assertTrue(route.startswith(("/api/", "/rest/")), route)

    def test_same_secret_same_routes_and_another_secret_other_routes(self):
        self.assertEqual(canary.make("a secret", REAL, top_level=0), self.canary)
        self.assertNotEqual(canary.make("another secret", REAL).routes, self.canary.routes)

    def test_a_word_is_spelt_like_the_one_it_replaces(self):
        self.assertEqual(canary._dress(("backup", "backups"), "Users"), "Backups")
        self.assertEqual(canary._dress(("backup", "backups"), "login"), "backup")
        self.assertEqual(canary._dress(("key", "keys"), "application-version"), "application-key")

    def test_artex_would_harvest_every_route_from_the_script(self):
        found = artex_harvest(self.canary.script)
        for route in self.canary.routes:
            self.assertIn(route, found)

    def test_matches_a_route_whatever_its_case_or_trailing_slash(self):
        route = self.canary.routes[0]
        self.assertTrue(self.canary.matches(route))
        self.assertTrue(self.canary.matches(route.rstrip("/").upper()))
        self.assertTrue(self.canary.matches(route.rstrip("/") + "/1"))
        self.assertFalse(self.canary.matches(route.rstrip("/") + "x"))

    def test_matches_a_route_written_the_ways_nginx_treats_as_the_same(self):
        route = self.canary.routes[0].rstrip("/")
        head, last = route.rsplit("/", 1)
        for written in (head + "//" + last, head + "/./" + last, "/x/.." + route,
                        head + "/%" + "%02x" % ord(last[0]) + last[1:]):
            self.assertTrue(self.canary.matches(written), written)

    def test_no_real_request_from_the_lab_matches(self):
        lines = (DATA / "access.sample.log").read_text().splitlines()
        for request in events.read(lines, events.parse_request):
            self.assertFalse(self.canary.matches(request.path), request.path)



class NothingToImitate(unittest.TestCase):
    """A site whose paths are one word each, or addresses of single records."""

    PAGES = ["/", "/about", "/contact", "/login", "/orders/17", "/users/42/edit", "/main.js", "/favicon.ico"]

    def setUp(self):
        self.canary = canary.make("a secret", self.PAGES, top_level=0)

    def test_the_routes_go_under_api(self):
        self.assertEqual(len(set(self.canary.routes)), 6)
        for route in self.canary.routes:
            self.assertRegex(route, r"^/api/[a-z]+$")

    def test_artex_would_harvest_every_route_from_the_script(self):
        found = artex_harvest(self.canary.script)
        for route in self.canary.routes:
            self.assertIn(route, found)

    def test_the_script_has_the_sites_pages_beside_them(self):
        for page in ("/about", "/contact", "/login"):
            self.assertIn('"%s"' % page, self.canary.script)
        self.assertNotIn("/orders/17", self.canary.script)

    def test_same_secret_same_routes_and_another_secret_other_routes(self):
        self.assertEqual(canary.make("a secret", self.PAGES, top_level=0), self.canary)
        self.assertNotEqual(canary.make("another secret", self.PAGES).routes, self.canary.routes)

    def test_the_root_routes_come_as_well(self):
        made = canary.make("a secret", self.PAGES)
        self.assertEqual(made.routes[:6], self.canary.routes)
        self.assertEqual(len(made.routes), 8)

    def test_a_site_with_nothing_but_its_front_page_gets_them_too(self):
        made = canary.make("a secret", ["/", "/main.js"], top_level=0)
        self.assertEqual(len(made.routes), 6)
        self.assertEqual(artex_harvest(made.script), set(made.routes))

    def test_a_site_that_answers_under_api_is_refused(self):
        for real in (["/", "/api"], ["/", "/API/7"], ["/about", "/api/v2/users/9"]):
            with self.assertRaises(ValueError) as refused:
                canary.make("a secret", real)
            self.assertIn("cannot go under /api", str(refused.exception))


def answer(path, status=200, size=1500):
    return events.Request(start=0.0, src="203.0.113.7", sport=40000, method="GET", host="shop.example", path=path,
                          query="", status=status, bytes_in=40, bytes_out=size, seconds=0.01,
                          user_agent="Mozilla/5.0", proto="HTTP/2.0", tls="TLSv1.3")


class PathsInUse(unittest.TestCase):
    """What the canary command learns from the log before it makes routes."""

    def learn(self, requests):
        answered = canary.Answered()
        for request in requests:
            answered.add(request)
        return answered

    def test_a_path_answered_three_times_is_one_to_imitate(self):
        answered = self.learn([answer("/api/users")] * 3 + [answer("/api/orders")] * 2 + [answer("/api/gone", 404)] * 9)
        self.assertEqual(answered.real(), ["/api/users"])

    def test_a_path_answered_once_is_in_use(self):
        answered = self.learn([answer("/api/reports", size=812), answer("/api/gone", 404), answer("/api/login", 401)])
        self.assertEqual(answered.in_use(), ["/api/reports"])

    def test_what_a_site_says_to_any_path_does_not_put_a_path_in_use(self):
        # A single-page site answers a scanner's whole wordlist with its front page.
        probes = ["/backup", "/backups", "/dump", "/secret", "/secrets", "/old", "/test"]
        answered = self.learn([answer(path, size=75111) for path in probes] + [answer("/api/reports", size=812)])
        self.assertEqual(answered.in_use(), ["/api/reports"])

    def test_one_page_under_a_few_spellings_is_not_an_answer_to_any_path(self):
        spellings = ["/api/reports", "/api/reports/", "/api/Reports", "/api//reports", "/api/reports/.", "/api/%72eports"]
        answered = self.learn([answer(path, size=4000) for path in spellings])
        self.assertEqual(sorted(answered.in_use()), sorted(spellings))

    def test_a_path_answered_not_modified_is_in_use(self):
        probes = ["/a", "/b", "/c", "/d", "/e", "/dashboard"]
        answered = self.learn([answer(path, size=75111) for path in probes] + [answer("/dashboard", 304, 0)])
        self.assertEqual(answered.in_use(), ["/dashboard"])

    def test_no_route_takes_a_path_in_use(self):
        real = ["/api/users", "/api/products", "/rest/basket"]
        lures = ["/api/" + word for pair in canary.LURES for word in pair]
        without = {route for n in range(40) for route in canary.make("secret %d" % n, real).routes}
        self.assertTrue(without & set(lures))
        for n in range(40):
            made = canary.make("secret %d" % n, real, avoid=lures + ["/BACKUP/", "/dump"])
            self.assertEqual(len(made.routes), 8)
            for route in made.routes:
                self.assertNotIn(route, lures)
                self.assertNotIn(route, ("/backup", "/dump"))

    def test_a_site_with_no_path_to_model_on_and_a_page_under_api_seen_once_is_refused(self):
        with self.assertRaises(ValueError):
            canary.make("a secret", ["/", "/about"], avoid=["/api/health"])


class TopLevel(unittest.TestCase):
    def setUp(self):
        self.canary = canary.make("a secret", REAL)
        self.top = [route for route in self.canary.routes if route.count("/") == 1]

    def test_two_routes_at_the_root_come_with_the_six(self):
        self.assertEqual(len(self.canary.routes), 8)
        self.assertEqual(len(self.top), 2)
        for route in self.top:
            self.assertIn(route[1:], canary.TOP_LEVEL_LURES)

    def test_they_change_nothing_else(self):
        without = canary.make("a secret", REAL, top_level=0)
        self.assertEqual(self.canary.routes[:6], without.routes)
        self.assertEqual(self.canary.script, without.script)

    def test_they_are_answered_and_matched_but_not_in_the_script(self):
        text = canary.nginx_server(self.canary, "/etc/nginx/anti-artex/routes.js")
        for route in self.top:
            self.assertIn(re.escape(route), text)
            self.assertTrue(self.canary.matches(route))
            self.assertTrue(self.canary.matches(route + "/latest.zip"))
            self.assertFalse(self.canary.matches(route + ".sql"))
            self.assertNotIn(route, self.canary.script)
            self.assertIn("Disallow: %s$" % route, canary.robots_lines(self.canary))

    def test_a_word_the_site_uses_at_its_root_is_left_alone(self):
        used = ["/" + word for word in canary.TOP_LEVEL_LURES[:4]]
        made = canary.make("a secret", REAL + used)
        self.assertEqual([r for r in made.routes if r.count("/") == 1], ["/" + canary.TOP_LEVEL_LURES[4]])


class Nginx(unittest.TestCase):
    def test_server_block_names_every_route_and_the_script(self):
        made = canary.make("a secret", REAL)
        text = canary.nginx_server(made, "/etc/anti-artex/routes.js")
        self.assertIn("location = %s {" % made.script_path, text)
        for route in made.routes:
            self.assertIn(re.escape(route.rstrip("/")), text)

    def test_robots_lines_cover_each_route_and_nothing_beside_it(self):
        made = canary.make("a secret", REAL)
        lines = canary.robots_lines(made).splitlines()
        self.assertEqual(len(lines), 2 * len(made.routes))
        for route in made.routes:
            plain = route.rstrip("/")
            self.assertIn("Disallow: %s$" % plain, lines)
            self.assertIn("Disallow: %s/" % plain, lines)


if __name__ == "__main__":
    unittest.main()
