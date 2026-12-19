"""Canary routes, made from the paths the lab's shoppers really used."""
import json
import re
import unittest
import urllib.robotparser
from pathlib import Path

from hlin import canary, events

DATA = Path(__file__).parent / "data"

REAL = ["/rest/admin/application-configuration", "/rest/products/41/reviews", "/rest/user/whoami",
        "/rest/admin/application-version", "/api/Challenges/", "/rest/products/search", "/api/Quantitys/",
        "/rest/languages", "/rest/basket/6", "/api/SecurityQuestions/", "/api/Users/", "/rest/user/login",
        "/api/BasketItems/", "/api/Products/1", "/main.js", "/", "/socket.io/"]

# What `make("a secret", REAL)` gave for routes before the script that nothing loads was added.
ROUTES_BEFORE = ("/rest/user/backup", "/api/Backups/", "/rest/user/invoice", "/api/Credentials/",
                 "/api/Audits/", "/api/Reports/", "/dump", "/backups")


# What ARTEX's recon script does with a site's JavaScript, written anew from reading
# skills/api-recon/scripts/harvest_static.py at commit 9c5069c. ARTEX is under the AGPL and
# none of its code is here. The two functions follow its behaviour closely enough that a
# canary which would slip past the script fails a test.
QUOTES = "\"'`"
PATH_CHARACTERS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./{}$:")
API_WORDS = {"api", "rest", "service", "services", "gateway", "graphql", "web", "admin", "backend", "open"}
ASSET_ENDINGS = {"js", "css", "png", "jpg", "jpeg", "svg", "gif", "woff", "woff2", "ttf", "ico", "map", "json",
                 "mp4", "webp"}


def artex_harvest(js_text):
    """The strings it takes for endpoints: quoted, beginning with a slash, made of path characters, not ending
    like a file a page loads, and with two slashes or more or a word such as `api` or `v1` after a slash."""
    found = set()
    for at, character in enumerate(js_text):
        if character not in QUOTES or js_text[at + 1:at + 2] != "/":
            continue
        end = at + 2
        while end < len(js_text) and js_text[end] in PATH_CHARACTERS:
            end += 1
        path = js_text[at + 1:end]
        if end == at + 2 or end == len(js_text) or js_text[end] not in QUOTES:
            continue
        if "." in path and path.rsplit(".", 1)[1].lower() in ASSET_ENDINGS:
            continue
        words = [re.match(r"\w*", part).group().lower() for part in path.split("/")[1:]]
        if path.count("/") >= 2 or any(word in API_WORDS or re.fullmatch(r"v\d", word) for word in words):
            found.add(path)
    return found


def artex_chunks(js_text):
    """The addresses it rebuilds from a webpack runtime's list of chunks and then downloads: for every
    `{number:"hash"}[x]+".js"` the file number.hash.js, under each folder the script names with `.p="..."`
    or `publicPath="..."`, or under /assets/ and / where it names none. A hash is 6 to 16 hex digits."""
    folders = re.findall(r'(?:\.p|publicPath)\s*=\s*"(.*?)"', js_text) or ["/assets/", "/"]
    found = set()
    for used in re.finditer(r'\}\[[\w$]\]\s*\+\s*"\.js"', js_text):
        # Back from the brace that closes the list to the one that opens it.
        depth, start = 0, used.start()
        while start >= 0:
            depth += {"}": 1, "{": -1}.get(js_text[start], 0)
            if depth == 0:
                break
            start -= 1
        for number, digest in re.findall(r'(\d+):"([0-9a-fA-F]+)"', js_text[start:used.start() + 1]):
            if 6 <= len(digest) <= 16:
                found |= {"%s%s.%s.js" % (folder, number, digest) for folder in folders}
    return found


def webpack_address(js_text):
    """The address webpack's own runtime would load the listed chunk from: its name where it has one."""
    folder, number, name, digest = re.search(
        r'\.p="([^"]+)";\w\.u=function\(e\)\{return\(\{(\d+):"(\w+)"\}\[e\]\|\|e\)\+"\."\+\{\d+:"(\w+)"\}\[e\]\+"\.js"\}',
        js_text).groups()
    return "%s%s.%s.js" % (folder, name, digest)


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
        # The folder of the script that nothing loads is in the script too, and is no route.
        self.assertEqual(artex_harvest(made.script) - {"/assets/"}, set(made.routes))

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
        text = canary.nginx_server(self.canary, "/etc/nginx/hlin/routes.js")
        for route in self.top:
            self.assertIn(re.escape(route), text)
            self.assertTrue(self.canary.matches(route))
            self.assertTrue(self.canary.matches(route + "/latest.zip"))
            self.assertFalse(self.canary.matches(route + ".sql"))
            self.assertNotIn(route, self.canary.script)
            self.assertNotIn(route, canary.robots_lines(self.canary))

    def test_a_word_the_site_uses_at_its_root_is_left_alone(self):
        used = ["/" + word for word in canary.TOP_LEVEL_LURES[:4]]
        made = canary.make("a secret", REAL + used)
        self.assertEqual([r for r in made.routes if r.count("/") == 1], ["/" + canary.TOP_LEVEL_LURES[4]])


class ScriptNothingLoads(unittest.TestCase):
    def setUp(self):
        self.canary = canary.make("a secret", REAL)

    def test_artex_would_download_it(self):
        self.assertEqual(artex_chunks(self.canary.script), {self.canary.chunks[0]})

    def test_a_reader_who_follows_webpack_finds_it_under_its_name(self):
        self.assertEqual(webpack_address(self.canary.script), self.canary.chunks[1])
        self.assertNotEqual(self.canary.chunks[0], self.canary.chunks[1])

    def test_both_addresses_are_the_script_and_a_route_is_a_route(self):
        for chunk in self.canary.chunks:
            self.assertEqual(self.canary.what(chunk), "script")
            self.assertEqual(self.canary.what(chunk.upper()), "script")
            self.assertEqual(self.canary.what("/" + chunk), "script")
        self.assertEqual(self.canary.what(self.canary.routes[0]), "route")
        self.assertIsNone(self.canary.what(self.canary.script_path))
        self.assertIsNone(self.canary.what(self.canary.chunks[0] + ".map"))
        self.assertIsNone(self.canary.what("/main.js"))

    def test_it_says_which_real_paths_the_script_names(self):
        self.assertTrue(self.canary.named)
        for path in self.canary.named:
            self.assertIn('"%s"' % path, self.canary.script)
            self.assertNotIn(path, self.canary.routes)
        table = json.loads(re.search(r"var r=(\{.*?\});", self.canary.script).group(1))
        self.assertEqual(sorted(set(table.values()) - set(self.canary.routes)), list(self.canary.named))

    def test_a_path_is_under_a_folder_however_it_is_spelt(self):
        self.assertTrue(canary.under("/admin/payroll", ["/Admin/"]))
        self.assertTrue(canary.under("/admin", ["/admin"]))
        self.assertTrue(canary.under("/x//admin/../admin/users", ["/x/admin"]))
        self.assertFalse(canary.under("/administrator", ["/admin"]))
        self.assertFalse(canary.under("/api/users", []))

    def test_a_report_can_tell_what_hlin_answers_itself(self):
        self.assertEqual(self.canary.own(self.canary.script_path), "canary script")
        self.assertEqual(self.canary.own(self.canary.chunks[0]), "script that nothing loads")
        self.assertIsNone(self.canary.own(self.canary.routes[0]))
        self.assertIsNone(self.canary.own("/main.js"))

    def test_same_secret_same_script_and_another_secret_another(self):
        self.assertEqual(canary.make("a secret", REAL).chunks, self.canary.chunks)
        self.assertNotEqual(canary.make("another secret", REAL).chunks, self.canary.chunks)

    def test_it_lies_where_the_canary_script_does(self):
        made = canary.make("a secret", REAL, script_dir="/static/js/")
        for chunk in made.chunks:
            self.assertTrue(chunk.startswith("/static/js/"), chunk)
        self.assertEqual(artex_chunks(made.script), {made.chunks[0]})
        self.assertEqual(webpack_address(made.script), made.chunks[1])

    def test_it_changes_no_route(self):
        # The routes a deployment got from this secret and these paths before the script existed.
        self.assertEqual(self.canary.routes, ROUTES_BEFORE)

    def test_it_is_written_down_and_read_back(self):
        read = canary.load(self.canary.to_json())
        self.assertEqual((read.chunks, read.chunk_id), (self.canary.chunks, self.canary.chunk_id))
        self.assertEqual(read.what(self.canary.chunks[1]), "script")

    def test_a_canary_written_down_before_it_existed_has_none(self):
        read = canary.load('{"script_path": "/assets/routes.0a0a0a0a.js", "routes": ["/rest/keys"]}')
        self.assertEqual(read.chunks, ())
        self.assertEqual(read.what("/rest/keys/1"), "route")
        self.assertNotIn("return 200", canary.nginx_server(read, "/etc/hlin/routes.js"))


class Nginx(unittest.TestCase):
    def test_server_block_names_every_route_and_the_script(self):
        made = canary.make("a secret", REAL)
        text = canary.nginx_server(made, "/etc/hlin/routes.js")
        self.assertIn("location = %s {" % made.script_path, text)
        for route in made.routes:
            self.assertIn(re.escape(route.rstrip("/")), text)

    def test_server_block_answers_for_the_script_that_nothing_loads(self):
        made = canary.make("a secret", REAL)
        text = canary.nginx_server(made, "/etc/hlin/routes.js")
        block = text[text.index("return 401"):]
        for chunk in made.chunks:
            self.assertIn(re.escape(chunk), block)
        self.assertIn("default_type application/javascript;", block)
        self.assertIn("return 200 '(self.webpackChunk=self.webpackChunk||[]).push([[%d],{}]);';" % made.chunk_id, block)

    def test_the_file_for_the_location_sets_no_header_of_its_own(self):
        # nginx hands proxy_set_header lines down only into a location that has none.
        made = canary.make("a secret", REAL)
        text = canary.nginx_inject(made)
        self.assertNotIn("proxy_set_header", text)
        self.assertIn("sub_filter '</head>' '<script src=\"%s\" defer></script></head>';" % made.script_path, text)

    def test_robots_txt_gets_one_line_for_the_script_and_names_no_route(self):
        made = canary.make("a secret", REAL)
        text = canary.robots_lines(made)
        self.assertEqual(text, "Disallow: %s\n" % made.script_path)
        for named in made.routes + made.chunks:
            self.assertNotIn(named.rstrip("/"), text)

    def test_a_crawler_that_obeys_the_line_reads_no_canary_script_and_every_other_one(self):
        # With the parser in Python's standard library, which knows no "$" and no "*".
        made = canary.make("a secret", REAL)
        robots = urllib.robotparser.RobotFileParser()
        robots.parse(("User-agent: *\n" + canary.robots_lines(made)).splitlines())
        self.assertFalse(robots.can_fetch("a crawler", "https://shop.example" + made.script_path))
        self.assertTrue(robots.can_fetch("a crawler", "https://shop.example/assets/main.js"))
        self.assertTrue(robots.can_fetch("a crawler", "https://shop.example/"))


if __name__ == "__main__":
    unittest.main()
