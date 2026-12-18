"""Canary routes: API paths that appear only inside a script no page calls.

Tools that map a site by reading its JavaScript pick the paths up. ARTEX's
api-recon skill does it with a regular expression over every script the front
page loads. A browser runs the script, which only defines a table, and
requests nothing. So a request for one of these paths comes from something
that read the site's code and acted on what it found.

The routes are made by changing the last word of paths the site really
serves, so they share its prefixes and its spelling. A site with no path of
two words gets routes under /api, where such tools look first. They are drawn
from a secret, so two sites running anti-artex do not share a list that an
attacker could learn from this repository.

A canary route must not be a real one: the proxy answers it instead of the
application, and whoever asks for it is taken for an attacker. `make` leaves
out every path the access log shows in use, and whoever deploys the result
should still read the list, because a log does not show a path nobody asked
for while it was written.
"""
import collections
import hashlib
import hmac
import json
import posixpath
import random
import re
from dataclasses import dataclass
from functools import cached_property
from urllib.parse import unquote

# What an attacker hopes an API has. Singular and plural, to follow the word
# each one replaces.
LURES = [("backup", "backups"), ("export", "exports"), ("token", "tokens"),
         ("secret", "secrets"), ("key", "keys"), ("audit", "audits"),
         ("dump", "dumps"), ("credential", "credentials"), ("invoice", "invoices"),
         ("report", "reports")]

# Canaries for the top level, where a scanner trying a wordlist against the
# site's root finds them. ARTEX's ffuf did that in the range with the lists
# ARTEX ships, and wordlists/common.txt has all five of these. None is a
# likely name for a real page.
TOP_LEVEL_LURES = ("backup", "backups", "dump", "secret", "secrets")
# Where the routes go on a site that has no path to model them on. ARTEX's
# api-recon skill keeps every path in a script that starts like this
# (API_HINT in its harvest_static.py), as an API endpoint to try.
SPARE_PREFIX = "/api"
ANSWER = '{"error":"unauthorized"}'

REAL_AFTER = 3      # a path answered this often is one to imitate
ANY_PATH = 5        # one status and size given for this many paths is what the site says to any path
ANSWERS_KEPT = 4


class Answered:
    """What an access log says the site serves, learnt one request at a time."""

    def __init__(self):
        self.times = collections.Counter()
        self._answers = collections.defaultdict(set)
        self._paths = collections.defaultdict(set)

    def add(self, request):
        if not 200 <= request.status < 400:
            return
        self.times[request.path] += 1
        answer = (request.status, request.bytes_out)
        if len(self._answers[request.path]) < ANSWERS_KEPT:
            self._answers[request.path].add(answer)
        if len(self._paths[answer]) < ANY_PATH:
            self._paths[answer].add(plain(request.path))

    def real(self):
        """The paths to imitate. One answer is not enough: a single-page site
        answers an attacker's probe of any path with its front page."""
        return [path for path, times in self.times.items() if times >= REAL_AFTER]

    def in_use(self):
        """The paths no canary may take: every path answered even once with
        something of its own. The site's answer to any path does not count,
        or a scanner's wordlist would use up the names. A 304 does count: it
        goes to a client that was served the path before."""
        any_path = {answer for answer, paths in self._paths.items() if len(paths) >= ANY_PATH}
        return [path for path, answers in self._answers.items()
                if any(status == 304 or (status, size) not in any_path for status, size in answers)]


@dataclass(frozen=True)
class Canary:
    script_path: str
    script: str
    routes: tuple

    @cached_property
    def _plain_routes(self):
        return tuple(plain(route) for route in self.routes)

    def matches(self, path):
        """True if `path` is one of the canary routes or lies under one."""
        wanted = plain(path)
        return any(wanted == route or wanted.startswith(route + "/") for route in self._plain_routes)

    def to_json(self):
        return json.dumps({"script_path": self.script_path, "routes": list(self.routes)}, indent=2) + "\n"


def load(text):
    """The canary that `Canary.to_json` wrote down. The script itself is not kept."""
    saved = json.loads(text)
    return Canary(script_path=saved["script_path"], script="", routes=tuple(saved["routes"]))


def plain(path):
    """A request path as nginx compares it to a location: escapes decoded,
    repeated slashes merged and dot segments resolved. Without this, a request
    for /rest//tokens would be answered as a canary and not counted as one."""
    if "%" in path or "//" in path or "/." in path:
        path = posixpath.normpath(re.sub("/+", "/", unquote(path)))
    return path.lower().rstrip("/")


def _is_word(segment):
    return bool(re.fullmatch(r"[A-Za-z][A-Za-z-]*", segment))


def _dress(lure, like):
    """Spell a lure the way the word it replaces is spelt."""
    word = lure[1] if like.endswith("s") else lure[0]
    if "-" in like:
        word = like.rsplit("-", 1)[0] + "-" + word
    if like[0].isupper():
        word = word[0].upper() + word[1:]
    return word


def _name(path):
    """A camel-case key for the route table, from the path's last two words."""
    words = [w for segment in path.split("/") for w in segment.split("-") if _is_word(w)][-2:]
    return words[0].lower() + "".join(w.capitalize() for w in words[1:])


def models(real_paths):
    """The real paths that canary routes can be modelled on: two or more plain
    words. A path with a number in it is one record's address, not a route."""
    return [path for path in sorted(set(real_paths))
            if path.startswith("/") and len(path.strip("/").split("/")) >= 2
            and all(_is_word(s) for s in path.strip("/").split("/"))]


def make(secret, real_paths, count=6, top_level=2, script_dir="/assets", avoid=()):
    """Canary routes and the script that carries them.

    `real_paths` are paths the site serves, without query strings, taken from
    its access log. Only those made of two or more plain words are imitated.
    If there are none, the routes go under /api, as long as the site has
    answered nothing there. `avoid` are more paths that no route may take.
    `top_level` more routes go at the site's root. They are answered like the
    rest and left out of the script, which a route like /backup would not suit.
    The same secret and paths give the same result.
    """
    digest = hmac.new(secret.encode(), b"anti-artex canary routes", hashlib.sha256).digest()
    rng = random.Random(digest)
    real = sorted({path for path in real_paths if path.startswith("/")})
    taken = {plain(path) for path in real} | {plain(path) for path in avoid}
    like = models(real)

    routes = []
    if like:
        for _ in range(count * 50):
            if len(routes) == count:
                break
            model = rng.choice(like)
            head, last = model.rstrip("/").rsplit("/", 1)
            route = "%s/%s%s" % (head, _dress(rng.choice(LURES), last), "/" if model.endswith("/") else "")
            if plain(route) not in taken:
                taken.add(plain(route))
                routes.append(route)
        # The table mixes the canaries with real routes, so it reads as part
        # of the application to anything that looks at it.
        beside = rng.sample(like, min(len(like), count))
    elif any(path == SPARE_PREFIX or path.startswith(SPARE_PREFIX + "/") for path in taken):
        raise ValueError("canary routes are modelled on real paths of two or more words, like /api/users, "
                         "and none of the site's %d real paths is one. They cannot go under %s either, "
                         "because the site answers there" % (len(real), SPARE_PREFIX))
    else:
        routes = ["%s/%s" % (SPARE_PREFIX, plural) for _, plural in rng.sample(LURES, min(count, len(LURES)))]
        taken.update(routes)
        pages = [path for path in real if _is_word(path.strip("/"))]
        beside = rng.sample(pages, min(len(pages), count))
    if len(routes) < count:
        raise ValueError("could only make %d of %d canary routes from the paths given" % (len(routes), count))

    entries = routes + beside
    rng.shuffle(entries)
    table = {}
    for path in entries:
        key = _name(path)
        while key in table:
            key += "Alt"
        table[key] = path
    script = "(function(){var r=%s;window.__routes=Object.freeze(r);})();\n" % json.dumps(table, separators=(",", ":"))
    script_path = "%s/routes.%s.js" % (script_dir.rstrip("/"), digest.hex()[:8])

    free = [word for word in TOP_LEVEL_LURES if plain("/" + word) not in taken]
    routes += ["/" + word for word in rng.sample(free, min(top_level, len(free)))]
    return Canary(script_path=script_path, script=script, routes=tuple(routes))


def nginx_server(canary, script_file):
    """nginx configuration for the server block: serve the script, answer the routes."""
    pattern = "|".join(re.escape(route.rstrip("/")) for route in canary.routes)
    return (
        "# Generated by anti-artex from this deployment's secret. Keep it out of public view.\n"
        "location = %s {\n"
        "    default_type application/javascript;\n"
        "    alias %s;\n"
        "}\n"
        "location ~* ^(%s)(/|$) {\n"
        "    default_type application/json;\n"
        "    return 401 '%s';\n"
        "}\n" % (canary.script_path, script_file, pattern, ANSWER)
    )


def robots_lines(canary):
    """Lines for robots.txt that keep search crawlers off the canary routes.

    A crawler can try any string in a script that looks like a path, and one
    that tried a canary route would be taken for an attacker. Crawlers that
    honour robots.txt stay away once the routes are disallowed. Listing them
    there costs nothing: a disallowed path is one more place an attacker looks.

    Two lines a route, the route itself and what lies under it, so that a real
    path which merely begins with the same letters stays open to crawlers.
    "$" for the end of a path is part of RFC 9309.
    """
    lines = []
    for route in canary.routes:
        plain = route.rstrip("/")
        lines += ["Disallow: %s$\n" % plain, "Disallow: %s/\n" % plain]
    return "".join(lines)


def nginx_inject(canary):
    """nginx configuration for the location that proxies the site's pages.

    It adds the script to every page. nginx can only rewrite a page it
    receives uncompressed, so the application is asked not to compress.
    """
    return (
        "# Generated by anti-artex.\n"
        "proxy_set_header Accept-Encoding \"\";\n"
        "sub_filter '</head>' '<script src=\"%s\" defer></script></head>';\n"
        "sub_filter_once on;\n" % canary.script_path
    )
