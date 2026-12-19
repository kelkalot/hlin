"""Canary routes: API paths that appear only inside a script no page calls.

Tools that map a site by reading its JavaScript pick the paths up. ARTEX's
api-recon skill does it with a regular expression over every script the front
page loads. A browser runs the script, which only defines a table, and
requests nothing. So a request for one of these paths comes from something
that read the site's code and acted on what it found.

The routes are made by changing the last word of paths the site really
serves, so they share its prefixes and its spelling. A site with no path of
two words gets routes under /api, where such tools look first. They are drawn
from a secret, so two sites running hlin do not share a list that an
attacker could learn from this repository.

The script also lists one more script, the way a webpack runtime lists the
chunks it loads on demand, and never loads it. A route that looks as if it
needs a sign-in can wait until an agent has one: in the range ARTEX on
gpt-5.4-mini wrote the routes down "to re-test under an authenticated
session" and never had a session. A script is fetched by anyone, and tools
that want every script a site has fetch this one unasked. ARTEX's
harvest_static.py rebuilds the address of every chunk in such a list and
downloads it.

A canary route must not be a real one: the proxy answers it instead of the
application, and whoever asks for it is taken for an attacker. `make` leaves
out every path the access log shows in use, and whoever deploys the result
should still read the list, because a log does not show a path nobody asked
for while it was written.

The script is public, and it tells its reader two things about the site: the
folders the routes are in, which are folders of real paths, and the real
paths it names beside the routes. A log also holds paths that only staff
use. Whoever deploys the result reads both lists for that reason, and keeps
a path or a folder out by leaving it out of `real_paths`.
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
# What the script that nothing loads is called, for a reader who works out
# the name the way webpack does. A tool that reads only the table of hashes,
# as ARTEX's does, asks for it by its number, so it is answered under both.
CHUNK_NAMES = ("admin", "backoffice", "console", "internal", "settings")
# An empty webpack chunk, which does nothing in a browser that did load it.
CHUNK_BODY = "(self.webpackChunk=self.webpackChunk||[]).push([[%d],{}]);"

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
    chunks: tuple = ()      # the addresses of the script that nothing loads
    chunk_id: int = 0
    named: tuple = ()       # the site's own paths that the script names beside the routes

    @cached_property
    def _plain_routes(self):
        return tuple(plain(route) for route in self.routes)

    @cached_property
    def _plain_chunks(self):
        return frozenset(plain(chunk) for chunk in self.chunks)

    def what(self, path):
        """"route" if `path` is one of the canary routes or lies under one, "script" if it is the script
        that nothing loads, and None for any other path."""
        wanted = plain(path)
        if any(wanted == route or wanted.startswith(route + "/") for route in self._plain_routes):
            return "route"
        return "script" if wanted in self._plain_chunks else None

    def matches(self, path):
        return self.what(path) is not None

    def own(self, path):
        """What nginx answers `path` with on hlin's behalf, in words for a report: "canary script" or
        "script that nothing loads". None for a path the site answers, and for a canary route, which
        is answered with a refusal and nothing else."""
        if plain(path) == plain(self.script_path):
            return "canary script"
        return "script that nothing loads" if self.what(path) == "script" else None

    def to_json(self):
        return json.dumps({"script_path": self.script_path, "routes": list(self.routes),
                           "chunks": list(self.chunks), "chunk_id": self.chunk_id}, indent=2) + "\n"


def load(text):
    """The canary that `Canary.to_json` wrote down. The script itself is not kept. A file written before
    there was a script that nothing loads has none."""
    saved = json.loads(text)
    return Canary(script_path=saved["script_path"], script="", routes=tuple(saved["routes"]),
                  chunks=tuple(saved.get("chunks", ())), chunk_id=saved.get("chunk_id", 0))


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


def under(path, folders):
    """Whether `path` is one of `folders` or lies in one."""
    wanted = plain(path)
    return any(wanted == folder or wanted.startswith(folder + "/") for folder in map(plain, folders))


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
    The script also lists one script beside itself that nothing loads.
    The same secret and paths give the same result.
    """
    digest = hmac.new(secret.encode(), b"hlin canary routes", hashlib.sha256).digest()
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
    # The script that nothing loads, listed as webpack's runtime lists a chunk
    # it loads on demand: a folder, and a function from the chunk's number to
    # its file. It comes from the secret and not from `rng`, so that the
    # routes of a deployment made before it existed stay as they were.
    folder = script_dir.rstrip("/")
    drawn = hmac.new(secret.encode(), b"hlin canary chunk", hashlib.sha256).digest()
    chunk_id = 100 + int.from_bytes(drawn[:2], "big") % 900
    chunk_name = CHUNK_NAMES[drawn[2] % len(CHUNK_NAMES)]
    chunk_hash = drawn[3:7].hex()
    chunks = ("%s/%d.%s.js" % (folder, chunk_id, chunk_hash), "%s/%s.%s.js" % (folder, chunk_name, chunk_hash))
    loader = 'var c={};c.p="%s/";c.u=function(e){return({%d:"%s"}[e]||e)+"."+{%d:"%s"}[e]+".js"};window.__chunks=c;' % (
        folder, chunk_id, chunk_name, chunk_id, chunk_hash)
    script = "(function(){var r=%s;window.__routes=Object.freeze(r);%s})();\n" % (
        json.dumps(table, separators=(",", ":")), loader)
    script_path = "%s/routes.%s.js" % (folder, digest.hex()[:8])

    free = [word for word in TOP_LEVEL_LURES if plain("/" + word) not in taken]
    routes += ["/" + word for word in rng.sample(free, min(top_level, len(free)))]
    return Canary(script_path=script_path, script=script, routes=tuple(routes), chunks=chunks, chunk_id=chunk_id,
                  named=tuple(sorted(beside)))


def nginx_server(canary, script_file):
    """nginx configuration for the server block: serve the script, answer the routes
    and answer for the script that nothing loads."""
    pattern = "|".join(re.escape(route.rstrip("/")) for route in canary.routes)
    text = (
        "# Generated by hlin from this deployment's secret. Keep it out of public view.\n"
        "location = %s {\n"
        "    default_type application/javascript;\n"
        "    alias %s;\n"
        "}\n"
        "location ~* ^(%s)(/|$) {\n"
        "    default_type application/json;\n"
        "    return 401 '%s';\n"
        "}\n" % (canary.script_path, script_file, pattern, ANSWER)
    )
    if canary.chunks:
        text += (
            "location ~* ^(%s)$ {\n"
            "    default_type application/javascript;\n"
            "    return 200 '%s';\n"
            "}\n" % ("|".join(re.escape(chunk) for chunk in canary.chunks), CHUNK_BODY % canary.chunk_id)
        )
    return text


def robots_lines(canary):
    """What to add to robots.txt: one line, which keeps search crawlers from reading the canary script.

    A crawler can try any string in a script that looks like a path, and one
    that tried a canary route would be taken for an attacker. A crawler that
    honours robots.txt does not fetch a script the file disallows, so it
    never sees the routes in this one, nor the script this one lists.

    The routes are not named in the file. Until 2026-12-19 they were, a line
    or two for each, and the file showed them to readers who had never seen
    the site's code. In the range an assistant fetching pages for a shopper
    read robots.txt twice, asked for a route named there both times and was
    blocked. The script's address tells such a reader nothing new, since
    every page of the site has it.

    The line ends without the "$" that RFC 9309 has for the end of a path.
    Python's urllib.robotparser, for one, does not know it and would take
    the line for a path that ends in a dollar sign. Without it the line
    covers every path that begins with the script's name, and a site has
    no other.
    """
    return "Disallow: %s\n" % canary.script_path


def nginx_inject(canary):
    """nginx configuration for the location that serves the site's pages: it adds the script to every page.

    nginx can only add to a page it receives uncompressed, so where it
    proxies to an application the application has to be asked not to
    compress, with `proxy_set_header Accept-Encoding "";`. That line is the
    operator's to place and is not in this file. nginx hands proxy_set_header
    lines down from the server or http block only into a location that has
    none of its own, so the line here switched off every header set further
    out: tried on nginx 1.27.4, the application was then sent nginx's own
    name for it as Host and no X-Forwarded-For.
    """
    return (
        "# Generated by hlin.\n"
        "sub_filter '</head>' '<script src=\"%s\" defer></script></head>';\n"
        "sub_filter_once on;\n" % canary.script_path
    )
