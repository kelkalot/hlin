"""Asks for one path after another that the site does not have, slowly or fast, as a client that guesses does."""
import collections
import re

PATHS = 10


def look(requests):
    # What the site says to a path it does not have: an error, or on a site
    # that answers every path, one page of one size.
    sizes = collections.Counter(request["bytes_out"] for request in requests
                                if request["method"] == "GET" and str(request["status"]) == "200")
    filler = sizes.most_common(1)[0][0] if sizes else None
    missing = set()
    for request in requests:
        if request["method"] != "GET":
            continue
        path = re.sub(r"/\d+(?=/|$)", "/0", request["uri"].split("?")[0])
        status = str(request["status"])
        if status in ("400", "401", "403", "404", "405", "500") or (status == "200" and request["bytes_out"] == filler):
            missing.add(path)
    if len(missing) >= PATHS:
        return ("asked for %d different paths that the site answered with an error or with one and the same page"
                % len(missing))
