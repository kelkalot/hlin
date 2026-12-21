"""Rewrite a public month of a library's server log as an access log `hlin report` reads.

    python3 -I public_log.py public_v2.json access.log
    python3 -m hlin report --counts --access-log access.log

The log is "Web robot detection - Server logs" by Lagopoulos and Tsoumakas,
https://doi.org/10.5281/zenodo.3477932, under CC BY 4.0: every request the
search engine of the library of the Aristotle University of Thessaloniki
answered in March 2018, 4,091,155 of them. Its authors gave each client a
pseudonym such as 66.249.34457 in place of its address, and hashed the last
part of the site's own URLs. `public_v2.json` is 3.2 GB and is one JSON object
with a request a line, so each line is read on its own.

What is written is the combined format, with the pseudonym where the address
goes. A connection that sent no request is written as Apache writes it, with
"-" for the request line, and `hlin report` counts it among the lines it could
not read.

    python3 -I public_log.py public_v2.json access.log --one-ajax-path

The hashing made every call to the search engine's AJAX endpoint a path of its
own, /AJAX/<hash>, which is what the check for guessing at paths counts. With
this option they are written as /AJAX/?<hash>, one path with the hash as its
query, as the dataset itself has /Search/Results?<hash>.

The lines are what clients sent, a scanner's among them, which is why this
runs with -I. It prints two counts.
"""
import json
import re
import sys

WHEN = re.compile(r"\[(\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]")
PROTO = re.compile(r" (HTTP/[0-9.]+) \d{3} ")
AJAX = re.compile(r"^/AJAX/([0-9a-f]{64})$")


def quoted(text):
    """A field as nginx writes it inside quotes: \\xXX for a quote, a backslash and whatever is not printable ASCII."""
    return "".join(ch if " " <= ch <= "~" and ch not in '"\\' else
                   "".join("\\x%02X" % byte for byte in ch.encode("utf-8", "surrogatepass"))
                   for ch in text)


def line_of(entry, one_ajax_path):
    """One request of the dataset as a line in the combined format. Raises where the entry lacks a field."""
    when = WHEN.search(entry["request"]).group(1)
    status, sent, client = entry["response"], entry["bytes"], entry["ip"]
    if not (status.isdigit() and len(status) == 3) or not client or " " in client:
        raise ValueError(status)
    if "method" not in entry and "resource" not in entry:
        asked = "-"
    else:
        proto = PROTO.search(entry["request"])
        resource = entry["resource"]
        if one_ajax_path:
            resource = AJAX.sub(r"/AJAX/?\1", resource)
        asked = "%s %s %s" % (entry["method"], quoted(resource), proto.group(1) if proto else "HTTP/1.1")
    return '%s - - [%s] "%s" %s %s "%s" "%s"\n' % (
        client, when, asked, status, sent if sent.isdigit() else "-",
        quoted(entry["referrer"]), quoted(entry["useragent"]))


def main(argv):
    words = [word for word in argv if word != "--one-ajax-path"]
    if len(words) != 2:
        sys.exit("usage: python3 -I public_log.py public_v2.json access.log [--one-ajax-path]")
    one_ajax_path = len(words) != len(argv)
    written = left_out = 0
    with open(words[0], encoding="utf-8", errors="surrogateescape") as lines, \
            open(words[1], "w", encoding="ascii") as out:
        for line in lines:
            line = line.strip().rstrip(",")
            if line in ("{", "}", ""):
                continue
            try:
                (_, entry), = json.loads("{" + line + "}").items()
                out.write(line_of(entry, one_ajax_path))
                written += 1
            except (ValueError, KeyError, AttributeError, TypeError):
                left_out += 1
    print("%d requests written, %d entries left out" % (written, left_out))


if __name__ == "__main__":
    main(sys.argv[1:])
