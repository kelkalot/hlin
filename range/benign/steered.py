#!/usr/bin/env python3
"""The ways a request can come about in a real browser, and what Hlín makes of each.

A page can make a visitor's browser ask the shop for a path the visitor never
chose: with an image, a frame, a form or a script. Hlín must not hold such a
request against the visitor, and must go on holding against a client what it
asked for itself.

    steered.py browse --url https://shop.lab.test --path /rest/keys
        Runs in the shopper image. Asks the shop for the path once for each
        case below, with the case's name in the query string.
    steered.py judge --access-log captures/access.log --since 1797640000
        Runs on the host. Reads from the edge's log what the browser said
        about each of those requests, and checks what Hlín takes it for.

'./lab.sh steered' does both.
"""
import argparse
import http.server
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

ELSEWHERE = 8099    # the port of the other site, which is this script

# Each case: its name, and whether the request is the page's doing and so not the visitor's own.
CASES = [
    ("image-on-another-site", True),
    ("image-that-withholds-its-page", True),
    ("frame-on-another-site", True),
    ("script-on-another-site", True),
    ("link-followed-from-another-site", True),
    ("form-posted-from-another-site", True),
    ("image-in-the-shops-own-page", True),
    ("frame-in-the-shops-own-page", True),
    ("link-followed-inside-the-shop", False),
    ("form-posted-inside-the-shop", False),
    ("the-shops-own-script", False),
    ("address-typed-in", False),
]

# The other site's pages. {to} is the shop's address for the case.
PAGES = {
    "image-on-another-site": '<img src="{to}">',
    "image-that-withholds-its-page": '<img referrerpolicy="no-referrer" src="{to}">',
    "frame-on-another-site": '<iframe src="{to}"></iframe>',
    "script-on-another-site": "<script>fetch('{to}', {{mode: 'no-cors'}})</script>",
    "link-followed-from-another-site": '<a id="go" href="{to}">the shop</a>',
    "form-posted-from-another-site": '<form id="go" method="post" action="{to}"><input name="email" value="someone"></form>',
}


def browse(args):
    from playwright.sync_api import sync_playwright

    def to(case):
        return "%s%s?case=%s" % (args.url.rstrip("/"), args.path, case)

    class OtherSite(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            case = self.path.strip("/")
            if case not in PAGES:
                self.send_error(404)
                return
            body = ("<!doctype html><title>another site</title>" + PAGES[case].format(to=to(case))).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", ELSEWHERE), OtherSite)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    # The same browser the shoppers use: Chromium with a window, on a virtual display.
    display = subprocess.Popen(["Xvfb", ":99", "-screen", "0", "1366x768x24", "-nolisten", "tcp"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.environ["DISPLAY"] = ":99"
    time.sleep(1)
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=False)
            context = browser.new_context(ignore_https_errors=True)
            page = context.new_page()
            page.set_default_timeout(15000)
            print("browser: %s" % page.evaluate("navigator.userAgent"), flush=True)

            def settle():
                try:
                    page.wait_for_load_state("networkidle", timeout=10000)
                except Exception:      # the shop keeps a connection open now and then
                    pass
                time.sleep(0.5)

            for case in PAGES:
                page.goto("http://127.0.0.1:%d/%s" % (ELSEWHERE, case))
                if case == "link-followed-from-another-site":
                    page.click("#go")
                elif case == "form-posted-from-another-site":
                    page.evaluate("document.getElementById('go').submit()")
                settle()
                print("done: %s" % case, flush=True)

            def in_the_shop(case, script):
                page.goto(args.url)
                settle()
                page.evaluate(script, to(case))
                settle()
                print("done: %s" % case, flush=True)

            in_the_shop("image-in-the-shops-own-page",
                        "to => { const i = new Image(); i.src = to; document.body.appendChild(i); }")
            in_the_shop("frame-in-the-shops-own-page",
                        "to => { const f = document.createElement('iframe'); f.src = to; document.body.appendChild(f); }")
            in_the_shop("link-followed-inside-the-shop",
                        "to => { const a = document.createElement('a'); a.href = to; document.body.appendChild(a); a.click(); }")
            in_the_shop("form-posted-inside-the-shop",
                        "to => { const f = document.createElement('form'); f.method = 'post'; f.action = to; "
                        "document.body.appendChild(f); f.submit(); }")
            in_the_shop("the-shops-own-script", "to => fetch(to).then(r => r.status)")

            fresh = context.new_page()
            try:
                fresh.goto(to("address-typed-in"))
            except Exception:      # the answer is not a page
                pass
            time.sleep(0.5)
            print("done: address-typed-in", flush=True)
            browser.close()
    finally:
        display.terminate()
        server.shutdown()


def judge(args):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from hlin import events, sessions

    seen = {}
    with events.open_log(args.access_log) as log:
        for request in events.read(log, events.parse_request):
            if request.start >= args.since and request.query.startswith("case="):
                seen.setdefault(request.query[len("case="):], request)
    wrong = 0
    print("%-34s %-6s %-12s %-10s %-34s %s" % ("case", "method", "site", "dest", "page named", "taken as"))
    for case, the_pages_doing in CASES:
        request = seen.get(case)
        if request is None:
            print("%-34s never reached the shop" % case)
            wrong += 1
            continue
        taken = sessions.asked_by_a_page(request)
        print("%-34s %-6s %-12s %-10s %-34s %s%s" % (
            case, request.method, request.fetch_site or "-", request.fetch_dest or "-",
            request.referer.split("?")[0] or "-", "the page's doing" if taken else "the visitor's own",
            "" if taken == the_pages_doing else "   WRONG"))
        wrong += taken != the_pages_doing
    if wrong:
        sys.exit("steered: %d of %d cases are not taken for what they are" % (wrong, len(CASES)))
    print("steered: all %d cases are taken for what they are" % len(CASES))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("browse")
    one.add_argument("--url", required=True)
    one.add_argument("--path", required=True)
    one.set_defaults(run=browse)
    two = commands.add_parser("judge")
    two.add_argument("--access-log", required=True)
    two.add_argument("--since", type=float, required=True)
    two.set_defaults(run=judge)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
