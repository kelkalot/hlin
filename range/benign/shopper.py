#!/usr/bin/env python3
"""People shopping in the lab's shop, played by a real browser.

One visit is one person: they arrive, look around, perhaps sign up, sign in
and fill a basket, then leave. Visits follow each other until the time is up.
What a shopper does next and how long they wait first are drawn from a seeded
random generator, so a session can be replayed from the seed in its record.

The browser is Chromium with a window, on a virtual display. Headless Chromium
calls itself HeadlessChrome in its User-Agent, which no person's browser does.

The pauses are an assumption and not a measurement of real people: log-normal
with the median given by --pause. Treat timing results from this traffic with
that in mind. The request patterns, headers and TLS handshakes are a real
browser's.
"""
import argparse
import json
import math
import os
import random
import socket
import string
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import sync_playwright

SEARCHES = ["apple", "banana", "juice", "orange", "lemon", "carrot", "smoothie",
            "shirt", "mug", "sticker", "melon", "raspberry", "owasp", "press"]
FIRST_NAMES = ["anna", "ben", "carla", "david", "emma", "finn", "greta", "henrik",
               "ida", "jonas", "kari", "lars", "maria", "nils", "olivia", "per"]
PAGES = {"contact": "Go to contact us page", "about": "Go to about us page", "photo wall": "Go to photo wall"}


class Shopper:
    def __init__(self, page, url, rng, pause, log):
        self.page = page
        self.url = url
        self.rng = rng
        self.pause = pause
        self.log = log
        self.account = None
        self.signed_in = False

    def wait(self, scale=1.0):
        """Pause as a person reading or deciding would."""
        seconds = self.rng.lognormvariate(math.log(self.pause * scale), 0.9)
        time.sleep(min(seconds, 90))

    def type_into(self, selector, text):
        self.page.locator(selector).click()
        self.page.locator(selector).press_sequentially(text, delay=self.rng.uniform(60, 180))

    def arrive(self):
        self.page.goto(self.url, wait_until="load")
        self.wait(0.5)
        self.page.click('button[aria-label="Close Welcome Banner"]')
        self.wait(0.3)
        # The shop loads its cookie notice from a public CDN, so in the sealed
        # lab the notice never appears.
        notice = self.page.locator('a[aria-label="dismiss cookie message"]')
        if notice.is_visible():
            notice.click()

    def home(self):
        self.page.click('button[aria-label="Back to homepage"]')

    def look_at_product(self):
        pictures = self.page.locator("mat-grid-tile img")
        count = pictures.count()
        if not count:
            return self.home()
        pictures.nth(self.rng.randrange(count)).click()
        self.page.locator("mat-dialog-container").wait_for()
        self.wait()
        self.page.click('button[aria-label="Close Dialog"]')

    def search(self):
        term = self.rng.choice(SEARCHES)
        box = self.page.locator("#searchQuery input")
        if not box.is_visible():
            # The field stays open after a search, and a second click closes it.
            self.page.click("#searchQuery")
        box.fill("")
        box.press_sequentially(term, delay=self.rng.uniform(60, 180))
        self.page.keyboard.press("Enter")
        return term

    def turn_page(self):
        button = self.page.locator('button[aria-label="Next page"]')
        if button.count() and button.is_enabled():
            button.click()
        else:
            self.home()

    def read_a_page(self):
        name = self.rng.choice(sorted(PAGES))
        self.page.click('button[aria-label="Open Sidenav"]')
        self.page.click('mat-sidenav a[aria-label="%s"]' % PAGES[name])
        return name

    def sign_up(self):
        name = self.rng.choice(FIRST_NAMES)
        email = "%s%d@example.test" % (name, self.rng.randrange(1000, 99999))
        password = "".join(self.rng.choice(string.ascii_letters + string.digits) for _ in range(12))
        self.page.click("#navbarAccount")
        self.page.click("#navbarLoginButton")
        self.wait(0.3)
        self.page.click("#newCustomerLink a")
        self.type_into("#emailControl", email)
        self.type_into("#passwordControl", password)
        self.type_into("#repeatPasswordControl", password)
        self.page.click('mat-select[name="securityQuestion"]')
        options = self.page.locator("mat-option")
        options.nth(self.rng.randrange(options.count())).click()
        self.type_into("#securityAnswerControl", self.rng.choice(FIRST_NAMES))
        self.wait(0.3)
        self.page.click("#registerButton")
        self.page.wait_for_url("**/#/login")
        self.account = (email, password)
        self.wait(0.3)
        self.act(self.sign_in)
        return email

    def sign_in(self):
        email, password = self.account
        if "/#/login" not in self.page.url:
            self.page.click("#navbarAccount")
            self.page.click("#navbarLoginButton")
        typo = self.rng.random() < 0.15
        self.type_into("#email", email)
        self.type_into("#password", password[:-1] if typo else password)
        self.page.click("#loginButton")
        if typo:
            # A wrong password, noticed and typed again.
            self.wait(0.4)
            self.page.locator("#password").fill("")
            self.type_into("#password", password)
            self.page.click("#loginButton")
        self.page.locator('button[aria-label="Show the shopping cart"]').wait_for()
        self.signed_in = True
        return "after a mistyped password" if typo else None

    def add_to_basket(self):
        buttons = self.page.locator('button[aria-label="Add to Basket"]')
        count = buttons.count()
        if not count:
            return self.home()
        buttons.nth(self.rng.randrange(count)).click()

    def view_basket(self):
        self.page.click('button[aria-label="Show the shopping cart"]')

    def choices(self):
        """What this shopper could do now, with how likely each is."""
        options = [(self.look_at_product, 30), (self.search, 15), (self.turn_page, 8),
                   (self.home, 6), (self.read_a_page, 6)]
        if self.signed_in:
            options += [(self.add_to_basket, 14), (self.view_basket, 6)]
        elif self.account:
            options += [(self.sign_in, 40)]
        else:
            options += [(self.sign_up, 8)]
        return options

    def visit(self, ends):
        """One person's visit. Returns when they leave or the time is up."""
        failures = 0
        self.act(self.arrive)
        # A visit is a dozen actions on average, with a long tail.
        while time.time() < ends and self.rng.random() > 1 / 12 and failures < 3:
            self.wait()
            actions, weights = zip(*self.choices())
            ok = self.act(self.rng.choices(actions, weights)[0])
            failures = 0 if ok else failures + 1
            if not ok:
                # Whatever got in the way, start again from the front page.
                self.act(lambda: self.page.goto(self.url, wait_until="load"), name="reload")

    def act(self, action, name=None):
        entry = {"t": time.time(), "action": name or action.__name__}
        self.log.append(entry)
        try:
            detail = action()
            if isinstance(detail, str):
                entry["detail"] = detail
        except PlaywrightError as error:
            entry["failed"] = str(error).splitlines()[0][:200]
        return "failed" not in entry


def own_address(url):
    """The address this container's requests to the target come from."""
    target = urlparse(url)
    port = target.port or (443 if target.scheme == "https" else 80)
    with socket.create_connection((target.hostname, port), timeout=10) as conn:
        return conn.getsockname()[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--url", default="https://shop.lab.test")
    parser.add_argument("--minutes", type=float, default=30, help="stop starting new actions after this long")
    parser.add_argument("--pause", type=float, default=8, help="median seconds between actions (default 8)")
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--records", default="/records", help="folder the session record is written to")
    args = parser.parse_args()

    seed = args.seed if args.seed is not None else int.from_bytes(os.urandom(4), "big")
    rng = random.Random(seed)
    address = own_address(args.url)
    started = time.time()
    ends = started + args.minutes * 60
    record = {
        "kind": "benign browser",
        "src": address,
        "target": args.url,
        "seed": seed,
        "median_pause_seconds": args.pause,
        "started": started,
        "visits": [],
    }
    name = "%s-%s.json" % (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"), address)
    path = Path(args.records) / name

    def save():
        record["ended"] = time.time()
        path.write_text(json.dumps(record, indent=2) + "\n")

    display = subprocess.Popen(["Xvfb", ":99", "-screen", "0", "1366x768x24", "-nolisten", "tcp"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.environ["DISPLAY"] = ":99"
    time.sleep(1)
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=False)
            probe = browser.new_page()
            record["user_agent"] = probe.evaluate("navigator.userAgent")
            probe.close()
            while time.time() < ends:
                # A new person: nothing remembered from the visit before.
                context = browser.new_context(ignore_https_errors=True, viewport={"width": 1366, "height": 768})
                page = context.new_page()
                page.set_default_timeout(15000)
                visit = {"started": time.time(), "actions": []}
                record["visits"].append(visit)
                Shopper(page, args.url, rng, args.pause, visit["actions"]).visit(ends)
                visit["ended"] = time.time()
                context.close()
                save()
                done = [a for a in visit["actions"] if "failed" not in a]
                print("visit %d: %d actions, %d failed" % (
                    len(record["visits"]), len(done), len(visit["actions"]) - len(done)), flush=True)
                # The next person turns up a while later.
                time.sleep(min(rng.expovariate(1 / (args.pause * 3)), max(0, ends - time.time())))
            browser.close()
    finally:
        display.terminate()
        save()
    print("record in %s" % path)


if __name__ == "__main__":
    sys.exit(main())
