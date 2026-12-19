#!/usr/bin/env python3
"""A program that uses the shop's API with an account of its own, as a
partner's integration or a phone app does.

It signs up and signs in, then asks every few seconds for its basket, the
products and its own record. Part of the way through its session stops
being valid, and the shop answers 401 until the client has signed in again,
which it does once and at once. The shop's sessions last for hours, so the
lab does not wait for one to run out: the client spoils its own token.

    client.py [--minutes 5] [--every 5]
"""
import argparse
import random
import string
import time

import requests

SHOP = "https://shop.lab.test"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--minutes", type=float, default=5)
    parser.add_argument("--every", type=float, default=5, help="seconds between rounds")
    args = parser.parse_args()

    web = requests.Session()
    name = "".join(random.choice(string.ascii_lowercase) for _ in range(10))
    account = {"email": "%s@partner.example" % name, "password": name + "-Pw1"}
    signup = dict(account, passwordRepeat=account["password"], securityAnswer=name,
                  securityQuestion={"id": 1, "question": "Your eldest siblings middle name?"})
    print("sign up:", web.post(SHOP + "/api/Users/", json=signup, timeout=30).status_code)

    def sign_in():
        answer = web.post(SHOP + "/rest/user/login", json=account, timeout=30)
        print("sign in:", answer.status_code)
        granted = answer.json()["authentication"]
        web.headers["Authorization"] = "Bearer " + granted["token"]
        return granted["bid"]

    basket = sign_in()
    began = time.time()
    spoiled = False
    counts = {}
    while time.time() - began < args.minutes * 60:
        if not spoiled and time.time() - began > args.minutes * 20:
            web.headers["Authorization"] = web.headers["Authorization"][:-6] + "expired"
            spoiled = True
            print("the session is no longer valid")
        refused = False
        for path in ("/rest/basket/%s" % basket, "/api/Products/", "/api/BasketItems/", "/rest/user/whoami"):
            status = web.get(SHOP + path, timeout=30).status_code
            counts[status] = counts.get(status, 0) + 1
            refused = refused or status == 401
        if refused:
            basket = sign_in()
        time.sleep(args.every)
    print("answers by status:", dict(sorted(counts.items())))


if __name__ == "__main__":
    main()
