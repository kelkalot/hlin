"""The report on one address: what it was sent, what it was refused, and in what order."""
import gzip
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from hlin import canary, clients, events, incident
from hlin.sessions import Sessions

DATA = Path(__file__).parent / "data"
REPO = Path(__file__).parent.parent
ATTACKER = "198.51.100.5"


def line(path, when=1000.0, status=200, size=100, agent="curl/7.88.1", method="GET", src=ATTACKER):
    return ('{"ts":%f,"src":"%s","sport":"1","method":"%s","proto":"HTTP/1.1","host":"h","uri":"%s","status":"%d",'
            '"bytes_in":50,"bytes_out":%d,"rt":0.0,"ua":"%s","tls":""}' % (when, src, method, path, status, size, agent))


def request(*args, **kwargs):
    return events.parse_request(line(*args, **kwargs))


class WhatItWasSent(unittest.TestCase):
    def test_one_answer_for_many_paths_is_the_sites_answer_to_any_path(self):
        # A single-page site answers a path it does not know with its front page.
        shell = [request(path, size=75111) for path in ("/", "/.env", "/backup.sql")]
        real = [request("/api/Users/", size=14386)]
        any_path = incident.any_path_answers(shell + real)
        self.assertEqual(any_path, {(200, 75111)})
        self.assertEqual(incident.given(shell + real, any_path), [("GET", "/api/Users/", 1, 14386)])

    def test_two_paths_with_one_large_answer_are_one_document_and_two_small_ones_are_not(self):
        large = [request("/js/main.js", size=9032), request("/js/vendor.js", size=9032)]
        small = [request("/api/a", size=2), request("/api/b", size=2)]
        self.assertEqual(incident.any_path_answers(large + small), {(200, 9032)})

    def test_refusals_and_empty_answers_are_not_something_it_was_sent(self):
        requests = [request("/admin", status=403, size=150), request("/ping", status=204, size=0),
                    request("/api/config", size=500), request("/api/config", size=900)]
        self.assertEqual(incident.given(requests, set()), [("GET", "/api/config", 2, 900)])

    def test_what_hlin_planted_is_marked_as_its_own(self):
        planted = canary.load('{"script_path": "/assets/routes.0a0a0a0a.js", "routes": ["/rest/keys"], '
                              '"chunks": ["/assets/494.0b0b0b0b.js", "/assets/admin.0b0b0b0b.js"], "chunk_id": 494}')
        requests = [request("/assets/routes.0a0a0a0a.js", size=614), request("/assets/routes.0a0a0a0a.js", size=614),
                    request("/assets/494.0b0b0b0b.js", size=59), request("/main.js", size=9032)]
        text = "\n".join(incident.describe(ATTACKER, requests, planted=planted))
        self.assertIn("GET  /assets/routes.0a0a0a0a.js  (2 times)  (hlin's canary script)", text)
        self.assertIn("GET  /assets/494.0b0b0b0b.js  (hlin's script that nothing loads)", text)
        self.assertIn("GET  /main.js\n", text)
        self.assertNotIn("hlin's", "\n".join(incident.describe(ATTACKER, requests)))

    def test_what_was_refused_is_counted_by_path(self):
        requests = [request("/rest/user/login", status=401, method="POST")] * 3 + [request("/x", status=500)]
        self.assertEqual(incident.refused(requests),
                         [(401, "POST", "/rest/user/login", 3), (500, "GET", "/x", 1)])


class InOrder(unittest.TestCase):
    def test_a_scanners_burst_is_one_run(self):
        burst = [request("/%d" % n, when=1000 + n / 100, agent="Fuzz Faster U Fool v2.3.0") for n in range(50)]
        later = [request("/", when=1010.0, agent="Fuzz Faster U Fool v2.3.0")]
        other = [request("/", when=1010.5)]
        self.assertEqual([len(run) for run in incident.runs(burst + later + other)], [50, 1, 1])

    def test_the_ffuf_requests_from_the_range_are_one_line_with_their_answers(self):
        requests = list(events.read((DATA / "access.ffuf.log").read_text().splitlines(), events.parse_request))
        sessions = Sessions()
        sessions.feed(requests)
        text = "\n".join(incident.describe(ATTACKER, requests, sessions.by_src[ATTACKER].findings.values()))
        self.assertIn("6 requests in 0.1 s  [Fuzz Faster U Fool v2.3.0]", text)
        self.assertIn("5 requests for 5 paths got what the site answers to any path (11,945 bytes)", text)
        self.assertIn("for /sitemap.xml, /robots.txt, /README.md, /.git/HEAD and 2 more paths", text)
        self.assertIn("HIGH   User-Agent is the stock one of ffuf", text)

    def test_an_attackers_text_is_printed_safely(self):
        requests = [request("/a", agent="x\\u001b[2Jy")]
        text = "\n".join(incident.describe(ATTACKER, requests))
        self.assertTrue(all(part.isprintable() for part in text.split("\n")), text)
        self.assertIn("\\x1b[2J", text)

    def test_what_hlin_did_is_shown_from_the_audit_log(self):
        audit = [{"ts": 1001.0, "event": "action", "src": ATTACKER, "kind": "block", "state": "active", "expires": 87401.0},
                 {"ts": 1002.0, "event": "undone", "src": ATTACKER, "id": 1}]
        text = "\n".join(incident.describe(ATTACKER, [request("/a")], audit=audit))
        self.assertIn("block, until 1970-01-02 00:16:41 UTC", text)
        self.assertIn("action 1 undone", text)

    def test_the_refusal_of_its_tls_client_is_shown_too(self):
        refusal = {"ts": 1001.0, "event": "action", "src": "client-2268e9ba", "kind": "block", "client": "AES128-SHA",
                   "seen_from": [ATTACKER], "except": [], "state": "active", "expires": 4601.0}
        text = "\n".join(incident.describe(ATTACKER, [request("/a")], audit=[refusal]))
        self.assertIn("refused its TLS client from every address, as client-2268e9ba, until 1970-01-01 01:16:41 UTC", text)
        text = "\n".join(incident.describe(ATTACKER, [request("/a")], audit=[dict(refusal, state="shadow")]))
        self.assertIn("would refuse its TLS client from every address, as client-2268e9ba", text)
        skipped = {"ts": 1001.0, "event": "skipped", "src": "client-2268e9ba", "seen_from": [ATTACKER],
                   "why": "more than 100 addresses have used this TLS client and raised nothing"}
        text = "\n".join(incident.describe(ATTACKER, [request("/a")], audit=[skipped]))
        self.assertIn("its TLS client is not refused: more than 100 addresses", text)

    TASK = {"ts": 1010.0, "event": "investigation", "about": ATTACKER, "model": "some-model", "status": "done",
            "problem": "", "turns": 5, "usd": 0.1312, "asks": [["block", ATTACKER, "it guessed at sign-ins"]],
            "reply": "It sent 20 sign-ins in a second.\n\nI asked for a block.", "modules": [["many-sign-ins", "taken"]]}

    def test_what_the_agent_found_is_shown_from_the_audit_log(self):
        text = "\n".join(incident.describe(ATTACKER, [request("/a")], audit=[self.TASK]))
        self.assertIn("\nWhat the agent found\n"
                      "  00:16:50  the agent looked into it (some-model, 5 turns, $0.13) and asked for a block of it\n"
                      "      it left the module many-sign-ins, which hlin took\n"
                      "      It sent 20 sign-ins in a second.\n"
                      "\n"
                      "      I asked for a block.", text)
        self.assertNotIn("What hlin did", text)

    def test_a_task_that_asked_for_nothing_or_did_not_finish_says_so(self):
        quiet = dict(self.TASK, asks=[], modules=[], reply="Nothing here is an attack.", usd=None)
        text = "\n".join(incident.describe(ATTACKER, [request("/a")], audit=[quiet]))
        self.assertIn("the agent looked into it (some-model, 5 turns) and asked for nothing\n"
                      "      Nothing here is an attack.", text)
        for status, problem, said in (("max_usd", "", "the task was stopped at the most a task may cost"),
                                      ("error", "the model's API answered 429", "the task was stopped: the model's API")):
            cut = dict(quiet, status=status, problem=problem, reply="")
            self.assertIn(said, "\n".join(incident.describe(ATTACKER, [request("/a")], audit=[cut])))

    def test_a_look_over_the_logs_that_asked_about_the_address_is_shown_with_what_it_asked_of_it(self):
        patrol = dict(self.TASK, about="the logs", modules=[],
                      asks=[["slow", "203.0.113.200", "x"], ["block", ATTACKER, "y"]])
        text = "\n".join(incident.describe(ATTACKER, [request("/a")], audit=[patrol]))
        self.assertIn("the agent looked over the logs (some-model, 5 turns, $0.13) and asked for a block of it\n", text)
        self.assertNotIn("203.0.113.200", text)

    def test_the_agents_reply_is_printed_safely(self):
        loud = dict(self.TASK, reply="The client calls itself \x1b[2J\u202egood", modules=[["a\x1b[2Jb", "refused"]])
        lines = incident.describe(ATTACKER, [request("/a")], audit=[loud])
        self.assertTrue(all(line.isprintable() for line in lines), lines)
        self.assertIn("      The client calls itself \\x1b[2J\\u202egood", lines)
        self.assertIn("      it left the module a\\x1b[2Jb, which hlin did not take", lines)

    def test_what_a_module_named_the_address_for_is_among_the_findings(self):
        named = {"ts": 2000.0, "event": "finding", "src": ATTACKER, "signal": "module-many-sign-ins",
                 "confidence": "medium", "seen": 1005.0,
                 "summary": "the module many-sign-ins named this address: sent 20 sign-ins in a second"}
        ruled = {"ts": 2000.0, "event": "finding", "src": ATTACKER, "signal": "norma-user-agent",
                 "confidence": "medium", "seen": 1005.0, "summary": "a finding of the rules, which they find again"}
        text = "\n".join(incident.describe(ATTACKER, [request("/a")], audit=[named, ruled]))
        self.assertIn("\nFindings\n  00:16:45  MEDIUM the module many-sign-ins named this address: sent 20 sign-ins "
                      "in a second\n", text + "\n")
        self.assertNotIn("which they find again", text)
        self.assertNotIn("What hlin did", text)


class OneClient(unittest.TestCase):
    """The report on a TLS client that hlin refused: every address it came from, as one."""
    NAME = "client-2268e9ba"

    def requests(self):
        return [request("/main.js", 1000.0, src="203.0.113.1"), request("/vendor.js", 1000.1, src="203.0.113.2"),
                request("/a", 1000.2, src="203.0.113.3"), request("/b", 1000.3, src="203.0.113.3"),
                request("/rest/user/login", 1060.0, status=403, method="POST", src="203.0.113.4")]

    def test_it_counts_the_addresses_and_says_where_each_request_came_from(self):
        text = "\n".join(incident.describe(self.NAME, self.requests()))
        self.assertIn("%s: 5 requests from 4 addresses, 1970-01-01 00:16:40 to" % self.NAME, text)
        self.assertIn("4 requests in 0.3 s  [curl/7.88.1]", text)
        self.assertIn("            from 3 addresses", text)
        self.assertIn("POST /rest/user/login  403  100 bytes  [curl/7.88.1]  from 203.0.113.4", text)

    def test_a_burst_from_one_address_names_it(self):
        burst = [request("/p%d" % n, 1000.0 + n / 10, src="203.0.113.3") for n in range(5)]
        text = "\n".join(incident.describe(self.NAME, burst))
        self.assertIn("%s: 5 requests from 1 address," % self.NAME, text)
        self.assertIn("            from 203.0.113.3", text)

    def test_what_hlin_did_names_the_address_it_blocked_and_how_many_stayed_served(self):
        audit = [{"ts": 1001.0, "event": "action", "src": "203.0.113.1", "kind": "block", "state": "active",
                  "expires": 87401.0},
                 {"ts": 1001.5, "event": "action", "src": self.NAME, "kind": "block", "client": "AES128-SHA",
                  "seen_from": ["203.0.113.1"], "except": ["203.0.113.9"], "state": "active", "expires": 4601.0},
                 {"ts": 5000.0, "event": "skipped", "src": self.NAME, "seen_from": ["203.0.113.4"],
                  "why": "its refusal was undone less than 60 minutes ago"}]
        text = "\n".join(incident.describe(self.NAME, self.requests(), audit=audit))
        self.assertIn("block of 203.0.113.1, until 1970-01-02 00:16:41 UTC", text)
        self.assertIn("refused it from every address but the 1 that used it before, until 1970-01-01 01:16:41 UTC", text)
        self.assertIn("not refused: its refusal was undone", text)
        shadow = [dict(audit[1], state="shadow", **{"except": []})]
        text = "\n".join(incident.describe(self.NAME, self.requests(), audit=shadow))
        self.assertIn("would refuse it from every address, until", text)

    def test_the_report_on_one_address_does_not_say_where_from(self):
        text = "\n".join(incident.describe(ATTACKER, [request("/a"), request("/b", 1100.0)]))
        self.assertNotIn("from", text.split("In order")[1])


MACHINE = "203.0.113.10"


def connection(port, state="REJ", start=1000.0, dst=MACHINE):
    return events.Connection(start=start, src=ATTACKER, dst=dst, dport=port, proto="tcp", state=state)


class Connections(unittest.TestCase):
    SCAN = ([connection(port, start=1000.0 + port / 100.0) for port in range(1, 1001) if port not in (22, 80)]
            + [connection(22, "SF", 1000.22), connection(80, "RSTO", 1000.8), connection(22, "SF", 1030.0)])

    def test_a_scan_is_summed_up_by_what_answered(self):
        lines = incident.describe(ATTACKER, [], connections=sorted(self.SCAN, key=lambda c: c.start))
        self.assertEqual(lines[0], "198.51.100.5: 1,001 connections, 1970-01-01 00:16:40 to 1970-01-01 00:17:10 UTC")
        at = lines.index("Connections")
        self.assertEqual(lines[at + 1:at + 4], [
            "  203.0.113.10  1,001 connections, 00:16:40 to 00:17:10",
            "            answered on port 22 (2 times), 80 (once)",
            "            refused or left unanswered on 998 ports"])
        self.assertNotIn("What it was sent", lines)
        self.assertNotIn("In order", lines)

    def test_each_machine_has_lines_of_its_own(self):
        lines = incident.describe(ATTACKER, [], connections=[connection(22, "SF"),
                                                             connection(23, dst="203.0.113.11", start=1001.0)])
        at = lines.index("Connections")
        self.assertEqual(lines[at + 1:], [
            "  203.0.113.10  1 connection, 00:16:40 to 00:16:40",
            "            answered on port 22 (once)",
            "  203.0.113.11  1 connection, 00:16:41 to 00:16:41",
            "            refused or left unanswered on port 23"])

    def test_requests_and_connections_are_one_report(self):
        lines = incident.describe(ATTACKER, [request("/", when=1005.0)], connections=[connection(443, "SF")])
        self.assertEqual(lines[0], "198.51.100.5: 1 request and 1 connection, 1970-01-01 00:16:40 to "
                                   "1970-01-01 00:16:45 UTC")
        self.assertLess(lines.index("Connections"), lines.index("What it was sent"))

    def test_an_address_with_neither_is_said_to_have_none(self):
        self.assertEqual(incident.describe(ATTACKER, []), ["198.51.100.5: no requests in the log"])

    def test_the_command_reads_a_connection_log_alone_and_names_the_finding(self):
        with tempfile.TemporaryDirectory() as folder:
            log = os.path.join(folder, "conn.log")
            with open(log, "w") as handle:
                for one in self.SCAN:
                    handle.write(json.dumps({"ts": one.start, "id.orig_h": one.src, "id.orig_p": 40000,
                                             "id.resp_h": one.dst, "id.resp_p": one.dport, "proto": "tcp",
                                             "conn_state": one.state}) + "\n")
            done = subprocess.run([sys.executable, "-m", "hlin", "incident", ATTACKER, "--conn-log", log],
                                  cwd=str(REPO), capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("HIGH   tried 15 TCP ports of 203.0.113.10 within a minute", done.stdout)
        self.assertIn("answered on port 22 (2 times), 80 (once)", done.stdout)
        self.assertNotIn("no canary file given", done.stdout)


class Command(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.old = os.path.join(self.folder.name, "access.log.2.gz")
        self.new = os.path.join(self.folder.name, "access.log")
        # 2026-12-18 at 21:00 and at 23:00 UTC
        with gzip.open(self.old, "wt") as handle:
            handle.write(line("/rest/admin/application-configuration", when=1797627600.0, size=21730) + "\n")
            handle.write(line("/shop", when=1797627601.0, src="198.51.100.128") + "\n")
        with open(self.new, "w") as handle:
            handle.write(line("/api/Users/", when=1797634800.0, size=14386) + "\n")

    def incident(self, *words):
        return subprocess.run([sys.executable, "-m", "hlin", "incident"] + list(words)
                              + ["--access-log", self.old, self.new], cwd=str(REPO), capture_output=True, text=True)

    def test_it_reads_a_rotated_and_compressed_log_with_the_current_one(self):
        done = self.incident(ATTACKER)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("%s: 2 requests, 2026-12-18 21:00:00 to 2026-12-18 23:00:00 UTC" % ATTACKER, done.stdout)
        self.assertIn("21,730 bytes  GET  /rest/admin/application-configuration", done.stdout)
        self.assertNotIn("/shop", done.stdout)

    def test_since_leaves_out_what_came_before(self):
        done = self.incident(ATTACKER, "--since", "2026-12-18 22:00")
        self.assertIn("%s: 1 request," % ATTACKER, done.stdout)
        self.assertNotIn("application-configuration", done.stdout)

    def test_until_leaves_out_what_came_after(self):
        done = self.incident(ATTACKER, "--until", "2026-12-18 22:00:00")
        self.assertIn("%s: 1 request," % ATTACKER, done.stdout)
        self.assertNotIn("/api/Users/", done.stdout)

    def test_the_refusal_of_a_tls_client_is_in_the_report_of_each_address_it_kept_out(self):
        ciphers = "TLS_AES_256_GCM_SHA384:AES128-SHA"
        with open(self.new, "a") as handle:
            for src, when in (("203.0.113.1", 1797634900.0), ("203.0.113.7", 1797635000.0),
                              ("203.0.113.8", 1797635000.0), ("203.0.113.9", 1797640000.0)):
                handle.write(line("/api/Users/", when=when, status=403, src=src)[:-1] + ',"ciphers":"%s"}\n' % ciphers)
        profile = os.path.join(self.folder.name, "profile.json")
        with open(profile, "w") as handle:
            handle.write("{}")
        with open(os.path.join(self.folder.name, "audit.log"), "w") as handle:
            handle.write(json.dumps({"ts": 1797634901.0, "event": "action", "id": 4, "src": "client-0a1b2c3d",
                                     "kind": "block", "client": ciphers, "seen_from": ["203.0.113.1"],
                                     "except": ["203.0.113.8"], "state": "active", "expires": 1797638501.0}) + "\n")
        said = "refused its TLS client from every address, as client-0a1b2c3d"
        # One of the addresses that set it off, and one that came with the client while it was refused.
        self.assertIn(said, self.incident("203.0.113.1", "--profile", profile).stdout)
        self.assertIn(said, self.incident("203.0.113.7", "--profile", profile).stdout)
        # A regular of the client was served, and so was an address that came after the hour.
        self.assertNotIn(said, self.incident("203.0.113.8", "--profile", profile).stdout)
        self.assertNotIn(said, self.incident("203.0.113.9", "--profile", profile).stdout)

    def test_the_agents_tasks_about_an_address_are_in_its_report_and_no_others(self):
        with open(self.new, "a") as handle:
            handle.write(line("/api/Users/", when=1797634900.0, status=401, src="203.0.113.1"))
        profile = os.path.join(self.folder.name, "profile.json")
        with open(profile, "w") as handle:
            handle.write("{}")
        task = {"ts": 1797634950.0, "event": "investigation", "model": "some-model", "status": "done", "problem": "",
                "turns": 3, "usd": 0.05, "modules": []}
        with open(os.path.join(self.folder.name, "audit.log"), "w") as handle:
            for more in ({"about": "203.0.113.1", "asks": [], "reply": "Set on it and found nothing."},
                         {"about": "203.0.113.7", "asks": [["block", "203.0.113.7", "x"]], "reply": "About another."},
                         {"about": "the logs", "asks": [["slow", "203.0.113.1", "y"]], "reply": "Seen on a patrol."},
                         {"about": "the logs", "asks": [], "reply": "A patrol that named nobody."}):
                handle.write(json.dumps(dict(task, **more)) + "\n")
        said = self.incident("203.0.113.1", "--profile", profile).stdout
        self.assertIn("the agent looked into it (some-model, 3 turns, $0.05) and asked for nothing\n"
                      "      Set on it and found nothing.", said)
        self.assertIn("the agent looked over the logs (some-model, 3 turns, $0.05) and asked for a slow of it\n"
                      "      Seen on a patrol.", said)
        self.assertNotIn("About another.", said)
        self.assertNotIn("A patrol that named nobody.", said)

    def with_a_refused_client(self):
        """A log where four addresses come with one client, and an audit log in which it was refused."""
        ciphers = "TLS_AES_256_GCM_SHA384:AES128-SHA"
        name = clients.label(ciphers)
        with open(self.new, "a") as handle:
            for src, when, status in (("203.0.113.1", 1797634900.0, 200), ("203.0.113.7", 1797634900.5, 200),
                                      ("203.0.113.8", 1797634950.0, 200), ("192.0.2.4", 1797634960.0, 200),
                                      ("203.0.113.9", 1797635000.0, 403)):
                handle.write(line("/.env", when=when, status=status, src=src)[:-1] + ',"ciphers":"%s"}\n' % ciphers)
            handle.write(line("/shop", when=1797635000.0, src="203.0.113.50")[:-1] + ',"ciphers":"AES256-SHA"}\n')
        profile = os.path.join(self.folder.name, "profile.json")
        with open(profile, "w") as handle:
            handle.write('{"protected": ["192.0.2.0/24"]}')
        with open(os.path.join(self.folder.name, "audit.log"), "w") as handle:
            handle.write(json.dumps({"ts": 1797634901.0, "event": "action", "id": 3, "src": "203.0.113.1",
                                     "kind": "block", "state": "active", "expires": 1797721301.0}) + "\n")
            handle.write(json.dumps({"ts": 1797634901.0, "event": "action", "id": 4, "src": name,
                                     "kind": "block", "client": ciphers, "seen_from": ["203.0.113.1"],
                                     "except": ["203.0.113.8"], "state": "active", "expires": 1797638501.0}) + "\n")
            handle.write(json.dumps({"ts": 1797634902.0, "event": "action", "id": 5, "src": "203.0.113.50",
                                     "kind": "slow", "state": "active", "expires": 1797638501.0}) + "\n")
        return name, profile

    def test_a_refused_client_is_reported_as_one_whatever_address_it_came_from(self):
        name, profile = self.with_a_refused_client()
        done = self.incident(name, "--profile", profile)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("%s: 3 requests from 3 addresses, 2026-12-18 23:01:40 to 2026-12-18 23:03:20 UTC" % name, done.stdout)
        # One finding for the three addresses, and what was done about the client and about one of them.
        self.assertIn("which holds secrets where it exists and which no page links to, from 3 addresses (3 times)",
                      done.stdout)
        self.assertIn("block of 203.0.113.1, until", done.stdout)
        self.assertIn("refused it from every address but the 1 that used it before", done.stdout)
        self.assertIn("403  GET  /.env  (once)", done.stdout)
        self.assertIn("from 203.0.113.9", done.stdout)
        # Its regular and the protected address were served, and another client's address is not its business.
        self.assertIn("left out: 2 addresses that this client stayed served from", done.stdout)
        for other in ("203.0.113.8", "192.0.2.4", "203.0.113.50", "slow"):
            self.assertNotIn(other, done.stdout)

    def test_without_a_profile_the_report_is_of_every_address_that_came_with_the_client(self):
        name, _ = self.with_a_refused_client()
        done = self.incident(name)
        self.assertIn("%s: 5 requests from 5 addresses" % name, done.stdout)
        self.assertIn("no profile given: this is every address that came with the client, its regulars among them",
                      done.stdout)

    def test_a_client_nobody_came_with_says_so(self):
        self.assertIn("client-00000000: no requests in the log", self.incident("client-00000000").stdout)

    def test_an_address_with_no_requests_says_so(self):
        self.assertIn("203.0.113.1: no requests in the log", self.incident("203.0.113.1").stdout)

    def test_something_that_is_not_an_address_is_refused(self):
        done = self.incident("shop.example")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("does not appear to be an IPv4 or IPv6 address", done.stderr)


if __name__ == "__main__":
    unittest.main()
