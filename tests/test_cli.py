"""The watch, actions and undo commands working together on one profile."""
import gzip
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from hlin import __main__ as cli
from hlin import canary, watch
from tests.test_alerts import Receiver

DATA = Path(__file__).parent / "data"
REPO = Path(__file__).parent.parent
ATTACKER = "198.51.100.5"


class Commands(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.profile = os.path.join(self.folder.name, "profile.json")
        self.map_file = os.path.join(self.folder.name, "actors.map")
        self.access = os.path.join(self.folder.name, "access.log")
        # The first lines of the sample are ARTEX's recon script, with its own User-Agent.
        with open(self.access, "w") as handle:
            handle.writelines((DATA / "access.sample.log").read_text().splitlines(True)[:5])

    def write_profile(self, **settings):
        with open(self.profile, "w") as handle:
            json.dump(settings, handle)

    def watch_once(self, alert=None, canary=None, findings_from=None):
        said = []
        watcher = watch.Watcher(self.access, canary=canary, from_start=True)
        self.addCleanup(watcher.close)
        cli.watch_round(watcher, cli.open_gate(self.profile, self.access), said.append, alert, findings_from)
        return "\n".join(said)

    def log_a_fetch_by_an_agent(self, src="203.0.113.9"):
        """One request with the User-Agent of Norma's fetch tool, which is a medium finding with no action."""
        with open(self.access, "w") as handle:
            handle.write('{"ts":2000000000,"src":"%s","sport":"4000","method":"GET","proto":"HTTP/2.0",'
                         '"host":"shop.lab.test","uri":"/","status":"200","bytes_in":50,"bytes_out":900,"rt":0.0,'
                         '"ua":"norma/0.4","tls":"TLSv1.3","fetch_site":"","fetch_dest":"","referer":""}\n' % src)

    def command(self, *words):
        return subprocess.run([sys.executable, "-m", "hlin"] + list(words) + ["--profile", self.profile],
                              cwd=str(REPO), capture_output=True, text=True)

    def map_text(self):
        with open(self.map_file) as handle:
            return handle.read()

    def test_a_finding_becomes_an_action_that_can_be_listed_and_undone(self):
        self.write_profile(actions="on", nginx={"map_file": self.map_file, "reload": ["true"]})
        said = self.watch_once()
        self.assertIn("action 1: block %s until" % ATTACKER, said)
        self.assertIn("%s block;" % ATTACKER, self.map_text())

        listed = self.command("actions")
        self.assertEqual(listed.returncode, 0, listed.stderr)
        self.assertRegex(listed.stdout, r"1\s+block\s+%s\s+active" % ATTACKER)

        undone = self.command("undo", "1")
        self.assertIn("action 1 undone: block %s" % ATTACKER, undone.stdout)
        self.assertNotIn(ATTACKER, self.map_text())
        self.assertIn("no open actions", self.command("actions").stdout)
        self.assertRegex(self.command("actions", "--all").stdout, r"1\s+block\s+%s\s+undone" % ATTACKER)
        self.assertNotEqual(self.command("undo", "1").returncode, 0)

    def test_an_ipv6_client_is_found_and_blocked_by_its_64_whatever_address_it_sends_from(self):
        line = ('{"ts":%d,"src":"%s","sport":"4000","method":"GET","proto":"HTTP/2.0","host":"shop.lab.test",'
                '"uri":"%s","status":"404","bytes_in":50,"bytes_out":153,"rt":0.0,"ua":"curl/8.5.0","tls":"TLSv1.3",'
                '"fetch_site":"","fetch_dest":"","referer":""}\n')
        words = "admin archive config console debug docs health login old phpinfo.php setup status test wp-login.php".split()
        # Fourteen guesses at paths raise nothing. The fifteenth does, here from the fifteenth address of one /64.
        with open(self.access, "w") as handle:
            for n, word in enumerate(words + ["server-status"]):
                handle.write(line % (2000000000 + n, "2001:db8:1:2:%x::%x" % (n + 1, 7 * n + 1), "/" + word))
            # The same from fifteen networks is fifteen clients with one guess each.
            for n, word in enumerate(words + ["server-status"]):
                handle.write(line % (2000000000 + n, "2001:db8:1:%x::1" % (0x100 + n), "/" + word))
            handle.write(line.replace("curl/8.5.0", "Mozilla/5.0 (spa-api-recon)")
                         % (2000000020, "2001:db8:1:2:aaaa:bbbb:cccc:dddd", "/"))
        self.write_profile(actions="on", nginx={"map_file": self.map_file, "reload": ["true"]})
        said = self.watch_once()
        self.assertIn("2001:db8:1:2::/64  MEDIUM  asked for 15 different paths within a minute", said)
        self.assertEqual(said.count("asked for 15 different paths"), 1)
        self.assertIn("action 1: block 2001:db8:1:2::/64 until", said)
        self.assertEqual(self.map_text().splitlines()[1:], ["2001:db8:1:2::/64 block;"])
        self.assertRegex(self.command("actions").stdout, r"1\s+block\s+2001:db8:1:2::/64\s+active")

        # Named by one of its addresses or as it is printed, the report is the same and has every address's requests.
        by_address = self.command("incident", "2001:db8:1:2::99", "--access-log", self.access)
        by_name = self.command("incident", "2001:db8:1:2::/64", "--access-log", self.access)
        self.assertEqual(by_address.returncode, 0, by_address.stderr)
        self.assertEqual(by_address.stdout, by_name.stdout)
        self.assertIn("16 requests", by_address.stdout)
        self.assertIn("/wp-login.php", by_address.stdout)

        undone = self.command("undo", "1")
        self.assertIn("action 1 undone: block 2001:db8:1:2::/64", undone.stdout)
        self.assertEqual(self.map_text().splitlines()[1:], [])

    def test_every_open_action_is_lifted_with_one_command(self):
        self.write_profile(actions="on", nginx={"map_file": self.map_file, "reload": ["true"]})
        self.watch_once()
        self.assertIn("%s block;" % ATTACKER, self.map_text())

        undone = self.command("undo", "--all")
        self.assertEqual(undone.returncode, 0, undone.stderr)
        self.assertIn("action 1 undone: block %s" % ATTACKER, undone.stdout)
        self.assertIn("Actions are still on", undone.stdout)
        self.assertNotIn(ATTACKER, self.map_text())
        self.assertEqual(self.command("undo", "--all").stdout, "no open actions\n")
        for words in (["undo"], ["undo", "1", "--all"]):
            refused = self.command(*words)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("or --all for every open one", refused.stderr)

    def test_an_address_still_at_it_when_its_action_runs_out_is_acted_on_again(self):
        self.write_profile(actions="on", block_seconds=60, nginx={"map_file": self.map_file, "reload": ["true"]})
        said = []
        watcher = watch.Watcher(self.access, from_start=True)
        self.addCleanup(watcher.close)
        the_gate = cli.open_gate(self.profile, self.access)
        now = [time.time()]
        the_gate._clock = lambda: now[0]
        recon = (DATA / "access.sample.log").read_text().splitlines(True)[0]

        def comes_again():
            with open(self.access, "a") as handle:
                handle.write(recon)
            del said[:]
            cli.watch_round(watcher, the_gate, said.append)
            return "\n".join(said)

        self.assertIn("action 1: block %s until" % ATTACKER, comes_again())
        self.assertEqual(comes_again(), "", "blocked, and nothing new to say of it")
        now[0] += 61
        self.assertEqual(comes_again(), "", "this round finds the block run out")
        self.assertNotIn(ATTACKER, self.map_text())
        self.assertIn("action 2: block %s until" % ATTACKER, comes_again())
        self.assertIn("%s block;" % ATTACKER, self.map_text())

    def test_a_visitor_is_not_blocked_for_what_a_page_made_the_browser_ask(self):
        routes = canary.make("a secret", ["/api/Users/", "/rest/user/login"], count=3)
        line = ('{"ts":%d,"src":"%s","sport":"4000","method":"GET","proto":"HTTP/2.0","host":"shop.lab.test",'
                '"uri":"%s","status":"401","bytes_in":50,"bytes_out":24,"rt":0.0,"ua":"%s","tls":"TLSv1.3",'
                '"fetch_site":"%s","fetch_dest":"%s","referer":"%s"}\n')
        with open(self.access, "w") as handle:
            # Two visitors of a forum page that holds an image pointing at a canary route, then the attacker.
            for visitor in ("203.0.113.40", "203.0.113.41"):
                handle.write(line % (2000000000, visitor, routes.routes[0], "Mozilla/5.0 (X11; Linux x86_64) Chrome/161.0.0.0",
                                     "cross-site", "image", "https://forum.example/thread/5"))
            handle.write(line % (2000000001, ATTACKER, routes.routes[0], "curl/7.88.1", "", "", ""))
        self.write_profile(actions="on", nginx={"map_file": self.map_file, "reload": ["true"]})
        said = self.watch_once(canary=routes)
        self.assertIn("203.0.113.40  NOTE  a page on another site made this visitor's browser ask for a canary route",
                      said)
        self.assertIn("[sent by https://forum.example/thread/5]", said)
        self.assertIn("action 1: block %s until" % ATTACKER, said)
        self.assertEqual(said.count("action "), 1)
        self.assertEqual(self.map_text().count("block;"), 1)
        self.assertNotIn("203.0.113.4", self.map_text())

    def test_shadow_mode_says_what_it_would_do_and_leaves_the_proxy_alone(self):
        self.write_profile()
        self.assertIn("action 1, shadow mode, nothing done: would block %s" % ATTACKER, self.watch_once())
        self.assertFalse(os.path.exists(self.map_file))
        self.assertRegex(self.command("actions").stdout, r"1\s+block\s+%s\s+shadow" % ATTACKER)

    def test_a_profile_can_have_the_same_finding_slow(self):
        self.write_profile(actions="on", playbook={"artex-user-agent": "slow"},
                           nginx={"map_file": self.map_file, "reload": ["true"]})
        self.assertIn("action 1: slow %s until" % ATTACKER, self.watch_once())
        self.assertIn("%s slow;" % ATTACKER, self.map_text())

    CIPHERS = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES256-GCM-SHA384"

    def log_an_attacker_that_changes_address(self, addresses=("203.0.113.1", "203.0.113.2", "203.0.113.3"), mode="w"):
        """ARTEX's recon script through a rotating proxy, and before it a monitor with the same TLS client."""
        entry = ('{"ts":%.3f,"src":"%s","sport":"4000","method":"GET","proto":"HTTP/1.1","host":"shop.lab.test",'
                 '"uri":"/","status":"200","bytes_in":50,"bytes_out":900,"rt":0.0,"ua":"%s","tls":"TLSv1.3",'
                 '"ciphers":"%s"}\n')
        with open(self.access, mode) as handle:
            if mode == "w":
                handle.write(entry % (2000000000 - 3600, "203.0.113.40", "curl/8.5.0", self.CIPHERS))
            for number, src in enumerate(addresses):
                handle.write(entry % (2000000000 + number, src, "Mozilla/5.0 (spa-api-recon)", self.CIPHERS))

    def test_an_attacker_that_changes_address_has_its_tls_client_refused(self):
        self.write_profile(actions="on", nginx={"map_file": self.map_file, "reload": ["true"]})
        self.log_an_attacker_that_changes_address()
        alerted = []
        said = self.watch_once(alerted.append)
        for number, src in enumerate(("203.0.113.1", "203.0.113.2", "203.0.113.3"), 1):
            self.assertIn("action %d: block %s until" % (number, src), said)
        self.assertRegex(said, r"action 4: block client-[0-9a-f]{8} until")
        self.assertRegex(said, r"client-[0-9a-f]{8} is a TLS client: 203.0.113.1, 203.0.113.2, 203.0.113.3 share "
                               r"one TLS client and each raised a finding that blocks, within 60 seconds. It is "
                               r"refused from every address but the protected ones and the 1 that used it before")
        self.assertEqual(len(alerted), 4)
        self.assertIn("action 4: block client-", alerted[3])

        folder = Path(self.folder.name)
        self.assertIn('"~^%s$" block;' % self.CIPHERS, (folder / "clients.map").read_text())
        self.assertEqual((folder / "exempt.map").read_text().splitlines()[1:],
                         ["127.0.0.0/8 1;", "203.0.113.40/32 1;", "::1/128 1;"])
        self.assertNotIn("client-", self.map_text())
        listed = self.command("actions").stdout
        self.assertRegex(listed, r"4\s+block\s+client-[0-9a-f]{8}\s+active")
        self.assertIn("a TLS client, seen from 203.0.113.1, 203.0.113.2, 203.0.113.3; 1 addresses excepted", listed)

        # The next address it comes from is kept out already and gets no action of its own.
        self.log_an_attacker_that_changes_address(["203.0.113.4"], mode="a")
        said = self.watch_once()
        self.assertRegex(said, r"203.0.113.4  HIGH .*\n.*\n    no action of its own: it comes with client-[0-9a-f]{8}, "
                               r"which action 4 refuses")
        self.assertNotIn("203.0.113.4", self.map_text())

        # Its next tool has another list of ciphers and raises nothing. Three new addresses give it away.
        entry = ('{"ts":%.3f,"src":"203.0.113.%d","sport":"4000","method":"GET","proto":"HTTP/1.1",'
                 '"host":"shop.lab.test","uri":"/rest/products/search?q=","status":"200","bytes_in":50,'
                 '"bytes_out":900,"rt":0.0,"ua":"Wget/1.21.3","tls":"TLSv1.3","ciphers":"AES128-SHA:AES256-SHA"}\n')
        with open(self.access, "a") as handle:
            handle.writelines(entry % (2000000010 + last, last) for last in (60, 61, 62))
        alerted = []
        said = self.watch_once(alerted.append)
        self.assertRegex(said, r"action 5: block client-[0-9a-f]{8} until")
        self.assertRegex(said, r"203.0.113.60, 203.0.113.61, 203.0.113.62 had not used this TLS client before and came "
                               r"with it within 60 seconds, while client-[0-9a-f]{8} was refused")
        self.assertEqual(len(alerted), 1)
        self.assertIn('"~^AES128-SHA:AES256-SHA$" block;', (folder / "clients.map").read_text())
        self.assertRegex(self.command("actions").stdout, r"5\s+block\s+client-[0-9a-f]{8}\s+active.*another-client")
        self.assertIn("action 5 undone", self.command("undo", "5").stdout)

        self.assertRegex(self.command("undo", "4").stdout, r"action 4 undone: block client-[0-9a-f]{8}")
        self.assertNotIn("block;", (folder / "clients.map").read_text())
        self.assertEqual((folder / "exempt.map").read_text().splitlines()[1:], ["127.0.0.0/8 1;", "::1/128 1;"])

    def test_nginx_refuses_artexs_mark_itself_while_actions_are_on_and_not_in_shadow_mode(self):
        marks = Path(self.folder.name) / "marks.map"
        self.write_profile(actions="on", nginx={"map_file": self.map_file, "reload": ["true"]})
        self.watch_once()
        self.assertEqual(marks.read_text().splitlines()[1:], ['"~spa\\-api\\-recon" block;'])
        self.write_profile(actions="shadow", nginx={"map_file": self.map_file, "reload": ["true"]})
        self.watch_once()
        self.assertEqual(marks.read_text().splitlines()[1:], [])

    def test_a_client_that_is_not_refused_is_said_with_the_reason(self):
        self.write_profile(actions="on", nginx={"map_file": self.map_file, "reload": ["true"]})
        self.log_an_attacker_that_changes_address()
        # A log that starts with the attack does not say who used the client before.
        lines = Path(self.access).read_text().splitlines(True)
        Path(self.access).write_text("".join(lines[1:]))
        alerted = []
        said = self.watch_once(alerted.append)
        self.assertIn("this address and others that raised the same share a TLS client, and the client is not "
                      "refused: the access log does not go back 30 minutes", said)
        self.assertEqual(len(alerted), 4)
        self.assertNotIn("block;", (Path(self.folder.name) / "clients.map").read_text())

    def test_shadow_mode_says_which_client_it_would_refuse(self):
        self.write_profile()
        self.log_an_attacker_that_changes_address()
        said = self.watch_once()
        self.assertRegex(said, r"action 4, shadow mode, nothing done: would block client-[0-9a-f]{8} until")

    def test_an_action_is_alerted_with_its_reason_and_a_request(self):
        self.write_profile(actions="on", nginx={"map_file": self.map_file, "reload": ["true"]})
        alerted = []
        self.watch_once(alerted.append)
        self.assertEqual(len(alerted), 1)
        lines = alerted[0].splitlines()
        self.assertIn("action 1: block %s until" % ATTACKER, lines[0])
        self.assertIn("api-recon", lines[1])
        self.assertIn("spa-api-recon", lines[2])

    def test_a_finding_with_no_action_is_alerted_only_when_the_profile_asks(self):
        self.log_a_fetch_by_an_agent()
        self.write_profile()
        alerted = []
        self.assertIn("MEDIUM", self.watch_once(alerted.append))
        self.assertEqual(alerted, [])

    def test_a_finding_with_no_action_is_alerted_from_the_confidence_asked_for(self):
        self.log_a_fetch_by_an_agent()
        self.write_profile()
        alerted = []
        said = self.watch_once(alerted.append, findings_from="high")
        self.assertEqual(alerted, [])
        self.assertNotIn("no action", said)     # nothing was stopped: the playbook has no row for it

        os.remove(os.path.join(self.folder.name, "audit.log"))
        self.watch_once(alerted.append, findings_from="medium")
        self.assertEqual(len(alerted), 1)
        lines = alerted[0].splitlines()
        self.assertIn("203.0.113.9  MEDIUM  User-Agent is that of the fetch tool in Norma", lines[0])
        self.assertIn("GET /  [norma/0.4]", lines[1])
        self.assertIn("no action: the playbook has no action for this finding", lines[2])

    def test_a_high_finding_the_bounds_stop_is_said_and_alerted(self):
        self.write_profile(protected=["198.51.100.0/24"])
        alerted = []
        said = self.watch_once(alerted.append, findings_from="high")
        self.assertIn("no action: the address is on the protected list", said)
        self.assertEqual(len(alerted), 1)
        self.assertIn("%s  HIGH  " % ATTACKER, alerted[0])
        self.assertIn("no action: the address is on the protected list", alerted[0])

    def test_an_action_is_alerted_once_and_not_as_a_finding_too(self):
        self.write_profile()
        alerted = []
        self.watch_once(alerted.append, findings_from="note")
        self.assertEqual(len(alerted), 1)
        self.assertIn("would block %s" % ATTACKER, alerted[0])

    def test_the_watch_command_sends_the_findings_the_profile_asks_for(self):
        receiver = Receiver()
        self.addCleanup(receiver.close)
        self.log_a_fetch_by_an_agent()
        self.write_profile(alerts={"webhook": receiver.url, "findings": "medium"})
        watcher = subprocess.Popen(
            [sys.executable, "-m", "hlin", "watch", "--access-log", self.access, "--from-start",
             "--profile", self.profile], cwd=str(REPO), stdout=subprocess.PIPE, text=True)
        self.addCleanup(watcher.stdout.close)
        self.addCleanup(watcher.kill)
        seen = []
        for line in watcher.stdout:
            seen.append(line)
            if "norma/0.4" in line:
                break
        self.assertIn("each finding from medium confidence up that starts none", "".join(seen))
        # The finding is printed before the gate has considered it. Stop the
        # watcher once the gate has, which is when the audit log holds it.
        audit = Path(self.folder.name) / "audit.log"
        for _ in range(100):
            if audit.exists() and '"finding"' in audit.read_text():
                break
            time.sleep(0.05)
        time.sleep(0.3)
        watcher.send_signal(signal.SIGTERM)
        self.assertEqual(watcher.wait(timeout=10), 0)
        self.assertEqual(len(receiver.got), 1)
        self.assertIn("203.0.113.9  MEDIUM", receiver.got[0][1]["text"])
        self.assertIn("no action: the playbook has no action for this finding", receiver.got[0][1]["text"])

    def test_a_watcher_told_to_stop_sends_the_alerts_it_was_holding(self):
        receiver = Receiver()
        self.addCleanup(receiver.close)
        self.write_profile(alerts={"webhook": receiver.url})
        watcher = subprocess.Popen(
            [sys.executable, "-m", "hlin", "watch", "--access-log", self.access, "--from-start",
             "--profile", self.profile], cwd=str(REPO), stdout=subprocess.PIPE, text=True)
        self.addCleanup(watcher.stdout.close)
        self.addCleanup(watcher.kill)
        for line in watcher.stdout:
            if "action 1" in line:
                break
        self.assertEqual(receiver.got, [])      # alerts go out every few seconds, and none has yet
        watcher.send_signal(signal.SIGTERM)     # what systemd sends to stop a service
        self.assertEqual(watcher.wait(timeout=10), 0)
        self.assertEqual(len(receiver.got), 1)
        self.assertIn("would block %s" % ATTACKER, receiver.got[0][1]["text"])

    def test_listing_the_actions_does_not_reload_nginx(self):
        marks = os.path.join(self.folder.name, "reloads")
        self.write_profile(actions="on", nginx={"map_file": self.map_file,
                                                "reload": ["sh", "-c", "echo x >> %s" % marks]})
        self.watch_once()
        self.command("actions")
        self.command("actions")
        with open(marks) as handle:
            self.assertEqual(len(handle.readlines()), 1)
        self.command("undo", "1")
        with open(marks) as handle:
            self.assertEqual(len(handle.readlines()), 2)

    def test_a_log_the_watcher_cannot_read_is_reported(self):
        # nginx's own "combined" format, as a log has it when the access_log line names no format.
        with open(self.access, "w") as handle:
            handle.write('203.0.113.9 - - [18/Dec/2026:22:00:00 +0000] "GET / HTTP/1.1" 200 612 "-" "curl/8.5.0"\n')
        watcher = subprocess.Popen(
            [sys.executable, "-m", "hlin", "watch", "--access-log", self.access, "--from-start"],
            cwd=str(REPO), stdout=subprocess.PIPE, text=True)
        self.addCleanup(watcher.stdout.close)
        self.addCleanup(watcher.wait)
        self.addCleanup(watcher.kill)
        said = ""
        for line in watcher.stdout:
            if "could not be read" in line:
                said = line
                break
        self.assertIn("1 line(s)", said)
        self.assertIn("hlin format", said)
        self.assertIn("203.0.113.9 - -", said)

    def test_an_action_nginx_does_not_carry_out_is_reported(self):
        # The reload "works" and nginx never reads the list: what a server
        # block without the include looks like from here. A slow is the action
        # that only the time a reply took gives away.
        self.write_profile(actions="on", playbook={"artex-user-agent": "slow"},
                           nginx={"map_file": self.map_file, "reload": ["true"]})
        watcher = subprocess.Popen(
            [sys.executable, "-m", "hlin", "watch", "--access-log", self.access, "--from-start",
             "--profile", self.profile], cwd=str(REPO), stdout=subprocess.PIPE, text=True)
        self.addCleanup(watcher.stdout.close)
        self.addCleanup(watcher.wait)
        self.addCleanup(watcher.kill)
        for line in watcher.stdout:
            if "action 1: slow" in line:
                break
        record = json.loads((DATA / "access.sample.log").read_text().splitlines()[0])
        with open(self.access, "a") as handle:
            handle.write(json.dumps(dict(record, ts=time.time() + 30, uri="/main.js", status=200,
                                         bytes_out=75111, rt=0.02)) + "\n")
        said = ""
        for line in watcher.stdout:
            if "not carrying out" in line:
                said = line
                break
        self.assertIn("nginx is not carrying out the slow of %s: it sent the 75,111 bytes of GET /main.js in 0.0 seconds"
                      % ATTACKER, said)
        self.assertIn(self.map_file, said)
        with open(os.path.join(self.folder.name, "audit.log")) as handle:
            noted = [json.loads(line) for line in handle if "not-carried-out" in line]
        self.assertEqual([(entry["src"], entry["kind"]) for entry in noted], [(ATTACKER, "slow")])

    def test_a_profile_with_a_plain_http_webhook_is_refused(self):
        self.write_profile(alerts={"webhook": "http://hooks.example/secret"})
        listed = self.command("actions")
        self.assertNotEqual(listed.returncode, 0)
        self.assertIn("https://", listed.stderr)

    def test_a_reload_that_fails_is_reported_by_the_command(self):
        self.write_profile(actions="on", nginx={"map_file": self.map_file, "reload": ["false"]})
        self.watch_once()
        listed = self.command("actions")
        self.assertNotEqual(listed.returncode, 0)
        self.assertIn("could not hand the actions over", listed.stderr)


MACHINE = "203.0.113.10"


def sweep(src=ATTACKER, ports=range(1, 21), start=2000000000.0, state="REJ"):
    """Lines of Zeek's conn.log for one address trying these ports of the machine."""
    return "".join(
        '{"ts":%f,"uid":"C%d","id.orig_h":"%s","id.orig_p":%d,"id.resp_h":"%s","id.resp_p":%d,"proto":"tcp",'
        '"conn_state":"%s"}\n' % (start + n / 50.0, n, src, 40000 + n, MACHINE, port, state)
        for n, port in enumerate(ports))


class AMachine(unittest.TestCase):
    """A machine with no website: the sensor's connection log is the only log, and the firewall acts."""

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.profile = os.path.join(self.folder.name, "profile.json")
        self.conn = os.path.join(self.folder.name, "conn.log")
        self.table = os.path.join(self.folder.name, "table")
        with open(self.conn, "w") as handle:
            # A client that is served on SSH, then a scan.
            handle.write(sweep("203.0.113.77", ports=[22] * 30, state="SF") + sweep())

    def write_profile(self, **settings):
        settings.setdefault("nftables", {"command": ["sh", "-c", "cat > %s" % self.table]})
        with open(self.profile, "w") as handle:
            json.dump(settings, handle)

    def watch_once(self):
        said = []
        watcher = watch.Watcher(conn_log=self.conn, from_start=True)
        self.addCleanup(watcher.close)
        cli.watch_round(watcher, cli.open_gate(self.profile), said.append)
        return "\n".join(said)

    def test_a_port_sweep_is_blocked_at_the_firewall(self):
        self.write_profile(actions="on")
        said = self.watch_once()
        self.assertIn("%s  HIGH  tried 15 TCP ports of %s within a minute" % (ATTACKER, MACHINE), said)
        self.assertIn("    tcp %s, ports 1, 2, 3" % MACHINE, said)
        self.assertIn("action 1: block %s until" % ATTACKER, said)
        self.assertEqual(said.count("action "), 1)
        with open(self.table) as handle:
            self.assertIn("elements = { %s }" % ATTACKER, handle.read())

    def test_in_shadow_mode_the_firewall_is_handed_an_empty_table(self):
        self.write_profile()
        self.assertIn("action 1, shadow mode, nothing done: would block %s" % ATTACKER, self.watch_once())
        with open(self.table) as handle:
            self.assertNotIn("elements", handle.read())

    def test_undo_takes_the_address_out_of_the_table(self):
        self.write_profile(actions="on")
        self.watch_once()
        undone = subprocess.run([sys.executable, "-m", "hlin", "undo", "1", "--profile", self.profile],
                                cwd=str(REPO), capture_output=True, text=True)
        self.assertEqual(undone.returncode, 0, undone.stderr)
        with open(self.table) as handle:
            self.assertNotIn("elements", handle.read())

    def test_with_nginx_as_well_a_block_goes_to_both(self):
        map_file = os.path.join(self.folder.name, "actors.map")
        self.write_profile(actions="on", nginx={"map_file": map_file, "reload": ["true"]})
        self.watch_once()
        with open(map_file) as handle:
            self.assertIn("%s block;" % ATTACKER, handle.read())
        with open(self.table) as handle:
            self.assertIn("elements = { %s }" % ATTACKER, handle.read())

    def test_a_firewall_that_refuses_the_table_is_reported_and_nginx_still_gets_its_list(self):
        map_file = os.path.join(self.folder.name, "actors.map")
        self.write_profile(actions="on", nginx={"map_file": map_file, "reload": ["true"]},
                           nftables={"command": ["sh", "-c", "echo Operation not permitted >&2; exit 1"]})
        self.watch_once()
        listed = subprocess.run([sys.executable, "-m", "hlin", "actions", "--profile", self.profile],
                                cwd=str(REPO), capture_output=True, text=True)
        self.assertIn("could not hand the actions over", listed.stderr)
        self.assertIn("Operation not permitted", listed.stderr)
        with open(map_file) as handle:
            self.assertIn("%s block;" % ATTACKER, handle.read())

    def test_the_watch_command_needs_a_log_of_one_kind_or_the_other(self):
        done = subprocess.run([sys.executable, "-m", "hlin", "watch"], cwd=str(REPO), capture_output=True, text=True)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("give --access-log, --conn-log or both", done.stderr)

    def test_the_report_reads_a_connection_log_alone(self):
        done = subprocess.run([sys.executable, "-m", "hlin", "report", "--conn-log", self.conn],
                              cwd=str(REPO), capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("%s  20 connections, " % ATTACKER, done.stdout)
        self.assertIn("  HIGH   tried 15 TCP ports of %s within a minute" % MACHINE, done.stdout)
        self.assertIn("         6 connection(s), first at ", done.stdout)
        self.assertIn("50 connections from 2 addresses, 1 with findings", done.stdout)
        self.assertNotIn("no TLS log given", done.stdout)

    def test_a_connection_log_that_is_not_json_is_said_to_be_unreadable(self):
        with open(self.conn, "w") as handle:
            handle.write("#separator \\x09\n1797628123.145309\tC2z52A\t198.51.100.20\t37230\n")
        done = subprocess.run([sys.executable, "-m", "hlin", "report", "--conn-log", self.conn],
                              cwd=str(REPO), capture_output=True, text=True)
        self.assertIn("2 connection-log lines could not be read: the sensor has to write JSON", done.stdout)


class CanaryCommand(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.access = os.path.join(self.folder.name, "access.log")
        self.out = os.path.join(self.folder.name, "nginx")

    def log(self, paths, times):
        line = (DATA / "access.sample.log").read_text().splitlines()[0]
        record = json.loads(line)
        with open(self.access, "w") as handle:
            for path in paths:
                for _ in range(times):
                    handle.write(json.dumps(dict(record, uri=path, status=200)) + "\n")

    def canary(self, *more, secret="secret"):
        return subprocess.run(
            [sys.executable, "-m", "hlin", "canary", "--access-log", self.access,
             "--secret-file", os.path.join(self.folder.name, secret), "--out", self.out] + list(more),
            cwd=str(REPO), capture_output=True, text=True)

    def script(self):
        name = [name for name in os.listdir(self.out) if name.startswith("routes.")][0]
        with open(os.path.join(self.out, name)) as handle:
            return handle.read()

    def test_it_prints_the_real_paths_that_the_script_names(self):
        # The script is public, and a log also holds paths that only staff use.
        paths = ["/api/products", "/api/users", "/rest/basket", "/staff/payroll"]
        self.log(paths, times=3)
        done = self.canary()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("it names these paths of the site's own beside the routes", done.stdout)
        self.assertIn("--leave-out", done.stdout)
        named = [path for path in paths if '"%s"' % path in self.script()]
        self.assertTrue(named)
        for path in named:
            self.assertIn("\n  %s\n" % path, done.stdout)

    def test_a_path_left_out_is_neither_named_nor_imitated_nor_taken(self):
        paths = ["/api/products", "/api/users", "/rest/basket", "/staff/payroll", "/staff/desk/rota"]
        self.log(paths, times=3)
        done = self.canary("--count", "12", "--leave-out", "/Staff/")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn("/staff", self.script())
        self.assertNotIn("/staff", done.stdout)
        with open(os.path.join(self.out, "canary.json")) as handle:
            routes = json.load(handle)["routes"]
        self.assertEqual(len(routes), 14)
        # Without it the folder shows, in a route or in a path the script names.
        self.assertIn("/staff", self.canary("--count", "12").stdout)

    def test_leaving_out_every_path_says_so(self):
        self.log(["/api/products", "/api/users"], times=3)
        done = self.canary("--leave-out", "/api")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("--leave-out covers every path", done.stderr)

    def test_it_writes_what_nginx_needs_and_makes_the_folder_for_its_secret(self):
        self.log(["/api/products", "/api/users", "/rest/basket"], times=3)
        done = self.canary(secret="state/not/there/yet/secret")
        self.assertEqual(done.returncode, 0, done.stderr)
        written = sorted(os.listdir(self.out))
        self.assertEqual([name for name in written if not name.startswith("routes.")],
                         ["canary-inject.conf", "canary-server.conf", "canary.json", "robots-lines.txt"])
        secret = os.path.join(self.folder.name, "state/not/there/yet/secret")
        self.assertEqual(os.stat(secret).st_mode & 0o777, 0o600)

    def test_a_log_with_too_little_traffic_says_so(self):
        self.log(["/api/products", "/api/users"], times=2)
        done = self.canary()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("three times or more", done.stderr)
        self.assertIn("4 answered requests", done.stderr)
        self.assertFalse(os.path.exists(self.out))

    def test_a_site_with_no_path_to_model_a_route_on_gets_routes_under_api(self):
        self.log(["/", "/about", "/contact"], times=3)
        done = self.canary()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("so the routes in the script are under /api", done.stdout)
        with open(os.path.join(self.out, "canary.json")) as handle:
            routes = json.load(handle)["routes"]
        self.assertEqual(len([route for route in routes if route.startswith("/api/")]), 6)

    def test_a_site_with_no_path_to_model_a_route_on_and_its_own_api_says_so(self):
        self.log(["/", "/about", "/api/7"], times=3)
        done = self.canary()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("none of the site's 3 real paths", done.stderr)
        self.assertIn("cannot go under /api", done.stderr)

    def test_a_path_the_site_answered_once_does_not_become_a_canary(self):
        paths = ["/api/products", "/api/users", "/rest/basket"]
        # Find a secret whose routes are known, then let the log show one of them in use.
        route = canary.make("secret 0", paths).routes[0]
        self.log(paths, times=3)
        with open(self.access, "a") as handle:
            record = json.loads((DATA / "access.sample.log").read_text().splitlines()[0])
            handle.write(json.dumps(dict(record, uri=route, status=200, bytes_out=812)) + "\n")
        with open(os.path.join(self.folder.name, "secret"), "w") as handle:
            handle.write("secret 0\n")
        done = self.canary()
        self.assertEqual(done.returncode, 0, done.stderr)
        with open(os.path.join(self.out, "canary.json")) as handle:
            routes = json.load(handle)["routes"]
        self.assertEqual(len(routes), 8)
        self.assertNotIn(route, routes)

    def test_it_counts_a_path_across_the_logs_it_is_given(self):
        # Two answers before logrotate ran and one after make three.
        paths = ["/api/products", "/api/users", "/rest/basket"]
        self.log(paths, times=2)
        older = self.access + ".1.gz"
        with open(self.access, "rb") as plain, gzip.open(older, "wb") as packed:
            packed.write(plain.read())
        self.log(paths, times=1)
        self.assertIn("three times or more", self.canary().stderr)
        done = subprocess.run(
            [sys.executable, "-m", "hlin", "canary", "--access-log", older, self.access,
             "--secret-file", os.path.join(self.folder.name, "secret"), "--out", self.out],
            cwd=str(REPO), capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("from 3 real paths", done.stdout)


class ReportCommand(unittest.TestCase):
    def test_it_reads_the_logs_logrotate_has_put_away_as_well(self):
        lines = (DATA / "access.sample.log").read_text().splitlines(True)
        with tempfile.TemporaryDirectory() as folder:
            older = os.path.join(folder, "access.log.2.gz")
            newer = os.path.join(folder, "access.log")
            with gzip.open(older, "wt") as handle:
                handle.writelines(lines[:5])
            with open(newer, "w") as handle:
                handle.writelines(lines[5:])
            done = subprocess.run(
                [sys.executable, "-m", "hlin", "report", "--access-log", older, newer],
                cwd=str(REPO), capture_output=True, text=True)
            whole = subprocess.run(
                [sys.executable, "-m", "hlin", "report", "--access-log", str(DATA / "access.sample.log")],
                cwd=str(REPO), capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("%d requests from" % len(lines), done.stdout)
        # The recon script's User-Agent is only in the compressed part.
        self.assertIn("spa-api-recon", done.stdout)
        self.assertEqual(done.stdout, whole.stdout)

    def test_with_counts_it_prints_the_numbers_and_nothing_a_client_sent(self):
        report = [sys.executable, "-m", "hlin", "report", "--access-log", str(DATA / "access.sample.log")]
        whole = subprocess.run(report, cwd=str(REPO), capture_output=True, text=True)
        counts = subprocess.run(report + ["--counts"], cwd=str(REPO), capture_output=True, text=True)
        self.assertEqual(counts.returncode, 0, counts.stderr)
        self.assertIn("198.51.100.5", whole.stdout)
        self.assertIn("spa-api-recon", whole.stdout)
        # The same closing lines as the whole report, and none of its list.
        self.assertTrue(whole.stdout.endswith(counts.stdout))
        self.assertRegex(counts.stdout, r"^\d+ requests from \d+ addresses, \d+ with findings\n")
        self.assertRegex(counts.stdout, r"\n +\d+  artex-user-agent\n")
        self.assertNotRegex(counts.stdout, r"\d+\.\d+\.\d+\.\d+")
        for sent in ("spa-api-recon", "GET ", "/main", "curl"):
            self.assertNotIn(sent, counts.stdout)

    def test_it_reads_the_tls_logs_zeek_has_rotated_as_well(self):
        lines = (DATA / "ssl.sample.log").read_text().splitlines(True)
        half = len(lines) // 2
        report = [sys.executable, "-m", "hlin", "report", "--access-log", str(DATA / "access.sample.log")]
        with tempfile.TemporaryDirectory() as folder:
            older = os.path.join(folder, "ssl.2026-12-18-19-00-00.log.gz")
            newer = os.path.join(folder, "ssl.log")
            with gzip.open(older, "wt") as handle:
                handle.writelines(lines[:half])
            with open(newer, "w") as handle:
                handle.writelines(lines[half:])
            both = subprocess.run(report + ["--ssl-log", newer, older], cwd=str(REPO), capture_output=True, text=True)
            one = subprocess.run(report + ["--ssl-log", newer], cwd=str(REPO), capture_output=True, text=True)
        whole = subprocess.run(report + ["--ssl-log", str(DATA / "ssl.sample.log")],
                               cwd=str(REPO), capture_output=True, text=True)
        self.assertEqual(both.returncode, 0, both.stderr)
        self.assertIn("handshake", whole.stdout)
        self.assertEqual(both.stdout, whole.stdout)
        self.assertNotEqual(one.stdout, whole.stdout)

    def combined(self, folder):
        """A log as nginx writes it by default: a visitor, a scanner and a script with a handmade name."""
        firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
        lines = ['203.0.113.40 - - [19/Dec/2026:16:26:%02d +0000] "GET /product/%d HTTP/1.1" 200 5120 "-" "%s"'
                 % (n, n, firefox) for n in range(8)]
        lines += ['198.51.100.77 - - [19/Dec/2026:16:27:01 +0000] "GET /.env HTTP/1.1" 404 153 "-" "curl/8.5.0"',
                  '198.51.100.78 - - [19/Dec/2026:16:27:02 +0000] "GET / HTTP/1.1" 200 5120 "-" "Mozilla/5.0"',
                  '198.51.100.78 - - [19/Dec/2026:16:27:03 +0000] "GET /main.js HTTP/1.1" 200 5120 "-" "Mozilla/5.0"',
                  "198.51.100.79 - - [19/Dec/2026:16:27:04 +0000] garbage"]
        path = os.path.join(folder, "access.log")
        with open(path, "w") as handle:
            handle.write("\n".join(lines) + "\n")
        return path

    def test_it_reads_a_log_in_the_format_a_site_already_writes(self):
        with tempfile.TemporaryDirectory() as folder:
            done = subprocess.run([sys.executable, "-m", "hlin", "report", "--access-log", self.combined(folder)],
                                  cwd=str(REPO), capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("11 requests from 3 addresses, 2 with findings", done.stdout)
        self.assertIn("198.51.100.77  1 requests, 2026-12-19 16:27:01", done.stdout)
        self.assertIn("asked for .env", done.stdout)
        self.assertIn("1 access-log lines could not be read", done.stdout)
        self.assertNotIn("203.0.113.40", done.stdout)

    def test_it_says_what_such_a_log_cannot_show(self):
        with tempfile.TemporaryDirectory() as folder:
            done = subprocess.run([sys.executable, "-m", "hlin", "report", "--access-log", self.combined(folder)],
                                  cwd=str(REPO), capture_output=True, text=True)
        # The script was asked for by a tool, and this log cannot tell that from a browser.
        self.assertNotIn("tool-read-scripts", done.stdout)
        self.assertIn("11 requests are from a log without a browser's fetch headers", done.stdout)
        self.assertIn("for a tool that reads scripts and for bytes left after a request did not run", done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            record = json.loads((DATA / "access.sample.log").read_text().splitlines()[0])
            with open(os.path.join(folder, "hlin.log"), "w") as handle:
                handle.write(json.dumps(dict(record, fetch_site="none", fetch_dest="document")) + "\n")
            own = subprocess.run([sys.executable, "-m", "hlin", "report", "--access-log", handle.name],
                                 cwd=str(REPO), capture_output=True, text=True)
        self.assertIn("1 requests from 1 addresses", own.stdout)
        self.assertNotIn("fetch headers", own.stdout)

    def test_it_counts_the_addresses_by_finding_and_says_what_the_playbook_would_have_done(self):
        with tempfile.TemporaryDirectory() as folder:
            done = subprocess.run([sys.executable, "-m", "hlin", "report", "--access-log", self.combined(folder)],
                                  cwd=str(REPO), capture_output=True, text=True)
        tail = done.stdout[done.stdout.index("11 requests from"):].splitlines()
        self.assertEqual([line.split() for line in tail[1:3]], [["1", "secret-file"], ["1", "handmade-user-agent"]])
        self.assertIn("would have slowed 1 of these addresses and blocked 0, at most 1 and 0 in one hour", tail[3])

    def test_the_most_in_an_hour_is_counted_over_any_hour_and_not_by_the_clock(self):
        self.assertEqual(cli.most_in_an_hour([]), 0)
        self.assertEqual(cli.most_in_an_hour([0, 3599, 3600, 7199]), 2)
        self.assertEqual(cli.most_in_an_hour([5000, 10, 1800, 3000, 9000]), 3)

    def test_the_incident_command_reads_such_a_log_too(self):
        with tempfile.TemporaryDirectory() as folder:
            done = subprocess.run([sys.executable, "-m", "hlin", "incident", "198.51.100.78",
                                   "--access-log", self.combined(folder)], cwd=str(REPO), capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("/main.js", done.stdout)
        self.assertIn("calls itself Mozilla", done.stdout)


if __name__ == "__main__":
    unittest.main()
