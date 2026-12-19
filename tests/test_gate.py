"""The gate: what a finding leads to, and the bounds on it."""
import json
import os
import tempfile
import unittest

from hlin import gate, nginx
from hlin.sessions import Finding

ATTACKER = "198.51.100.5"


def finding(signal, confidence="high"):
    return Finding(signal, confidence, "a finding for the test", 1000.0)


class GateCase(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.now = 1000.0
        self.enforced = []

    def gate(self, **settings):
        profile = dict(gate.DEFAULTS, **dict({"actions": "on"}, **settings))
        return gate.Gate(profile, os.path.join(self.folder.name, "state.json"), os.path.join(self.folder.name, "audit.log"),
                         enforce=lambda actions: self.enforced.append(sorted((a["src"], a["kind"]) for a in actions)),
                         clock=lambda: self.now)

    def audit(self):
        with open(os.path.join(self.folder.name, "audit.log")) as handle:
            return [json.loads(line) for line in handle]


class Playbook(GateCase):
    def test_a_canary_blocks(self):
        action = self.gate().consider(ATTACKER, finding("canary"))
        self.assertEqual((action["kind"], action["state"]), ("block", "active"))
        self.assertEqual(self.enforced[-1], [(ATTACKER, "block")])

    def test_the_recon_scripts_user_agent_blocks(self):
        action = self.gate().consider(ATTACKER, finding("artex-user-agent"))
        self.assertEqual((action["kind"], action["state"]), ("block", "active"))

    def test_a_stock_scanner_slows(self):
        action = self.gate().consider(ATTACKER, finding("scanner-user-agent"))
        self.assertEqual((action["kind"], action["state"]), ("slow", "active"))

    def test_a_medium_finding_alone_leads_to_nothing(self):
        self.assertIsNone(self.gate().consider(ATTACKER, finding("tls-name-mismatch", "medium")))
        self.assertEqual(self.gate().actions(), [])

    def test_a_block_replaces_a_slow_and_not_the_other_way_round(self):
        g = self.gate()
        g.consider(ATTACKER, finding("scanner-user-agent"))
        g.consider(ATTACKER, finding("canary"))
        self.assertIsNone(g.consider(ATTACKER, finding("scanner-user-agent")))
        self.assertEqual([(a["kind"], a["state"]) for a in g.actions()], [("slow", "replaced"), ("block", "active")])
        self.assertEqual(self.enforced[-1], [(ATTACKER, "block")])

    def test_a_profile_can_change_the_table(self):
        g = self.gate(playbook={"tls-name-mismatch": "slow", "artex-user-agent": "none"})
        self.assertEqual(g.consider(ATTACKER, finding("tls-name-mismatch", "medium"))["kind"], "slow")
        self.assertIsNone(g.consider("198.51.100.6", finding("artex-user-agent")))
        self.assertEqual(g.consider("198.51.100.6", finding("canary"))["kind"], "block")

    def test_a_finding_is_written_down_whether_or_not_it_leads_to_an_action(self):
        g = self.gate()
        g.consider(ATTACKER, finding("tls-name-mismatch", "medium"))
        g.consider(ATTACKER, finding("canary"))
        self.assertEqual([(e["event"], e.get("signal")) for e in self.audit()],
                         [("finding", "tls-name-mismatch"), ("finding", "canary"), ("action", "canary")])
        self.assertEqual(self.audit()[0]["src"], ATTACKER)

    def test_the_audit_log_starts_private_and_keeps_a_mode_set_later(self):
        path = os.path.join(self.folder.name, "audit.log")
        the_gate = self.gate()
        the_gate.consider(ATTACKER, finding("canary"))
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        os.chmod(path, 0o640)
        the_gate.consider("198.51.100.6", finding("canary"))
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o640)
        self.assertEqual(len(self.audit()), 4)

    def test_the_same_finding_twice_is_one_action(self):
        g = self.gate()
        g.consider(ATTACKER, finding("canary"))
        self.assertIsNone(g.consider(ATTACKER, finding("canary")))
        self.assertEqual(len(g.actions()), 1)


class Bounds(GateCase):
    def test_a_protected_address_is_never_acted_on(self):
        g = self.gate(protected=["198.51.100.0/28"])
        self.assertIsNone(g.consider(ATTACKER, finding("canary")))
        self.assertEqual(g.actions(), [])
        self.assertEqual(self.audit()[-1]["why"], "address is on the protected list")

    def test_the_hourly_cap_stops_new_actions_and_lifts_after_an_hour(self):
        g = self.gate(cap_per_hour=2)
        self.assertIsNotNone(g.consider("203.0.113.1", finding("canary")))
        self.assertIsNotNone(g.consider("203.0.113.2", finding("canary")))
        self.assertIsNone(g.consider("203.0.113.3", finding("canary")))
        self.assertIn("the cap is 2", self.audit()[-1]["why"])
        self.now += 3601
        self.assertIsNotNone(g.consider("203.0.113.3", finding("canary")))

    def test_the_gate_says_why_a_finding_is_left_with_no_action(self):
        g = self.gate(cap_per_hour=1, protected=["198.51.100.0/28"])
        g.consider("203.0.113.1", finding("norma-user-agent", "medium"))
        self.assertEqual(g.left_alone, gate.NO_ROW)
        g.consider(ATTACKER, finding("canary"))
        self.assertEqual(g.left_alone, "the address is on the protected list")
        self.assertIsNotNone(g.consider("203.0.113.1", finding("canary")))
        self.assertIsNone(g.left_alone)
        g.consider("203.0.113.2", finding("canary"))
        self.assertEqual(g.left_alone, "1 blocks in the last hour, the cap is 1")

    def test_an_address_that_is_blocked_already_is_not_left_alone(self):
        g = self.gate()
        g.consider(ATTACKER, finding("canary"))
        self.assertIsNone(g.consider(ATTACKER, finding("scanner-user-agent")))
        self.assertIsNone(g.left_alone)
        self.assertIsNone(g.consider(ATTACKER, finding("norma-user-agent", "medium")))
        self.assertIsNone(g.left_alone)

    def test_what_shadow_mode_recorded_does_not_cover_an_address_once_actions_are_on(self):
        self.gate(actions="shadow").consider(ATTACKER, finding("canary"))
        g = self.gate()
        g.consider(ATTACKER, finding("norma-user-agent", "medium"))
        self.assertEqual(g.left_alone, gate.NO_ROW)

    def test_slows_cannot_use_up_the_blocks(self):
        g = self.gate(cap_per_hour=2)
        for last in (1, 2, 3):
            g.consider("203.0.113.%d" % last, finding("scanner-user-agent"))
        self.assertEqual([a["kind"] for a in g.actions()], ["slow", "slow"])
        self.assertEqual(g.consider("203.0.113.9", finding("canary"))["kind"], "block")

    def test_an_action_expires(self):
        g = self.gate(slow_seconds=60)
        g.consider(ATTACKER, finding("scanner-user-agent"))
        self.now += 61
        g.sync()
        self.assertEqual(g.actions()[0]["state"], "expired")
        self.assertEqual(self.enforced[-1], [])

    def test_undo_lifts_an_action(self):
        g = self.gate()
        action = g.consider(ATTACKER, finding("canary"))
        self.assertEqual(g.undo(action["id"])["state"], "undone")
        self.assertEqual(self.enforced[-1], [])
        self.assertIsNone(g.undo(action["id"]))

    def test_shadow_mode_records_and_enforces_nothing(self):
        g = self.gate(actions="shadow")
        action = g.consider(ATTACKER, finding("canary"))
        self.assertEqual(action["state"], "shadow")
        self.assertEqual([e for e in self.enforced if e], [])
        self.assertIsNone(g.consider(ATTACKER, finding("canary")))


class TurningActionsOn(GateCase):
    """A shadow period, and then the same state file with actions on."""

    def test_what_shadow_mode_recorded_does_not_stand_in_for_an_action(self):
        recorded = self.gate(actions="shadow").consider(ATTACKER, finding("canary"))
        self.assertEqual(recorded["state"], "shadow")
        # The watcher starts again with actions on, and the address comes back.
        action = self.gate().consider(ATTACKER, finding("canary"))
        self.assertEqual((action["kind"], action["state"]), ("block", "active"))
        self.assertEqual(self.enforced[-1], [(ATTACKER, "block")])
        self.assertEqual([a["state"] for a in self.gate().actions()], ["replaced", "active"])

    def test_what_shadow_mode_recorded_does_not_use_up_the_cap(self):
        shadow = self.gate(actions="shadow", cap_per_hour=2)
        shadow.consider("203.0.113.1", finding("canary"))
        shadow.consider("203.0.113.2", finding("canary"))
        self.assertIsNone(shadow.consider("203.0.113.3", finding("canary")))
        self.assertIsNotNone(self.gate(cap_per_hour=2).consider(ATTACKER, finding("canary")))

    def test_shadow_mode_takes_nothing_away_from_an_action_in_force(self):
        self.gate().consider(ATTACKER, finding("scanner-user-agent"))
        shadow = self.gate(actions="shadow")
        recorded = shadow.consider(ATTACKER, finding("canary"))
        self.assertEqual((recorded["kind"], recorded["state"]), ("block", "shadow"))
        self.assertEqual(self.enforced[-1], [(ATTACKER, "slow")])
        self.assertEqual(sorted((a["kind"], a["state"]) for a in shadow.actions()),
                         [("block", "shadow"), ("slow", "active")])


class Housekeeping(GateCase):
    def test_an_ended_action_leaves_the_state_file_after_a_day_and_its_id_is_not_reused(self):
        g = self.gate()
        first = g.consider(ATTACKER, finding("canary"))
        g.undo(first["id"])
        self.now += 23 * 3600
        g.sync()
        self.assertEqual([a["state"] for a in g.actions()], ["undone"])
        self.now += 2 * 3600
        g.sync()
        self.assertEqual(g.actions(), [])
        second = g.consider(ATTACKER, finding("canary"))
        self.assertEqual(second["id"], first["id"] + 1)
        self.assertEqual([e["id"] for e in self.audit() if e["event"] == "action"], [first["id"], second["id"]])


class TwoProcesses(GateCase):
    def test_an_undo_from_the_command_line_reaches_the_watchers_proxy(self):
        watcher = self.gate()
        action = watcher.consider(ATTACKER, finding("canary"))
        command_line = self.gate()
        command_line.undo(action["id"])
        self.enforced.clear()
        watcher.sync()
        self.assertEqual(self.enforced, [[]])

    def test_a_failed_reload_is_tried_again(self):
        calls = []

        def failing(actions):
            calls.append(len(actions))
            if len(calls) == 1:
                raise OSError("nginx is not running")

        g = gate.Gate(dict(gate.DEFAULTS, actions="on"), os.path.join(self.folder.name, "state.json"),
                      os.path.join(self.folder.name, "audit.log"), enforce=failing, clock=lambda: self.now)
        g.consider(ATTACKER, finding("canary"))
        self.assertIn("nginx is not running", g.problem)
        g.sync()
        self.assertEqual(calls, [1], "no second try within ten seconds")
        self.now += gate.RETRY_SECONDS
        g.sync()
        self.assertIsNone(g.problem)
        self.assertEqual(calls, [1, 1])

    def test_a_reload_that_keeps_failing_is_written_to_the_audit_log_once(self):
        def failing(actions):
            raise OSError("nginx is not running")

        g = gate.Gate(dict(gate.DEFAULTS, actions="on"), os.path.join(self.folder.name, "state.json"),
                      os.path.join(self.folder.name, "audit.log"), enforce=failing, clock=lambda: self.now)
        g.consider(ATTACKER, finding("canary"))
        for _ in range(3):
            self.now += gate.RETRY_SECONDS
            g.sync()
        self.assertEqual([e["event"] for e in self.audit()], ["finding", "action", "enforce-failed"])


class Profile(GateCase):
    def write(self, settings):
        path = os.path.join(self.folder.name, "profile.json")
        with open(path, "w") as handle:
            json.dump(settings, handle)
        return path

    def test_defaults_are_shadow_mode(self):
        self.assertEqual(gate.load_profile(self.write({}))["actions"], "shadow")

    def test_actions_on_needs_somewhere_to_carry_them_out(self):
        with self.assertRaises(ValueError):
            gate.load_profile(self.write({"actions": "on"}))

    def test_the_nginx_section_needs_a_map_file_and_a_reload_command(self):
        with self.assertRaises(ValueError):
            gate.load_profile(self.write({"nginx": {"map_file": "/etc/nginx/hlin/actors.map", "reload": "nginx -s reload"}}))
        profile = gate.load_profile(self.write({"nginx": {"map_file": "/etc/nginx/hlin/actors.map",
                                                           "reload": ["nginx", "-s", "reload"]}}))
        self.assertEqual(profile["actions"], "shadow")

    def test_a_playbook_row_has_to_name_a_real_signal_and_a_real_action(self):
        with self.assertRaisesRegex(ValueError, "tls-mismatch"):
            gate.load_profile(self.write({"playbook": {"tls-mismatch": "slow"}}))
        with self.assertRaisesRegex(ValueError, "tarpit"):
            gate.load_profile(self.write({"playbook": {"canary": "tarpit"}}))

    def test_alerts_can_ask_for_findings_from_a_confidence_up(self):
        webhook = "https://hooks.example/secret"
        profile = gate.load_profile(self.write({"alerts": {"webhook": webhook, "findings": "medium"}}))
        self.assertEqual(profile["alerts"]["findings"], "medium")
        with self.assertRaisesRegex(ValueError, '"high", "medium" or "note"'):
            gate.load_profile(self.write({"alerts": {"webhook": webhook, "findings": "all"}}))
        with self.assertRaisesRegex(ValueError, "finding"):
            gate.load_profile(self.write({"alerts": {"webhook": webhook, "finding": "medium"}}))

    def test_a_misspelt_setting_is_refused(self):
        with self.assertRaises(ValueError):
            gate.load_profile(self.write({"aproval": True}))


class NginxMap(unittest.TestCase):
    def test_one_line_per_action(self):
        text = nginx.actors_map([{"src": "198.51.100.5", "kind": "block"}, {"src": "2001:db8::1", "kind": "slow"}])
        self.assertIn("198.51.100.5 block;\n", text)
        self.assertIn("2001:db8::1 slow;\n", text)

    def test_only_an_address_can_reach_nginxs_configuration(self):
        with self.assertRaises(ValueError):
            nginx.actors_map([{"src": "198.51.100.5 block; } server {", "kind": "slow"}])

    def test_the_enforcer_writes_the_map_and_runs_the_reload(self):
        with tempfile.TemporaryDirectory() as folder:
            map_file = os.path.join(folder, "actors.map")
            marker = os.path.join(folder, "reloaded")
            enforce = nginx.enforcer({"map_file": map_file, "reload": ["touch", marker]})
            enforce([{"src": "198.51.100.5", "kind": "slow"}])
            with open(map_file) as handle:
                self.assertIn("198.51.100.5 slow;", handle.read())
            self.assertTrue(os.path.exists(marker))

    def counting(self, folder, then="true"):
        """An enforcer whose reload command leaves a mark each time it runs."""
        self.marks = os.path.join(folder, "reloads")
        return nginx.enforcer({"map_file": os.path.join(folder, "actors.map"),
                               "reload": ["sh", "-c", "echo x >> %s; %s" % (self.marks, then)]})

    def reloads(self):
        with open(self.marks) as handle:
            return len(handle.readlines())

    def test_a_list_nginx_already_has_does_not_reload_it(self):
        with tempfile.TemporaryDirectory() as folder:
            slowed = [{"src": "198.51.100.5", "kind": "slow"}]
            self.counting(folder)(slowed)
            self.counting(folder)(slowed)       # as a second process would
            self.assertEqual(self.reloads(), 1)
            self.counting(folder)([])
            self.assertEqual(self.reloads(), 2)

    def test_a_fresh_folder_already_holds_the_empty_list(self):
        with tempfile.TemporaryDirectory() as folder:
            nginx.write_files(folder)
            self.counting(folder)([])
            self.assertFalse(os.path.exists(self.marks))

    def test_a_reload_that_fails_leaves_the_list_nginx_still_has(self):
        with tempfile.TemporaryDirectory() as folder:
            map_file = os.path.join(folder, "actors.map")
            with self.assertRaises(OSError):
                self.counting(folder, then="exit 1")([{"src": "198.51.100.5", "kind": "slow"}])
            self.assertFalse(os.path.exists(map_file))

            self.counting(folder)([{"src": "198.51.100.5", "kind": "slow"}])
            with self.assertRaises(OSError):
                self.counting(folder, then="exit 1")([{"src": "198.51.100.5", "kind": "block"}])
            with open(map_file) as handle:
                self.assertIn("198.51.100.5 slow;", handle.read())
            # So the next try has something to hand over, and does.
            self.counting(folder)([{"src": "198.51.100.5", "kind": "block"}])
            with open(map_file) as handle:
                self.assertIn("198.51.100.5 block;", handle.read())
            self.assertEqual(sorted(os.listdir(folder)), ["actors.map", "reloads"])

    def test_the_files_for_nginx_are_written_and_an_existing_map_is_kept(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(nginx.write_files(folder), ["http.conf", "server.conf", "actors.map"])
            with open(os.path.join(folder, "actors.map"), "w") as handle:
                handle.write("198.51.100.5 block;\n")
            self.assertEqual(nginx.write_files(folder), ["http.conf", "server.conf"])
            with open(os.path.join(folder, "actors.map")) as handle:
                self.assertEqual(handle.read(), "198.51.100.5 block;\n")

    def test_a_file_is_replaced_whole_and_stays_readable_by_nginx(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "server.conf")
            nginx.write_whole(path, "first\n")
            before = os.stat(path).st_ino
            nginx.write_whole(path, "second\n")
            with open(path) as handle:
                self.assertEqual(handle.read(), "second\n")
            # A new file took the old one's place, so a reader that had the old
            # one open still has all of it.
            self.assertNotEqual(os.stat(path).st_ino, before)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)
            self.assertEqual(os.listdir(folder), ["server.conf"])

    def test_the_files_name_the_folder_as_nginx_sees_it(self):
        with tempfile.TemporaryDirectory() as folder:
            nginx.write_files(folder, "/opt/nginx/conf/aa/")
            for name in ("http.conf", "server.conf"):
                with open(os.path.join(folder, name)) as handle:
                    text = handle.read()
                self.assertIn("/opt/nginx/conf/aa/", text)
                self.assertNotIn("/etc/nginx/hlin", text)

    def test_a_reload_that_fails_says_what_nginx_said(self):
        with tempfile.TemporaryDirectory() as folder:
            enforce = nginx.enforcer({"map_file": os.path.join(folder, "actors.map"),
                                      "reload": ["sh", "-c", "echo 'nginx: [emerg] no such file' >&2; exit 1"]})
            with self.assertRaisesRegex(OSError, "no such file"):
                enforce([])


if __name__ == "__main__":
    unittest.main()
