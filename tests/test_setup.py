"""`hlin setup`, on a machine whose nginx, systemctl and nft are scripts that record what they were asked."""
import argparse
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hlin import setup

# Prints the main file and what is in conf.d, as `nginx -T` does, and fails like nginx when told to.
NGINX = """#!/bin/sh
here=$(dirname "$0")/..
if [ -e "$here/refuse-all" ] || { [ -e "$here/refuse-hlin" ] && [ -e "$here/conf.d/hlin.conf" ]; }; then
    echo 'nginx: [emerg] "log_format" directive is duplicate' >&2
    exit 1
fi
case "$1" in
    -T) cat "$here/nginx.conf" "$here"/conf.d/*.conf 2> /dev/null; exit 0 ;;
    -s) echo "nginx $*" >> "$here/calls" ;;
esac
"""
SYSTEMCTL = """#!/bin/sh
here=$(dirname "$0")/..
echo "systemctl $*" >> "$here/calls"
if [ "$1" = is-active ] && [ -e "$here/down" ]; then exit 3; fi
"""
# Answers setup's trial of the sandbox as a unit that confines would, or as the files beside it say.
SYSTEMD_RUN = """#!/bin/sh
here=$(dirname "$0")/..
if [ -e "$here/no-bus" ]; then echo "Failed to connect to bus: No such file or directory" >&2; exit 1; fi
echo confined
"""
JOURNALCTL = """#!/bin/sh
echo "hlin: [Errno 2] No such file or directory: '/var/log/nginx/hlin.log'"
"""
SITE = """
http {
    include %(conf_d)s/*.conf;
    # server {
    #     include %(nginx)s/server.conf;
    # }
    server {
        listen 80;
        %(lines)s
        location / { %(location)s }
    }
    server { listen 8081; }
}
"""


class Machine(unittest.TestCase):
    def setUp(self):
        made = tempfile.TemporaryDirectory()
        self.addCleanup(made.cleanup)
        self.folder = Path(made.name)
        for name in ("bin", "conf.d", "state"):
            (self.folder / name).mkdir()
        self.nginx = str(self.folder / "nginx-hlin")
        self.program("hlin", "#!/bin/sh\n")
        self.program("systemctl", SYSTEMCTL)
        self.program("journalctl", JOURNALCTL)
        # Nothing of the machine the tests run on is on the path, so that its
        # own nginx or systemctl is never asked. The scripts need these three.
        for tool in ("sh", "cat", "dirname"):
            os.symlink(shutil.which(tool), str(self.folder / "bin" / tool))
        patched = mock.patch.dict(os.environ, {"PATH": str(self.folder / "bin")})
        patched.start()
        self.addCleanup(patched.stop)
        settle = mock.patch.object(setup, "SETTLE_SECONDS", 0)
        settle.start()
        self.addCleanup(settle.stop)
        self.said = []

    def program(self, name, text):
        path = self.folder / "bin" / name
        path.write_text(text)
        path.chmod(0o755)

    def site(self, lines="", location=""):
        self.program("nginx", NGINX)
        (self.folder / "nginx.conf").write_text(SITE % {
            "conf_d": self.folder / "conf.d", "nginx": self.nginx, "lines": lines, "location": location})

    def protected_site(self, location=""):
        self.site("include %s/server.conf;\n        access_log /var/log/nginx/hlin.log hlin;" % self.nginx, location)

    def setup(self, **given):
        args = dict(nginx_dir=self.nginx, state_dir=str(self.folder / "state"), conf_d=str(self.folder / "conf.d"),
                    unit_file=str(self.folder / "hlin.service"), protect=[], actions=None, firewall=False,
                    ssl_log=None, conn_log=None, agent_api=None, agent_model=None, agent_key_file=None,
                    agent_prices=None, agent_context=None)
        args.update(given)
        self.said = []
        return setup.run(argparse.Namespace(**args), self.said.append)

    def profile(self):
        return json.loads((self.folder / "state" / "profile.json").read_text())

    def unit(self):
        return (self.folder / "hlin.service").read_text()

    def calls(self):
        path = self.folder / "calls"
        return path.read_text().splitlines() if path.exists() else []


class AWebsite(Machine):
    def test_the_first_run_writes_the_files_and_names_the_lines_to_add(self):
        self.site()
        todo = self.setup()
        self.assertEqual(sorted(os.listdir(self.nginx)),
                         ["actors.map", "clients.map", "exempt.map", "http.conf", "marks.map", "server.conf"])
        self.assertEqual((self.folder / "conf.d" / "hlin.conf").read_text(), "include %s/http.conf;\n" % self.nginx)
        self.assertEqual(self.profile(), {"actions": "shadow", "nginx": {
            "map_file": self.nginx + "/actors.map", "reload": ["sh", "-c", "nginx -t -q && nginx -s reload"]}})
        self.assertEqual(stat.S_IMODE((self.folder / "state" / "profile.json").stat().st_mode), 0o600)
        self.assertIn("nginx: 0 of 2 server blocks include hlin's server.conf", self.said)
        self.assertIn("service: not started, because there is no log to watch yet", self.said)
        self.assertFalse((self.folder / "hlin.service").exists())
        self.assertEqual(self.calls(), ["nginx -s reload"])
        self.assertEqual(len(todo), 3)
        self.assertIn("include %s/server.conf;\n        access_log /var/log/nginx/hlin.log hlin;" % self.nginx, todo[0])
        self.assertIn("canary-inject*.conf", todo[0])
        self.assertIn("hlin setup --protect", todo[1])
        self.assertIn("hlin setup --actions on", todo[2])

    def test_with_the_lines_in_a_server_block_the_service_is_started(self):
        self.protected_site()
        todo = self.setup()
        self.assertIn("nginx: 1 of 2 server blocks include hlin's server.conf", self.said)
        unit = self.unit()
        self.assertIn("ExecStart=%s watch \\\n    --access-log /var/log/nginx/hlin.log \\\n    --profile %s\n"
                      % (self.folder / "bin" / "hlin", self.folder / "state" / "profile.json"), unit)
        self.assertIn("ReadWritePaths=%s %s /var/log/nginx\n" % (self.folder / "state", self.nginx), unit)
        # Root's capabilities are cut to the files that are not root's and the firewall's table.
        self.assertIn("\nCapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER "
                      "CAP_NET_ADMIN\n", unit)
        self.assertIn("\nSystemCallFilter=@system-service\n", unit)
        self.assertIn("\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n", unit)
        self.assertEqual(self.calls(), ["nginx -s reload", "systemctl daemon-reload", "systemctl enable hlin",
                                        "systemctl restart hlin", "systemctl is-active --quiet hlin"])
        self.assertTrue(self.said[-len(todo) - 2].startswith("service: hlin is running on /var/log/nginx/hlin.log"))
        self.assertIn("In the location that serves your pages", todo[0])
        self.assertIn("hlin canary --access-log /var/log/nginx/hlin.log --secret-file %s/secret --out %s"
                      % (self.folder / "state", self.nginx), todo[1])
        self.assertEqual(len(todo), 4)

    def test_a_site_that_proxies_is_told_where_the_line_for_uncompressed_pages_goes(self):
        included = "include %s/canary-inject*.conf;\n            proxy_pass http://127.0.0.1:3000;" % self.nginx
        self.protected_site(included)
        todo = self.setup()
        self.assertIn('add:\n        proxy_set_header Accept-Encoding "";\n', todo[0])
        self.assertIn("a first such line inside a location switches off the ones set further out", todo[0])
        self.protected_site(included + '\n            proxy_set_header Accept-Encoding "";')
        self.assertNotIn("Accept-Encoding", "\n".join(self.setup()))

    def test_a_site_that_proxies_gets_that_line_with_the_others_on_the_first_run(self):
        self.site(location="proxy_pass http://127.0.0.1:3000;")
        todo = self.setup()
        self.assertIn("canary-inject*.conf;\n    and, because nginx passes requests on to an application:\n"
                      '        proxy_set_header Accept-Encoding "";\n', todo[0])

    def test_once_the_canary_routes_are_planted_the_service_reads_them(self):
        self.protected_site("include %s/canary-inject*.conf;" % self.nginx)
        self.setup()
        self.assertNotIn("--canary", self.unit())
        (Path(self.nginx) / "canary.json").write_text("{}")
        todo = self.setup()
        self.assertIn("    --canary %s/canary.json \\\n" % self.nginx, self.unit())
        self.assertEqual(len(todo), 2)

    def test_nothing_is_left_when_actions_are_on_and_something_is_protected(self):
        self.protected_site("include %s/canary-inject*.conf;" % self.nginx)
        (Path(self.nginx)).mkdir()
        (Path(self.nginx) / "canary.json").write_text("{}")
        self.assertEqual(self.setup(protect=["203.0.113.0/24"], actions="on"), [])
        self.assertEqual(self.said[-1], "\nNothing is left to do.")
        self.assertEqual(self.profile()["protected"], ["127.0.0.0/8", "::1/128", "203.0.113.0/24"])
        # A later run without the flags keeps both, and does not write the profile again.
        written = (self.folder / "state" / "profile.json").stat().st_mtime_ns
        self.assertEqual(self.setup(protect=["203.0.113.0/24"]), [])
        self.assertEqual(self.profile()["actions"], "on")
        self.assertEqual((self.folder / "state" / "profile.json").stat().st_mtime_ns, written)

    def test_what_the_operator_put_in_the_profile_stays(self):
        self.protected_site()
        (self.folder / "state" / "profile.json").write_text(json.dumps({
            "actions": "on", "playbook": {"secret-file": "none"},
            "nginx": {"map_file": "/srv/actors.map", "reload": ["reload-nginx"]}}))
        self.setup()
        self.assertEqual(self.profile(), {"actions": "on", "playbook": {"secret-file": "none"},
                                          "nginx": {"map_file": "/srv/actors.map", "reload": ["reload-nginx"]}})

    def test_a_network_that_is_none_leaves_the_profile_as_it_was(self):
        self.protected_site()
        self.setup()
        before = self.profile()
        with self.assertRaises(ValueError):
            self.setup(protect=["203.0.113.0/33"])
        self.assertEqual(self.profile(), before)

    def test_a_flag_that_cannot_be_used_stops_setup_before_it_writes(self):
        self.site()
        for flags in ({"protect": ["203.0.113.0/33"]}, {"firewall": True}):
            with self.assertRaises((ValueError, OSError)):
                self.setup(**flags)
        self.assertFalse(Path(self.nginx).exists())
        self.assertEqual(os.listdir(str(self.folder / "conf.d")), [])
        self.assertEqual(os.listdir(str(self.folder / "state")), [])
        self.assertEqual(self.calls(), [])

    def test_the_sensors_tls_log_is_kept_from_one_run_to_the_next(self):
        self.protected_site()
        self.setup(ssl_log="/var/log/hlin-sensor/ssl.log")
        self.assertIn("    --ssl-log /var/log/hlin-sensor/ssl.log \\\n", self.unit())
        self.setup()
        self.assertIn("    --ssl-log /var/log/hlin-sensor/ssl.log \\\n", self.unit())
        self.setup(ssl_log="")
        self.assertNotIn("--ssl-log", self.unit())

    def test_a_tls_log_named_before_there_is_a_service_has_to_be_named_again(self):
        self.site()
        self.setup(ssl_log="/var/log/hlin-sensor/ssl.log")
        self.assertIn("service: not started, because there is no log to watch yet; name --ssl-log again when there is",
                      self.said)

    def test_an_include_that_nginx_refuses_is_removed_again(self):
        self.site()
        (self.folder / "refuse-hlin").write_text("")
        todo = self.setup()
        self.assertFalse((self.folder / "conf.d" / "hlin.conf").exists())
        self.assertTrue(any(line.startswith("nginx: did not take") and "duplicate" in line for line in self.said))
        self.assertIn("In the http block of nginx's configuration, add:\n        include %s/http.conf;" % self.nginx, todo)

    def test_a_file_of_the_operators_in_conf_d_is_left_alone(self):
        self.site()
        (self.folder / "conf.d" / "hlin.conf").write_text("set_real_ip_from 10.0.0.0/8;\n")
        todo = self.setup()
        self.assertEqual((self.folder / "conf.d" / "hlin.conf").read_text(), "set_real_ip_from 10.0.0.0/8;\n")
        self.assertIn("In the http block", todo[0])

    def test_a_configuration_nginx_refuses_stops_setup_before_it_writes(self):
        self.site()
        (self.folder / "refuse-all").write_text("")
        with self.assertRaisesRegex(OSError, "(?s)'nginx -T' failed.*duplicate"):
            self.setup()
        self.assertFalse(Path(self.nginx).exists())
        self.assertFalse((self.folder / "state" / "profile.json").exists())

    def test_a_service_that_does_not_stay_up_is_reported_with_what_it_said(self):
        self.protected_site()
        (self.folder / "down").write_text("")
        self.setup()
        self.assertTrue(any(line.startswith("service: hlin did not stay up: hlin: [Errno 2]") for line in self.said))

    def test_two_logs_in_hlins_format_are_pointed_out(self):
        self.site("include %s/server.conf;\n access_log /var/log/nginx/a.log hlin;\n access_log /var/log/nginx/b.log hlin;"
                  % self.nginx)
        self.setup()
        self.assertTrue(any("2 logs are written in hlin's format and the service reads one, /var/log/nginx/a.log" in line
                            for line in self.said))

    def test_without_the_hlin_command_there_is_nothing_for_the_service_to_run(self):
        self.site()
        (self.folder / "bin" / "hlin").unlink()
        with mock.patch("sys.argv", ["/src/hlin/__main__.py"]):
            with self.assertRaisesRegex(OSError, "see Install in the README"):
                self.setup()


class AMachineWithoutNginx(Machine):
    def test_alone_it_says_what_a_machine_needs(self):
        todo = self.setup()
        self.assertEqual(self.said[0], "nginx: not on this machine")
        self.assertEqual(self.profile(), {"actions": "shadow"})
        self.assertIn("hlin setup --conn-log", todo[0])
        self.assertFalse((self.folder / "hlin.service").exists())

    def test_with_the_sensors_log_and_the_firewall(self):
        self.program("nft", "#!/bin/sh\n")
        self.setup(conn_log="/var/log/hlin-sensor/conn.log", firewall=True)
        self.assertEqual(self.profile(), {"actions": "shadow", "nftables": {}})
        self.assertIn("ExecStart=%s watch \\\n    --conn-log /var/log/hlin-sensor/conn.log \\\n    --profile "
                      % (self.folder / "bin" / "hlin"), self.unit())
        self.assertIn("ReadWritePaths=%s\n" % (self.folder / "state"), self.unit())
        # A later run keeps the log, and '' drops it.
        self.setup()
        self.assertIn("--conn-log /var/log/hlin-sensor/conn.log", self.unit())
        self.assertEqual(self.profile()["nftables"], {})
        self.setup(conn_log="")
        self.assertIn("service: not started, because there is no log to watch yet", self.said)

    def test_the_firewall_needs_nft(self):
        with self.assertRaisesRegex(OSError, "nftables package"):
            self.setup(conn_log="/var/log/hlin-sensor/conn.log", firewall=True)

    def test_without_systemd_the_unit_is_written_and_setup_says_so(self):
        (self.folder / "bin" / "systemctl").unlink()
        self.setup(conn_log="/var/log/hlin-sensor/conn.log")
        self.assertTrue(any("has no systemctl to start it with" in line for line in self.said))
        self.assertTrue((self.folder / "hlin.service").exists())


class AnAgent(Machine):
    API = "https://api.example/v1"

    def test_naming_a_model_writes_the_section_with_a_sandbox_from_systemd(self):
        self.protected_site()
        self.program("systemd-run", SYSTEMD_RUN)
        self.setup(agent_api=self.API, agent_model="some-model", agent_prices=[5.0, 0.5, 30.0], agent_context=32768)
        section = self.profile()["agent"]
        self.assertEqual((section["api"], section["model"], section["usd_per_million"], section["context_tokens"]),
                         (self.API, "some-model", [5.0, 0.5, 30.0], 32768))
        words = section["shell"]
        self.assertEqual((words[0], words[-6:]), ("systemd-run", ["timeout", "-s", "KILL", "{seconds}", "sh", "-c"]))
        self.assertIn("BindPaths={workspace}:/work", words)
        self.assertIn("PrivateNetwork=yes", words)
        said = "agent: some-model at %s, each of its commands confined to its own folder by systemd" % self.API
        self.assertIn(said, self.said)
        self.assertEqual(os.listdir(str(self.folder / "state" / "agent")), [])
        # A later run without the flags keeps the section, and tries the sandbox again.
        self.setup()
        self.assertEqual(self.profile()["agent"], section)
        self.assertIn(said, self.said)
        self.assertFalse(any("--agent-api" in line for line in self.said))

    def test_it_says_where_to_tell_the_agent_about_the_site_until_something_is_there(self):
        self.protected_site()
        self.program("systemd-run", SYSTEMD_RUN)
        notes = self.folder / "state" / "site.txt"
        todo = self.setup(agent_api=self.API, agent_model="some-model")
        self.assertIn("In %s you can tell it what the site is" % notes, self.said[-1])
        self.assertIn("It can draft that file for you from a week of a log", self.said[-1])
        self.assertTrue(self.said[-1].endswith("        hlin survey --profile %s --access-log /var/log/nginx/hlin.log"
                                               % (self.folder / "state" / "profile.json")))
        self.assertFalse(any("site.txt" in step for step in todo))
        notes.write_text("\n")
        self.setup()
        self.assertIn("site.txt", self.said[-1])
        notes.write_text("A shop. Our monitor asks for the front page every minute.\n")
        self.setup()
        self.assertFalse(any("site.txt" in line for line in self.said))

    def test_the_words_setup_wrote_are_written_anew_on_every_run(self):
        self.protected_site()
        self.program("systemd-run", SYSTEMD_RUN)
        self.setup(agent_api=self.API, agent_model="some-model")
        written = self.profile()
        words = written["agent"]["shell"]
        # As if an earlier hlin had written other words, or somebody had changed these.
        written["agent"]["shell"] = ["systemd-run", "--wait", "sh", "-c"]
        (self.folder / "state" / "profile.json").write_text(json.dumps(written))
        self.setup()
        self.assertEqual(self.profile()["agent"]["shell"], words)

    def test_a_section_written_by_hand_without_a_sandbox_gets_one(self):
        self.protected_site()
        self.program("systemd-run", SYSTEMD_RUN)
        (self.folder / "state" / "profile.json").write_text(json.dumps(
            {"agent": {"api": self.API, "model": "some-model"}}))
        self.setup()
        self.assertEqual(self.profile()["agent"]["shell"], setup.sandbox(sys.prefix))

    def test_how_to_name_a_model_is_said_where_systemd_can_confine_it_and_is_no_step_to_do(self):
        self.protected_site()
        self.setup()
        self.assertFalse(any("--agent-api" in line for line in self.said))
        self.program("systemd-run", SYSTEMD_RUN)
        todo = self.setup()
        self.assertIn("hlin setup --agent-api https://api.openai.com/v1 --agent-model NAME", self.said[-1])
        self.assertFalse(any("--agent-api" in step for step in todo))

    def test_the_api_and_the_model_go_together(self):
        self.protected_site()
        self.program("systemd-run", SYSTEMD_RUN)
        with self.assertRaisesRegex(ValueError, "--agent-api, the address of an OpenAI-compatible API, and --agent-model"):
            self.setup(agent_api=self.API)
        self.assertFalse((self.folder / "state" / "profile.json").exists())

    def test_without_systemd_run_it_says_to_write_the_section_by_hand(self):
        self.protected_site()
        with self.assertRaisesRegex(OSError, "confined with systemd-run, and this machine has none"):
            self.setup(agent_api=self.API, agent_model="some-model")

    def test_a_sandbox_that_runs_nothing_is_said_and_left_to_do(self):
        self.protected_site()
        self.program("systemd-run", SYSTEMD_RUN)
        (self.folder / "no-bus").write_text("")
        todo = self.setup(agent_api=self.API, agent_model="some-model")
        self.assertIn("agent: its sandbox was tried. It did not run a command in the agent's folder: Failed to "
                      "connect to bus: No such file or directory. systemd-run reaches systemd over D-Bus, which "
                      "the dbus package brings", self.said)
        self.assertTrue(any("Put the agent's sandbox right" in step for step in todo))

    def test_sandbox_words_of_the_operators_own_are_kept_and_tried(self):
        self.protected_site()
        (self.folder / "state" / "profile.json").write_text(json.dumps(
            {"agent": {"api": self.API, "model": "some-model", "shell": ["sh", "-c"]}}))
        todo = self.setup(agent_model="another-model")
        self.assertEqual(self.profile()["agent"], {"api": self.API, "model": "another-model", "shell": ["sh", "-c"]})
        # Those words confine nothing, which the trial finds out by running a command through them.
        self.assertIn("agent: its sandbox was tried. It ran a command, and the command could see %s, where the "
                      "profile is" % (self.folder / "state"), self.said)
        self.assertTrue(any("Put the agent's sandbox right" in step for step in todo))

    def test_hlin_is_put_in_the_sandbox_where_it_is_not_among_the_systems_programs(self):
        words = setup.sandbox("/opt/hlin")
        self.assertIn("BindReadOnlyPaths=/usr /bin /sbin /lib -/lib64 -/etc/ld.so.cache -/etc/alternatives -/opt/hlin",
                      words)
        self.assertIn("PATH=/opt/hlin/bin:/usr/local/bin:/usr/bin:/bin", words)
        words = setup.sandbox("/usr")
        self.assertIn("BindReadOnlyPaths=/usr /bin /sbin /lib -/lib64 -/etc/ld.so.cache -/etc/alternatives", words)
        self.assertIn("PATH=/usr/local/bin:/usr/bin:/bin", words)


class ReadingTheConfiguration(unittest.TestCase):
    def test_lines_that_are_commented_out_do_not_count(self):
        found = setup.read_configuration("""
            http {
                #include /etc/nginx/hlin/http.conf;
                server { include /etc/nginx/hlin/server.conf; access_log /var/log/nginx/hlin.log hlin; }
                # server { include /etc/nginx/hlin/server.conf; }
                server {
                    access_log /var/log/nginx/access.log;
                    location / { include /etc/nginx/hlin/canary-inject*.conf; }
                }
            }""", "/etc/nginx/hlin/")
        self.assertEqual(found, {"http": False, "server_blocks": 2, "protected": 1,
                                 "access_logs": ["/var/log/nginx/hlin.log"], "inject": True,
                                 "proxied": False, "uncompressed": False})

    def test_it_sees_whether_nginx_proxies_and_whether_it_asks_for_uncompressed_pages(self):
        proxied = "server { location / { proxy_pass http://127.0.0.1:3000; %s } }"
        for line, asked in (("", False), ('proxy_set_header Accept-Encoding "";', True),
                            ("proxy_set_header  Accept-Encoding  '' ;", True),
                            ('# proxy_set_header Accept-Encoding "";', False),
                            ("proxy_set_header Accept-Encoding gzip;", False)):
            found = setup.read_configuration(proxied % line, "/etc/nginx/hlin")
            self.assertEqual((found["proxied"], found["uncompressed"]), (True, asked), line)


if __name__ == "__main__":
    unittest.main()
