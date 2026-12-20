"""Modules: the script that runs one in the sandbox, what is taken from a run, and the watcher's batches."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from hlin import __main__ as cli
from hlin import agent, gate, modules, run_module, watch

REPO = Path(__file__).parent.parent
SHELL = ["sh", "-c"]
SEES_ADMIN = '''"""Asks for the admin pages."""


def look(requests):
    asked = [request["uri"] for request in requests if request["uri"].startswith("/admin")]
    if asked:
        return "asked for %s" % asked[0]
'''


def line(ts, src="203.0.113.9", uri="/", **more):
    return json.dumps(dict({"ts": ts, "src": src, "sport": "40000", "method": "GET", "host": "shop.example",
                            "uri": uri, "status": "200", "bytes_in": 100, "bytes_out": 2000, "rt": 0.0,
                            "ua": "curl/8.5.0"}, **more)) + "\n"


class Runner(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)

    def run_it(self, text, lines, *more):
        module = os.path.join(self.folder.name, "module.py")
        log = os.path.join(self.folder.name, "requests.log")
        Path(module).write_text(text)
        Path(log).write_text("".join(lines))
        done = subprocess.run([sys.executable, "-I", str(REPO / "hlin" / "run_module.py"), module, log] + list(more),
                              capture_output=True, text=True, timeout=60)
        return [json.loads(row) for row in done.stdout.splitlines()], done

    def test_requests_are_put_together_by_address_and_in_order(self):
        found = run_module.by_address([line(30, "a"), "no request\n", line(10, "b"), line(20, "a"), '{"ts": 5}\n',
                                       '{"ts": "soon", "src": "a"}\n', '{"ts": NaN, "src": "a"}\n'])
        self.assertEqual({src: [at for at, _ in requests] for src, requests in found.items()},
                         {"a": [20.0, 30.0], "b": [10.0]})

    def test_a_module_is_shown_neither_the_address_nor_its_port(self):
        requests = run_module.by_address([line(10, uri="/a")])["203.0.113.9"]
        self.assertEqual(run_module.shown(requests, 0), [
            {"ts": 10, "method": "GET", "host": "shop.example", "uri": "/a", "status": "200", "bytes_in": 100,
             "bytes_out": 2000, "rt": 0.0, "ua": "curl/8.5.0"}])

    def test_it_is_shown_the_latest_requests_of_the_last_hour(self):
        requests = run_module.by_address([line(at) for at in range(0, 5000, 10)])["203.0.113.9"]
        given = run_module.shown(requests, len(requests) - 1)
        self.assertEqual(len(given), run_module.REQUESTS_SHOWN)
        self.assertEqual(given[-1]["ts"], 4990)
        sparse = run_module.by_address([line(0), line(100), line(3700), line(3800)])["203.0.113.9"]
        self.assertEqual([request["ts"] for request in run_module.shown(sparse, 3)], [3700, 3800])

    def test_over_a_log_it_is_asked_once_for_each_quarter_minute_an_address_sent_something(self):
        requests = run_module.by_address([line(at) for at in (1, 2, 14, 16, 29, 61)])["203.0.113.9"]
        self.assertEqual(run_module.moments(requests, False), [2, 4, 5])
        self.assertEqual(run_module.moments(requests, True), [5])

    def test_an_address_is_named_with_the_reason_and_the_time_of_its_last_request_shown(self):
        rows, _ = self.run_it(SEES_ADMIN, [line(10), line(40, uri="/admin/users"), line(70, uri="/admin/keys"),
                                           line(20, "203.0.113.10")])
        self.assertEqual(rows, [{"flag": "203.0.113.9", "why": "asked for /admin/users", "at": 40},
                                {"done": True, "addresses": 2, "calls": 3, "errors": 0}])

    def test_with_latest_each_address_is_asked_about_once(self):
        rows, _ = self.run_it(SEES_ADMIN, [line(10), line(40, uri="/admin/users"), line(70)], "--latest")
        self.assertEqual(rows, [{"flag": "203.0.113.9", "why": "asked for /admin/users", "at": 70},
                                {"done": True, "addresses": 1, "calls": 1, "errors": 0}])

    def test_what_a_module_prints_is_kept_out_of_the_results(self):
        rows, done = self.run_it('"""Prints."""\n\ndef look(requests):\n    print("{\\"flag\\": \\"203.0.113.9\\"}")\n',
                                 [line(10)])
        self.assertEqual(rows, [{"done": True, "addresses": 1, "calls": 1, "errors": 0}])
        self.assertIn("flag", done.stderr)

    def test_a_module_that_fails_on_one_address_is_asked_about_the_next(self):
        text = '"""Fails."""\n\ndef look(requests):\n    return "it is %s" % requests[0]["x"]\n'
        rows, _ = self.run_it(text, [line(10, "a"), line(10, "b", x="here")])
        self.assertEqual(rows, [{"error": "KeyError: 'x'"}, {"flag": "b", "why": "it is here", "at": 10},
                                {"done": True, "addresses": 2, "calls": 2, "errors": 1}])

    def test_after_three_failures_the_run_ends(self):
        rows, _ = self.run_it('"""Fails."""\n\ndef look(requests):\n    return 1 / 0\n',
                              [line(10, src) for src in "abcde"])
        self.assertEqual([sorted(row) for row in rows], [["error"]] * 3 + [["addresses", "calls", "done", "errors"]])
        self.assertEqual(rows[-1]["addresses"], 3)

    def test_a_file_with_no_look_is_said_to_have_none(self):
        rows, done = self.run_it('"""Nothing."""\n', [line(10)])
        self.assertEqual(done.returncode, 1)
        self.assertIn("defines no function look", rows[0]["error"])

    def test_a_file_that_is_no_python_is_said_to_be_none(self):
        rows, done = self.run_it('"""Broken."""\ndef look(:\n', [line(10)])
        self.assertEqual(done.returncode, 1)
        self.assertIn("could not be loaded: SyntaxError", rows[0]["error"])

    def test_an_answer_that_is_no_sentence_names_the_address_without_a_reason(self):
        rows, _ = self.run_it('"""Says yes."""\n\ndef look(requests):\n    return True\n', [line(10)])
        self.assertEqual(rows[0], {"flag": "203.0.113.9", "why": "", "at": 10})


class Files(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)

    def put(self, name, text=SEES_ADMIN):
        Path(self.folder.name, name).write_text(text)

    def test_a_name_is_small_letters_and_digits_with_hyphens_between(self):
        for name in ("abc", "baskets-by-number", "x2-y3", "a" * 40):
            self.assertTrue(modules.named(name), name)
        for name in ("ab", "a" * 41, "Baskets", "a--b", "-ab", "ab-", "a_b", "a.b", "../x", "", None):
            self.assertFalse(modules.named(name), name)

    def test_a_finding_is_called_after_its_module(self):
        self.assertEqual(modules.signal("baskets-by-number"), "module-baskets-by-number")
        self.assertTrue(modules.is_signal("module-baskets-by-number"))
        for text in ("module-", "module-A", "baskets-by-number", "canary", None):
            self.assertFalse(modules.is_signal(text), text)

    def test_the_first_line_says_what_it_looks_for(self):
        self.assertEqual(modules.summary(SEES_ADMIN), "Asks for the admin pages.")
        for text in ("def look(requests):\n    pass\n", '"""\nAsks for the admin pages.\n"""\n', '""""""\n', "",
                     '"""Asks.""" + x\n'):
            with self.assertRaisesRegex(ValueError, "first line"):
                modules.summary(text)

    def test_what_it_says_is_escaped_and_cut_short(self):
        said = modules.summary('"""Clears \x1b[2J the screen%s."""\n' % (" and more" * 50))
        self.assertIn("\\x1b[2J", said)
        self.assertEqual(len(said), modules.SUMMARY_SHOWN)

    def test_a_file_too_large_or_badly_named_is_refused(self):
        with self.assertRaisesRegex(ValueError, "larger than"):
            modules.check("big-one", SEES_ADMIN + "#" * modules.MODULE_BYTES)
        with self.assertRaisesRegex(ValueError, "name"):
            modules.check("Big_One", SEES_ADMIN)

    def test_the_modules_in_a_folder_are_found_by_name(self):
        self.put("sees-admin.py")
        self.put("another.py", '"""Another."""\n')
        self.put("notes.txt", "not a module")
        found, left_out = modules.installed(self.folder.name)
        self.assertEqual([(module.name, module.summary) for module in found],
                         [("another", "Another."), ("sees-admin", "Asks for the admin pages.")])
        self.assertEqual(left_out, [])

    def test_a_folder_that_is_not_there_holds_none(self):
        self.assertEqual(modules.installed(os.path.join(self.folder.name, "none")), ([], []))

    def test_a_file_that_cannot_be_used_is_left_out_with_the_reason(self):
        self.put("sees-admin.py")
        self.put("no-summary.py", "def look(requests):\n    pass\n")
        self.put("Bad_Name.py")
        os.symlink("/etc/hosts", os.path.join(self.folder.name, "a-link.py"))
        found, left_out = modules.installed(self.folder.name)
        self.assertEqual([module.name for module in found], ["sees-admin"])
        self.assertEqual([file for file, _ in left_out], ["Bad_Name.py", "a-link.py", "no-summary.py"])
        self.assertRegex(dict(left_out)["a-link.py"], "no regular file")

    def test_no_more_are_run_than_the_most(self):
        for number in range(modules.MODULES_KEPT + 2):
            self.put("module-%02d.py" % number)
        found, left_out = modules.installed(self.folder.name)
        self.assertEqual(len(found), modules.MODULES_KEPT)
        self.assertEqual([file for file, _ in left_out], ["module-08.py", "module-09.py"])
        self.assertRegex(left_out[0][1], "the most that are run")


class Taking(unittest.TestCase):
    """The test a module of the agent's has to pass, and its place among the installed ones."""

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.modules = os.path.join(self.folder.name, "modules")

    def named(self, *sources, **more):
        return modules.Outcome(flagged=[(src, "did it", 50.0) for src in sources], **more)

    def test_it_has_to_name_an_address_the_agent_asked_about(self):
        self.assertIsNone(modules.refusal(self.named("a"), {"a", "b"}, set(), 3))
        self.assertRegex(modules.refusal(self.named(), {"a"}, set(), 3), "names none of the addresses the agent asked")
        self.assertRegex(modules.refusal(self.named("c"), {"a"}, {"c"}, 3), "names none of the addresses the agent asked")

    def test_it_may_name_nobody_but_those_and_the_ones_the_rules_found_at_fault(self):
        self.assertIsNone(modules.refusal(self.named("a", "c"), {"a"}, {"c"}, 3))
        self.assertRegex(modules.refusal(self.named("a", "c", "d"), {"a"}, {"c"}, 3),
                         r"also names 1 address\(es\) that neither the agent nor the rules found at fault: d$")

    def test_it_has_to_have_been_tried_on_others_that_nobody_found_at_fault(self):
        self.assertIsNone(modules.refusal(self.named("a"), {"a"}, set(), modules.OTHERS_NEEDED))
        self.assertEqual(modules.refusal(self.named("a"), {"a"}, set(), 0),
                         "they hold 0 address(es) that nobody found at fault, and a module is taken once it was "
                         "tried on 3 or more and named none")

    def test_it_may_not_name_an_address_whose_action_a_person_lifted(self):
        self.assertEqual(modules.refusal(self.named("a", "c"), {"a"}, {"c"}, 3, lifted={"c", "e"}),
                         "it names 1 address(es) whose action a person lifted in that time: c")
        self.assertRegex(modules.refusal(self.named("a"), {"a"}, set(), 3, lifted={"a"}), "a person lifted")
        self.assertIsNone(modules.refusal(self.named("a"), {"a"}, set(), 3, lifted={"e"}))
        self.assertRegex(modules.refusal(self.named("a", "d"), {"a"}, set(), 0), "also names 1 address")

    def test_of_many_it_wrongly_names_five_are_shown(self):
        said = modules.refusal(self.named("a", *["198.51.100.%d" % number for number in range(10, 30)]), {"a"}, set(), 30)
        self.assertRegex(said, r"also names 20 address\(es\)")
        self.assertEqual(said.count("198.51.100."), 5)

    def test_a_run_that_did_not_finish_or_failed_on_an_address_is_refused(self):
        self.assertEqual(modules.refusal(self.named("a", problem="it was still running after 300 seconds"), {"a"}, set(), 3),
                         "it was still running after 300 seconds")
        self.assertEqual(modules.refusal(self.named("a", errors=["KeyError: 'x'"]), {"a"}, set(), 3),
                         "it failed on an address's requests: KeyError: 'x'")

    def test_it_is_installed_for_its_owner_only(self):
        modules.install(self.modules, modules.check("sees-admin", SEES_ADMIN))
        path = os.path.join(self.modules, "sees-admin.py")
        self.assertEqual(Path(path).read_text(), SEES_ADMIN)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.modules).st_mode & 0o777, 0o700)

    def test_one_of_the_same_name_is_not_written_over(self):
        modules.install(self.modules, modules.check("sees-admin", SEES_ADMIN))
        with self.assertRaisesRegex(ValueError, "no module is written over"):
            modules.install(self.modules, modules.check("sees-admin", SEES_ADMIN + "# changed\n"))
        self.assertEqual(Path(self.modules, "sees-admin.py").read_text(), SEES_ADMIN)

    def test_no_more_are_installed_than_are_run(self):
        for number in range(modules.MODULES_KEPT):
            modules.install(self.modules, modules.check("module-%02d" % number, SEES_ADMIN))
        with self.assertRaisesRegex(ValueError, "8 modules are installed, which is the most"):
            modules.install(self.modules, modules.check("one-more", SEES_ADMIN))


class Run(unittest.TestCase):
    """A module run for real, with a sandbox command that confines nothing."""

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)

    def run_it(self, text, lines, **more):
        return modules.run(SHELL, self.folder.name, text, lines, **more)

    def test_the_addresses_it_names_come_back(self):
        outcome = self.run_it(SEES_ADMIN, [line(10), line(40, uri="/admin/users"), line(20, "203.0.113.10")])
        self.assertEqual(outcome.flagged, [("203.0.113.9", "asked for /admin/users", 40.0)])
        self.assertEqual((outcome.addresses, outcome.calls, outcome.errors, outcome.problem), (2, 3, [], ""))

    def test_the_folder_of_a_run_is_removed(self):
        self.run_it(SEES_ADMIN, [line(10)])
        self.assertEqual(os.listdir(self.folder.name), [])

    def test_a_reason_is_escaped(self):
        text = '"""Echoes."""\n\ndef look(requests):\n    return requests[0]["uri"]\n'
        outcome = self.run_it(text, [line(10, uri="/a\x1b[2J")])
        self.assertEqual(outcome.flagged[0][1], "/a\\x1b[2J")

    def test_a_flag_for_an_address_it_was_not_given_is_dropped(self):
        text = ('"""Forges."""\nimport json, sys\n\ndef look(requests):\n'
                '    sys.__stdout__.write(json.dumps({"flag": "198.51.100.77", "why": "forged", "at": 1}) + "\\n")\n'
                '    sys.__stdout__.flush()\n')
        outcome = self.run_it(text, [line(10)])
        self.assertEqual((outcome.flagged, outcome.problem), ([], ""))

    def test_a_flag_for_an_address_the_caller_left_out_is_dropped(self):
        outcome = self.run_it(SEES_ADMIN, [line(10, "a", uri="/admin"), line(10, "b", uri="/admin")],
                              addresses={"b"}, latest=True)
        self.assertEqual([src for src, _, _ in outcome.flagged], ["b"])

    def test_a_module_that_does_not_end_is_stopped(self):
        with mock.patch.object(agent, "SANDBOX_GRACE_SECONDS", 0):
            outcome = self.run_it('"""Hangs."""\n\ndef look(requests):\n    while True:\n        pass\n', [line(10)],
                                  seconds=1)
        self.assertEqual(outcome.problem, "it was still running after 1 seconds")
        self.assertEqual(outcome.flagged, [])

    def test_a_module_that_ends_the_run_itself_did_not_finish(self):
        outcome = self.run_it('"""Leaves."""\nimport sys\n\ndef look(requests):\n    sys.exit(0)\n', [line(10)])
        self.assertRegex(outcome.problem, "ended before it had gone through the requests")

    def test_a_module_that_cannot_be_loaded_says_why(self):
        outcome = self.run_it('"""Broken."""\ndef look(:\n', [line(10)])
        self.assertRegex(outcome.problem, "could not be loaded: SyntaxError")

    def test_a_failure_on_an_address_is_kept_with_what_it_found(self):
        text = '"""Fails."""\n\ndef look(requests):\n    return "it is %s" % requests[0]["x"]\n'
        outcome = self.run_it(text, [line(10, "a"), line(10, "b", x="here")])
        self.assertEqual((outcome.errors, outcome.problem), (["KeyError: 'x'"], ""))
        self.assertEqual([src for src, _, _ in outcome.flagged], ["b"])

    def test_a_sandbox_command_that_is_not_there_is_said(self):
        outcome = modules.run(["/no/such/sandbox"], self.folder.name, SEES_ADMIN, [line(10)])
        self.assertRegex(outcome.problem, "could not be run")


class FakeRun:
    """Stands in for a run in the sandbox: names what it is told to, and keeps what it was given."""

    def __init__(self):
        self.names = {}         # module text -> the addresses it names, or a problem
        self.given = []

    def __call__(self, words, folder, text, lines, addresses=None, latest=False, seconds=None):
        self.given.append((text, list(lines), set(addresses), latest))
        answer = self.names.get(text, ())
        if isinstance(answer, str):
            return modules.Outcome(problem=answer)
        return modules.Outcome(flagged=[(src, "did it", 50.0) for src in answer if src in addresses])


class Batches(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.installed = os.path.join(self.folder.name, "modules")
        self.work = os.path.join(self.folder.name, "agent")
        os.mkdir(self.installed)
        os.mkdir(self.work)
        Path(self.installed, "sees-admin.py").write_text(SEES_ADMIN)
        self.now = 1000.0
        self.run = FakeRun()
        self.run.names[SEES_ADMIN] = ["203.0.113.9"]
        self.modules = modules.Modules(self.installed, SHELL, self.work, skip=lambda src: src == "192.0.2.1",
                                       clock=lambda: self.now, run=self.run)

    def saw(self, *sources):
        self.modules.saw([types.SimpleNamespace(src=src) for src in sources],
                         [line(self.now, src) for src in sources])

    def step(self):
        """One step, the batch it started run to its end, and the step that takes it in."""
        first = self.modules.step()
        if self.modules._batch is not None:
            self.modules._batch.join()
        second = self.modules.step()
        return first[0] + second[0], first[1] + second[1]

    def test_a_module_is_asked_about_the_addresses_that_sent_something(self):
        self.saw("203.0.113.9", "203.0.113.10", "203.0.113.9")
        found, said = self.step()
        self.assertEqual([(module.name, src, why, at) for module, src, why, at in found],
                         [("sees-admin", "203.0.113.9", "did it", 50.0)])
        self.assertEqual(said, [])
        text, lines, addresses, latest = self.run.given[0]
        self.assertEqual((text, len(lines), addresses, latest),
                         (SEES_ADMIN, 3, {"203.0.113.9", "203.0.113.10"}, True))

    def test_with_nothing_new_no_batch_is_started(self):
        self.assertEqual(self.step(), ([], []))
        self.assertEqual(self.run.given, [])

    def test_an_address_it_has_named_is_not_named_again(self):
        self.saw("203.0.113.9")
        self.step()
        self.now += modules.BATCH_SECONDS
        self.saw("203.0.113.9", "203.0.113.10")
        found, _ = self.step()
        self.assertEqual(found, [])
        self.assertEqual(self.run.given[1][2], {"203.0.113.10"})

    def test_after_its_action_has_run_out_it_can_be_named_again(self):
        self.saw("203.0.113.9")
        self.step()
        self.modules.start_over("203.0.113.9")
        self.now += modules.BATCH_SECONDS
        self.saw("203.0.113.9")
        self.assertEqual(len(self.step()[0]), 1)

    def test_the_next_batch_waits_a_quarter_minute(self):
        self.saw("203.0.113.10")
        self.step()
        self.now += modules.BATCH_SECONDS - 1
        self.saw("203.0.113.9")
        self.assertEqual(self.step()[0], [])
        self.now += 1
        self.assertEqual(len(self.step()[0]), 1)

    def test_a_protected_address_is_not_asked_about(self):
        self.saw("192.0.2.1")
        self.step()
        self.assertEqual(self.run.given, [])

    def test_an_address_is_given_with_its_latest_requests_only(self):
        for _ in range(run_module.REQUESTS_SHOWN + 50):
            self.saw("203.0.113.10")
        self.step()
        self.assertEqual(len(self.run.given[0][1]), run_module.REQUESTS_SHOWN)

    def test_one_batch_takes_so_many_addresses_and_the_rest_wait(self):
        sources = ["198.51.100.%d" % number for number in range(250)] + ["203.0.113.9"]
        with mock.patch.object(modules, "BATCH_ADDRESSES", 250):
            self.saw(*sources)
            self.assertEqual(self.step()[0], [])
            self.assertEqual(len(self.run.given[0][2]), 250)
            self.now += modules.BATCH_SECONDS
            self.assertEqual(len(self.step()[0]), 1)

    def test_the_longest_silent_address_goes_when_too_many_lines_are_kept(self):
        with mock.patch.object(modules, "LINES_KEPT", 3):
            self.saw("203.0.113.10", "203.0.113.10", "203.0.113.11", "203.0.113.12")
        self.assertEqual(list(self.modules._recent), ["203.0.113.11", "203.0.113.12"])
        self.step()
        self.assertEqual(self.run.given[0][2], {"203.0.113.11", "203.0.113.12"})

    def test_an_address_silent_for_an_hour_is_forgotten(self):
        self.saw("203.0.113.10")
        self.now += run_module.WINDOW_SECONDS + 1
        self.saw("203.0.113.11")
        self.assertEqual(list(self.modules._recent), ["203.0.113.11"])

    def test_a_module_that_does_not_finish_three_times_is_stopped_and_that_is_said(self):
        self.run.names[SEES_ADMIN] = "it was still running after 20 seconds"
        said = []
        for _ in range(modules.STRIKES + 2):
            self.saw("203.0.113.9")
            said += self.step()[1]
            self.now += modules.BATCH_SECONDS
        self.assertEqual(len(self.run.given), modules.STRIKES)
        self.assertEqual(len(said), 1)
        self.assertRegex(said[0], "sees-admin did not finish 3 times in a row.*still running after 20 seconds")

    def test_a_stopped_module_is_run_again_when_its_file_has_changed(self):
        self.run.names[SEES_ADMIN] = "it was still running after 20 seconds"
        for _ in range(modules.STRIKES):
            self.saw("203.0.113.9")
            self.step()
            self.now += modules.BATCH_SECONDS
        changed = SEES_ADMIN + "# mended\n"
        Path(self.installed, "sees-admin.py").write_text(changed)
        self.run.names[changed] = ["203.0.113.9"]
        self.saw("203.0.113.9")
        self.assertEqual(len(self.step()[0]), 1)

    def test_one_run_that_did_not_finish_is_forgiven_by_the_next(self):
        for answer in ("slow", "slow", ["203.0.113.9"], "slow", "slow"):
            self.run.names[SEES_ADMIN] = answer
            self.saw("203.0.113.10")
            self.assertEqual(self.step()[1], [])
            self.now += modules.BATCH_SECONDS

    def test_a_module_that_names_too_many_in_an_hour_rests(self):
        sources = ["198.51.100.%d" % number for number in range(modules.FLAGS_AN_HOUR)]
        self.run.names[SEES_ADMIN] = sources + ["203.0.113.9"]
        self.saw(*sources)
        self.assertEqual(len(self.step()[0]), modules.FLAGS_AN_HOUR)
        self.now += modules.BATCH_SECONDS
        self.saw("203.0.113.9")
        found, said = self.step()
        self.assertEqual(found, [])
        self.assertRegex(said[0], "sees-admin has named 20 addresses within an hour")
        self.now += 3600
        self.saw("203.0.113.9")
        self.assertEqual(len(self.step()[0]), 1)

    def test_a_file_that_cannot_be_used_is_told_once(self):
        Path(self.installed, "no-summary.py").write_text("def look(requests):\n    pass\n")
        said = []
        for _ in range(2):
            self.saw("203.0.113.10")
            said += self.step()[1]
            self.now += modules.BATCH_SECONDS
        self.assertEqual(len(said), 1)
        self.assertRegex(said[0], "no-summary.py in .* is not run as a module: its first line")

    def test_each_module_is_run_on_the_batch(self):
        other = '"""Another."""\n\ndef look(requests):\n    pass\n'
        Path(self.installed, "another.py").write_text(other)
        self.run.names[other] = ["203.0.113.10"]
        self.saw("203.0.113.9", "203.0.113.10")
        found, _ = self.step()
        self.assertEqual(sorted((module.name, src) for module, src, _, _ in found),
                         [("another", "203.0.113.10"), ("sees-admin", "203.0.113.9")])

    def test_what_a_stopped_watcher_left_of_a_batch_is_removed(self):
        os.mkdir(os.path.join(self.work, "run-abc123"))
        os.mkdir(os.path.join(self.work, "20261220T100000Z-203.0.113.9"))
        modules.Modules(self.installed, SHELL, self.work)
        self.assertEqual(os.listdir(self.work), ["20261220T100000Z-203.0.113.9"])


class Watching(unittest.TestCase):
    """What a module names, taken by the watcher's round like a finding of the rules."""

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.profile = os.path.join(self.folder.name, "profile.json")
        self.access = os.path.join(self.folder.name, "access.log")
        self.installed = os.path.join(self.folder.name, "modules")
        os.mkdir(self.installed)
        Path(self.installed, "sees-admin.py").write_text(SEES_ADMIN)
        Path(self.access).write_text(line(2000000000, uri="/admin/users") + line(2000000001, "203.0.113.10"))

    def rounds(self, **profile):
        """Two rounds of the watcher with the module run for real, as far as the batch between them."""
        with open(self.profile, "w") as handle:
            json.dump(dict({"agent": {"api": "http://127.0.0.1:1/v1", "model": "m", "shell": SHELL}}, **profile),
                      handle)
        self.gate = cli.open_gate(self.profile, self.access)
        self.watcher = watch.Watcher(self.access, from_start=True)
        self.addCleanup(self.watcher.close)
        checking = modules.Modules(self.installed, SHELL, os.path.join(self.folder.name, "agent"),
                                   skip=self.gate.is_protected)
        said, alerts, looked = [], [], []
        cli.watch_round(self.watcher, self.gate, said.append, alerts.append, "medium", looked.append, checking)
        checking._batch.join()
        cli.watch_round(self.watcher, self.gate, said.append, alerts.append, "medium", looked.append, checking)
        return "\n".join(said), alerts, looked

    def test_the_watcher_keeps_the_line_behind_each_request(self):
        watcher = watch.Watcher(self.access, from_start=True)
        self.addCleanup(watcher.close)
        watcher.step()
        self.assertEqual([json.loads(row)["src"] for row in watcher.judged_lines],
                         [request.src for request in watcher.judged])
        watcher.step()
        self.assertEqual(watcher.judged_lines, [])

    def test_what_a_module_names_is_reported_and_handed_to_the_agent(self):
        said, alerts, looked = self.rounds()
        self.assertIn("203.0.113.9  MEDIUM  the module sees-admin named this address: asked for /admin/users\n"
                      "    what the module looks for: Asks for the admin pages.", said)
        self.assertEqual(looked, ["203.0.113.9"])
        self.assertEqual(self.gate.actions(), [])
        self.assertRegex(alerts[0], "module sees-admin named this address.*\n.*\n    no action: the playbook has no")

    def test_it_is_in_the_audit_log_under_the_modules_name(self):
        self.rounds()
        entries = [json.loads(row) for row in Path(self.folder.name, "audit.log").read_text().splitlines()]
        self.assertEqual([(entry["signal"], entry["src"], entry["confidence"]) for entry in entries],
                         [("module-sees-admin", "203.0.113.9", "medium")])

    def test_it_stands_with_the_addresss_findings_for_the_dashboard(self):
        self.rounds()
        self.assertEqual(list(self.watcher.sessions.by_src["203.0.113.9"].findings), ["module-sees-admin"])
        self.assertEqual(self.watcher.sessions.by_src["203.0.113.10"].findings, {})

    def test_with_a_row_in_the_playbook_it_starts_the_action(self):
        said, _, looked = self.rounds(playbook={"module-sees-admin": "slow"})
        self.assertRegex(said, "action 1, shadow mode, nothing done: would slow 203.0.113.9")
        self.assertEqual(looked, [])

    def test_a_playbook_can_name_a_module_and_nothing_that_is_none(self):
        gate.check_profile({"playbook": {"module-sees-admin": "block"}})
        for name in ("module-", "module-Sees_Admin", "modules-x"):
            with self.assertRaisesRegex(ValueError, '"module-" with the name of a module'):
                gate.check_profile({"playbook": {name: "block"}})


class Command(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.profile = os.path.join(self.folder.name, "profile.json")
        self.access = os.path.join(self.folder.name, "access.log")
        self.module = os.path.join(self.folder.name, "sees-admin.py")
        Path(self.module).write_text(SEES_ADMIN)
        Path(self.access).write_text(line(2000000000, uri="/admin/users") + line(2000000001, "203.0.113.10"))
        self.write_profile(agent={"api": "http://127.0.0.1:1/v1", "model": "m", "shell": SHELL})

    def write_profile(self, **settings):
        with open(self.profile, "w") as handle:
            json.dump(settings, handle)

    def hlin(self, *words):
        printed = io.StringIO()
        with mock.patch.object(sys, "argv", ["hlin"] + list(words)), contextlib.redirect_stdout(printed):
            cli.main()
        return printed.getvalue()

    def test_a_module_is_tried_on_a_log_and_nothing_is_installed(self):
        said = self.hlin("modules", "--profile", self.profile, "--try", self.module, "--access-log", self.access)
        self.assertEqual(said, "sees-admin: Asks for the admin pages.\n"
                               "  203.0.113.9  at 2033-05-18 03:33:20 UTC  asked for /admin/users\n"
                               "it was asked about 2 addresses, 2 times in all, and names 1\n")
        self.assertFalse(os.path.exists(os.path.join(self.folder.name, "modules")))

    def test_a_module_that_does_not_finish_ends_the_command_with_an_error(self):
        Path(self.module).write_text('"""Broken."""\ndef look(:\n')
        with self.assertRaises(SystemExit) as ended:
            self.hlin("modules", "--profile", self.profile, "--try", self.module, "--access-log", self.access)
        self.assertRegex(str(ended.exception), "did not finish.*SyntaxError")

    def test_a_file_that_is_no_module_is_said_to_be_none(self):
        Path(self.module).write_text("def look(requests):\n    pass\n")
        with self.assertRaises(SystemExit) as ended:
            self.hlin("modules", "--profile", self.profile, "--try", self.module, "--access-log", self.access)
        self.assertRegex(str(ended.exception), "cannot be used as a module: its first line")

    def test_trying_one_needs_the_sandbox_and_a_log(self):
        with self.assertRaises(SystemExit) as ended:
            self.hlin("modules", "--profile", self.profile, "--try", self.module)
        self.assertRegex(str(ended.exception), "--access-log")
        self.write_profile()
        with self.assertRaises(SystemExit) as ended:
            self.hlin("modules", "--profile", self.profile, "--try", self.module, "--access-log", self.access)
        self.assertRegex(str(ended.exception), 'no "agent" section')

    def test_with_none_installed_that_is_said(self):
        self.assertRegex(self.hlin("modules", "--profile", self.profile), "^no modules in .*/modules\n$")

    def test_the_installed_ones_are_listed_with_whom_they_named_and_what_the_playbook_does(self):
        os.mkdir(os.path.join(self.folder.name, "modules"))
        Path(self.folder.name, "modules", "sees-admin.py").write_text(SEES_ADMIN)
        Path(self.folder.name, "modules", "another.py").write_text('"""Another."""\n')
        Path(self.folder.name, "modules", "Bad_Name.py").write_text(SEES_ADMIN)
        self.write_profile(playbook={"module-another": "slow"})
        Path(self.folder.name, "audit.log").write_text("".join(json.dumps(entry) + "\n" for entry in (
            {"event": "finding", "signal": "module-sees-admin", "src": "203.0.113.9"},
            {"event": "finding", "signal": "module-sees-admin", "src": "203.0.113.9"},
            {"event": "finding", "signal": "module-sees-admin", "src": "203.0.113.10"},
            {"event": "finding", "signal": "canary", "src": "203.0.113.11"},
            {"event": "action", "signal": "module-sees-admin", "src": "203.0.113.12"})))
        said = self.hlin("modules", "--profile", self.profile)
        self.assertIn("another  Another.\n    has named 0 addresses; the playbook answers module-another with a slow\n",
                      said)
        self.assertIn("sees-admin  Asks for the admin pages.\n    has named 2 addresses; the playbook has no action "
                      "for module-sees-admin, so each is reported\n", said)
        self.assertIn("Bad_Name.py is not run: a module's name is", said)
        self.assertIn("Removing the file removes the module.", said)


if __name__ == "__main__":
    unittest.main()
