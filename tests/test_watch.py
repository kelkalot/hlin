"""Watching logs that are still being written, using lines recorded in the test range."""
import os
import tempfile
import unittest
from pathlib import Path

from hlin import watch

DATA = Path(__file__).parent / "data"
ATTACKER = "198.51.100.5"


class Watching(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.access = os.path.join(self.folder.name, "access.log")
        self.ssl = os.path.join(self.folder.name, "ssl.log")
        self.now = 1000.0
        self.access_lines = (DATA / "access.sample.log").read_text().splitlines(True)
        self.ssl_lines = (DATA / "ssl.sample.log").read_text().splitlines(True)
        # The recon script's five requests are the first five lines of the sample.
        self.recon = self.access_lines[:5]

    def watcher(self, with_ssl=True):
        watcher = watch.Watcher(self.access, self.ssl if with_ssl else None, from_start=True, clock=lambda: self.now)
        self.addCleanup(watcher.close)
        return watcher

    def append(self, path, lines):
        with open(path, "a") as handle:
            handle.writelines(lines)

    def signals(self, found):
        return sorted(finding.signal for _, finding in found)

    def test_a_finding_is_reported_once_when_it_first_appears(self):
        watcher = self.watcher(with_ssl=False)
        self.append(self.access, self.recon[:2])
        self.assertEqual(self.signals(watcher.step()), ["artex-user-agent"])
        self.append(self.access, self.recon[2:])
        self.assertEqual(watcher.step(), [])
        self.assertEqual(watcher.sessions.by_src[ATTACKER].findings["artex-user-agent"].count, 5)

    def test_a_request_waits_for_its_handshake(self):
        watcher = self.watcher()
        self.append(self.access, self.recon)
        self.assertEqual(watcher.step(), [])
        self.now += 1
        self.append(self.ssl, self.ssl_lines)
        self.assertEqual(self.signals(watcher.step()), ["artex-user-agent", "tls-name-mismatch"])

    def test_a_request_is_judged_without_a_handshake_after_the_hold(self):
        watcher = self.watcher()
        self.append(self.access, self.recon)
        self.assertEqual(watcher.step(), [])
        self.now += watch.HOLD_SECONDS + 0.1
        self.assertEqual(self.signals(watcher.step()), ["artex-user-agent"])

    def test_plain_http_does_not_wait(self):
        line = ('{"ts":5.0,"src":"198.51.100.5","sport":1,"method":"GET","proto":"HTTP/1.1","host":"h","uri":"/",'
                '"status":200,"bytes_in":1,"bytes_out":1,"rt":0.0,"ua":"Mozilla/5.0 (spa-api-recon)","tls":""}\n')
        watcher = self.watcher()
        self.append(self.access, [line])
        self.assertEqual(self.signals(watcher.step()), ["artex-user-agent"])

    def test_an_address_with_no_finding_is_forgotten_after_an_hour_and_one_with_a_finding_is_kept(self):
        watcher = self.watcher(with_ssl=False)
        self.append(self.access, self.access_lines)
        watcher.step()
        flagged = sorted(src for src, session in watcher.sessions.by_src.items() if session.findings)
        self.assertEqual(flagged, [ATTACKER])
        self.assertEqual(len(watcher.sessions.by_src), 3)
        newest = max(session.last for session in watcher.sessions.by_src.values())
        self.now = newest + watch.FORGET_UNFLAGGED_AFTER_SECONDS + 10
        watcher.step()
        self.assertEqual(list(watcher.sessions.by_src), [ATTACKER])

    def test_silent_sessions_are_forgotten(self):
        watcher = self.watcher(with_ssl=False)
        self.append(self.access, self.access_lines)
        watcher.step()
        self.assertEqual(len(watcher.sessions.by_src), 3)
        newest = max(session.last for session in watcher.sessions.by_src.values())
        self.now = newest + watch.FORGET_AFTER_SECONDS + 10
        watcher.step()
        self.assertEqual(watcher.sessions.by_src, {})


if __name__ == "__main__":
    unittest.main()
