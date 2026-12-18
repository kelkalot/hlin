"""The log readers, tried on lines recorded in the test range."""
import unittest
from pathlib import Path

from anti_artex import events

DATA = Path(__file__).parent / "data"


class AccessLog(unittest.TestCase):
    def setUp(self):
        self.skipped = events.Skipped()
        lines = (DATA / "access.sample.log").read_text().splitlines()
        self.requests = list(events.read(lines, events.parse_request, self.skipped))

    def test_reads_every_line(self):
        self.assertEqual(len(self.requests), 15)
        self.assertEqual(self.skipped.count, 0)

    def test_splits_path_and_query(self):
        search = [r for r in self.requests if r.path == "/rest/products/search"]
        self.assertTrue(search)
        self.assertEqual(search[0].query, "q=")

    def test_start_is_the_log_time_less_the_time_taken(self):
        line = '{"ts":100.5,"src":"198.51.100.5","sport":1,"method":"GET","host":"h","uri":"/","status":200,"bytes_in":1,"bytes_out":2,"rt":0.25,"ua":"x"}'
        self.assertAlmostEqual(events.parse_request(line).start, 100.25)

    def test_lines_from_before_the_proto_field_still_read(self):
        old = [r for r in self.requests if r.user_agent == "Mozilla/5.0 (spa-api-recon)"]
        self.assertEqual(len(old), 5)
        self.assertEqual({r.proto for r in old}, {""})

    def test_unusable_lines_are_counted_and_left_out(self):
        skipped = events.Skipped()
        lines = ['{"ts":1.0,"src":"198.51.100.5"', "not json", '{"ts":"x"}', "", "[]"]
        self.assertEqual(list(events.read(lines, events.parse_request, skipped)), [])
        self.assertEqual(skipped.count, 4)


class SslLog(unittest.TestCase):
    def setUp(self):
        lines = (DATA / "ssl.sample.log").read_text().splitlines()
        self.handshakes = list(events.read(lines, events.parse_handshake))

    def test_reads_every_line(self):
        self.assertEqual(len(self.handshakes), 10)

    def test_every_sample_request_has_its_handshake(self):
        requests = events.read((DATA / "access.sample.log").read_text().splitlines(), events.parse_request)
        seen = {(h.src, h.sport) for h in self.handshakes}
        self.assertTrue(all((r.src, r.sport) in seen for r in requests))

    def test_a_browser_and_artex_differ(self):
        by_src = {}
        for h in self.handshakes:
            by_src.setdefault(h.src, set()).add(h.ja4)
        self.assertEqual(by_src["198.51.100.128"], {"t13d1517h2_8daaf6152771_cb7bf5808d99"})
        self.assertNotIn("t13d1517h2_8daaf6152771_cb7bf5808d99", by_src["198.51.100.5"])

    def test_a_handshake_without_a_fingerprint_is_left_out(self):
        line = '{"ts":1.0,"id.orig_h":"198.51.100.5","id.orig_p":1,"ja4":""}'
        self.assertIsNone(events.parse_handshake(line))


if __name__ == "__main__":
    unittest.main()
