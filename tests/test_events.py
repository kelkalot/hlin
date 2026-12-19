"""The log readers, tried on lines recorded in the test range."""
import unittest
from pathlib import Path

from hlin import events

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

    def test_what_the_browser_says_about_the_request_is_read(self):
        line = ('{"ts":100.5,"src":"203.0.113.40","sport":"5","method":"GET","host":"h","uri":"/a","status":"200",'
                '"bytes_in":1,"bytes_out":2,"rt":0.25,"ua":"x","fetch_site":"cross-site","fetch_dest":"image",'
                '"referer":"https://forum.example/"}')
        request = events.parse_request(line)
        self.assertEqual((request.fetch_site, request.fetch_dest, request.referer),
                         ("cross-site", "image", "https://forum.example/"))

    def test_the_ciphers_the_client_offered_are_read_and_an_older_line_has_none(self):
        line = ('{"ts":1.0,"src":"198.51.100.5","sport":"4000","method":"GET","host":"h","uri":"/","status":"200",'
                '"bytes_in":1,"bytes_out":1,"rt":0.0,"ua":"curl/8.5.0","tls":"TLSv1.3"%s}')
        self.assertEqual(events.parse_request(line % ',"ciphers":"TLS_AES_256_GCM_SHA384:AES128-SHA"').ciphers,
                         "TLS_AES_256_GCM_SHA384:AES128-SHA")
        self.assertEqual(events.parse_request(line % "").ciphers, "")

    def test_lines_from_before_those_fields_still_read(self):
        self.assertEqual({(r.fetch_site, r.fetch_dest, r.referer) for r in self.requests}, {("", "", "")})

    def test_lines_from_before_the_proto_field_still_read(self):
        old = [r for r in self.requests if r.user_agent == "Mozilla/5.0 (spa-api-recon)"]
        self.assertEqual(len(old), 5)
        self.assertEqual({r.proto for r in old}, {""})

    def test_unusable_lines_are_counted_and_left_out(self):
        skipped = events.Skipped()
        lines = ['{"ts":1.0,"src":"198.51.100.5"', "not json", '{"ts":"x"}', "", "[]"]
        self.assertEqual(list(events.read(lines, events.parse_request, skipped)), [])
        self.assertEqual(skipped.count, 4)
        self.assertEqual(skipped.latest, "[]")

    # Two lines written by nginx 1.27.4 with the format in conf/http.conf, behind
    # "set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For;".
    FORWARDED = ('{"ts":1797634350.796,"src":"203.0.113.9","sport":"","method":"GET","proto":"HTTP/1.1",'
                 '"host":"127.0.0.1","uri":"/api/a","status":"200","bytes_in":143,"bytes_out":3,"rt":0.000,'
                 '"ua":"Mozilla/5.0 (spa-api-recon)","tls":"","cipher":"","conn":1,"conn_reqs":1}')
    DIRECT = ('{"ts":1797634350.797,"src":"127.0.0.1","sport":"42814","method":"GET","proto":"HTTP/1.1",'
              '"host":"127.0.0.1","uri":"/c","status":"200","bytes_in":86,"bytes_out":3,"rt":0.000,'
              '"ua":"Wget","tls":"","cipher":"","conn":3,"conn_reqs":1}')

    def test_a_visitor_behind_a_load_balancer_has_an_address_and_no_port(self):
        request = events.parse_request(self.FORWARDED)
        self.assertEqual((request.src, request.sport, request.status), ("203.0.113.9", None, 200))

    def test_a_visitor_who_connects_directly_has_both(self):
        request = events.parse_request(self.DIRECT)
        self.assertEqual((request.src, request.sport, request.status), ("127.0.0.1", 42814, 200))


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


class Connections(unittest.TestCase):
    LINE = ('{"ts":1797628123.145309,"uid":"C2z52A47DpftKPolK9","id.orig_h":"198.51.100.20","id.orig_p":37230,'
            '"id.resp_h":"198.51.100.5","id.resp_p":2375,"proto":"tcp","duration":0.00002,"orig_bytes":0,'
            '"resp_bytes":0,"conn_state":"REJ","history":"Sr","orig_pkts":1,"resp_pkts":1}')

    def test_a_line_of_zeeks_conn_log_is_read(self):
        # A line the range's sensor wrote, shortened.
        self.assertEqual(events.parse_connection(self.LINE), events.Connection(
            start=1797628123.145309, src="198.51.100.20", dst="198.51.100.5", dport=2375, proto="tcp", state="REJ"))

    def test_a_line_that_is_not_a_connection_is_left_out(self):
        for line in ("", "#fields ts uid", '{"ts":1.0}', '{"ts":"x","id.orig_h":"a","id.resp_h":"b","id.resp_p":1,'
                     '"proto":"tcp"}', "[1, 2]"):
            self.assertIsNone(events.parse_connection(line), line)


if __name__ == "__main__":
    unittest.main()
