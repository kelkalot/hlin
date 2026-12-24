"""The log readers, tried on lines recorded in the test range."""
import calendar
import json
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

    def test_a_request_is_numbered_on_its_connection_where_the_log_counts(self):
        self.assertEqual(events.parse_request(self.DIRECT).nth, 1)
        self.assertEqual(events.parse_request(self.DIRECT.replace('"conn_reqs":1', '"conn_reqs":7')).nth, 7)
        self.assertEqual(events.parse_request(self.DIRECT.replace(',"conn":3,"conn_reqs":1', "")).nth, 0)
        self.assertEqual(events.parse_combined(NGINX).nth, 0)


NGINX = ('203.0.113.7 - - [19/Dec/2026:16:26:23 +0000] "GET /rest/products/search?q=apple HTTP/1.1" 200 512 '
         '"https://shop.example/" "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"')


class CombinedFormat(unittest.TestCase):
    def test_a_line_that_nginx_writes_by_default_is_read(self):
        request = events.parse_combined(NGINX)
        self.assertEqual(request.src, "203.0.113.7")
        self.assertEqual(request.start, calendar.timegm((2026, 12, 19, 16, 26, 23)))
        self.assertEqual((request.method, request.path, request.query), ("GET", "/rest/products/search", "q=apple"))
        self.assertEqual((request.status, request.bytes_out, request.proto), (200, 512, "HTTP/1.1"))
        self.assertEqual(request.referer, "https://shop.example/")
        self.assertTrue(request.user_agent.endswith("Firefox/140.0"))

    def test_what_the_format_does_not_say_is_left_empty(self):
        request = events.parse_combined(NGINX)
        self.assertIsNone(request.sport)
        self.assertEqual((request.tls, request.host, request.ciphers, request.seconds), ("", "", "", 0.0))
        # Without this an empty Sec-Fetch-Site would be read as a tool's.
        self.assertFalse(request.fetch_logged)

    def test_the_time_is_read_with_its_zone(self):
        there = events.parse_combined(NGINX.replace("16:26:23 +0000", "19:56:23 +0330"))
        behind = events.parse_combined(NGINX.replace("16:26:23 +0000", "09:26:23 -0700"))
        self.assertEqual(there.start, events.parse_combined(NGINX).start)
        self.assertEqual(behind.start, events.parse_combined(NGINX).start)

    def test_a_line_that_apache_writes_is_read(self):
        # Apache writes a dash for a reply without a body, and for a header that was not sent.
        request = events.parse_combined('2001:db8::9 - frank [10/Oct/2026:13:55:36 -0700] "HEAD /a HTTP/1.0" 304 - "-" "-"')
        self.assertEqual((request.src, request.method, request.status), ("2001:db8::/64", "HEAD", 304))
        self.assertEqual((request.bytes_out, request.referer, request.user_agent), (0, "", ""))

    def test_a_quote_inside_a_field_does_not_end_it(self):
        apache = NGINX.replace("Mozilla/5.0 (X11", 'Mozilla \\"five\\" (X11')
        nginx = NGINX.replace("Mozilla/5.0 (X11", "Mozilla \\x22five\\x22 (X11")
        self.assertTrue(events.parse_combined(apache).user_agent.endswith("Firefox/140.0"))
        self.assertTrue(events.parse_combined(nginx).user_agent.endswith("Firefox/140.0"))

    def test_what_a_site_has_added_after_the_user_agent_is_left_unread(self):
        self.assertEqual(events.parse_combined(NGINX + ' "-" 0.004'), events.parse_combined(NGINX))

    def test_a_line_without_a_request_in_it_is_left_out_and_counted(self):
        skipped = events.Skipped()
        lines = ['203.0.113.7 - - [19/Dec/2026:16:26:23 +0000] "-" 400 0 "-" "-"',
                 '203.0.113.7 - - [19/Dec/2026:16:26:23 +0000] "\\x16\\x03\\x01\\x02" 400 166 "-" "-"',
                 '203.0.113.7 - - [19/Dek/2026:16:26:23 +0000] "GET / HTTP/1.1" 200 5 "-" "-"',
                 "2026/12/19 16:26:23 [error] 7#7: *1 open() failed"]
        self.assertEqual(list(events.read(lines, events.parse_logged, skipped)), [])
        self.assertEqual(skipped.count, 4)

    def test_one_log_can_hold_both_formats(self):
        own = (DATA / "access.sample.log").read_text().splitlines()[0]
        both = list(events.read([own, NGINX], events.parse_logged))
        self.assertEqual([r.fetch_logged for r in both], [events.parse_request(own).fetch_logged, False])
        self.assertEqual(both[1].src, "203.0.113.7")

    def test_the_reader_for_hlins_own_log_takes_no_other(self):
        # The watcher acts on what it reads, and may only act on a log that
        # says how a request came about.
        self.assertIsNone(events.parse_request(NGINX))


class CaddyFormat(unittest.TestCase):
    def setUp(self):
        # Caddy v2.10.2 wrote these on 2026-12-24 for local HTTP and HTTPS requests.
        # Only remote_ip and client_ip were changed to documentation addresses.
        self.ipv4, self.ipv6, self.tls = (DATA / "caddy.sample.log").read_text().splitlines()

    def test_caddy_reads_a_request_when_it_arrived(self):
        request = events.parse_caddy(self.ipv4)
        self.assertAlmostEqual(request.start, 1798127123.4146369 - 1.4788e-05)
        self.assertEqual(request.seconds, 1.4788e-05)
        self.assertEqual((request.src, request.sport), ("203.0.113.7", 50624))
        self.assertEqual((request.method, request.host, request.path, request.query),
                         ("GET", "shop.example", "/products", "q=tea%20cup"))
        self.assertEqual((request.status, request.bytes_in, request.bytes_out, request.proto),
                         (201, 0, 7, "HTTP/1.1"))
        self.assertEqual((request.fetch_site, request.fetch_dest, request.referer, request.user_agent),
                         ("cross-site", "image", "https://forum.example/", "fixture-agent/1.0"))
        self.assertTrue(request.fetch_logged)
        self.assertEqual((request.tls, request.ciphers, request.nth), ("", "", 0))

    def test_caddy_groups_ipv6_and_distinguishes_absent_fetch_headers(self):
        request = events.parse_caddy(self.ipv6)
        self.assertEqual((request.src, request.sport, request.method, request.path, request.query),
                         ("2001:db8:1:2::/64", 53270, "HEAD", "/health", ""))
        self.assertEqual((request.fetch_site, request.fetch_dest, request.referer), ("", "", ""))
        self.assertTrue(request.fetch_logged)

    def test_caddy_uses_the_logged_peer_address(self):
        line = json.loads(self.ipv4)
        line["request"]["client_ip"] = "203.0.113.80"
        request = events.parse_caddy(json.dumps(line))
        self.assertEqual((request.src, request.sport), ("203.0.113.7", 50624))

    def test_caddy_reads_the_negotiated_tls_version_not_offered_ciphers(self):
        request = events.parse_caddy(self.tls)
        self.assertEqual((request.src, request.path, request.tls, request.ciphers, request.nth),
                         ("203.0.113.8", "/secure", "TLSv1.3", "", 0))
        self.assertTrue(request.fetch_logged)

    def test_caddy_header_names_are_case_insensitive_and_values_are_lists(self):
        line = json.loads(self.ipv4)
        line["request"]["headers"] = {"sec-fetch-site": [" CROSS-SITE ", "second"],
                                      "SEC-FETCH-DEST": [" IMAGE "], "referer": ["https://forum.example/"],
                                      "user-agent": ["first", "second"]}
        request = events.parse_caddy(json.dumps(line))
        self.assertEqual((request.fetch_site, request.fetch_dest, request.referer, request.user_agent),
                         ("cross-site", "image", "https://forum.example/", "first"))

    def test_caddy_optional_fields_are_left_empty_if_not_logged(self):
        line = json.loads(self.ipv4)
        del line["request"]["headers"], line["request"]["remote_port"], line["bytes_read"]
        request = events.parse_caddy(json.dumps(line))
        self.assertIsNone(request.sport)
        self.assertEqual((request.bytes_in, request.fetch_site, request.fetch_dest, request.referer, request.user_agent),
                         (0, "", "", "", ""))
        self.assertFalse(request.fetch_logged)
        line["request"]["headers"] = {}
        self.assertTrue(events.parse_caddy(json.dumps(line)).fetch_logged)

    def test_caddy_bad_lines_are_left_out(self):
        lines = ["{", "[]", '{"request": {}, "ts": 1}', '{"ts": 1, "msg": "started"}']
        for key, value in (("duration", -1), ("duration", "nan"), ("size", "bad"), ("ts", None)):
            line = json.loads(self.ipv4)
            line[key] = value
            lines.append(json.dumps(line))
        for key, value in (("remote_ip", None), ("remote_ip", "not an address"), ("remote_port", -1),
                           ("method", []), ("uri", 1), ("headers", []),
                           ("headers", {"User-Agent": [None]})):
            line = json.loads(self.ipv4)
            line["request"][key] = value
            lines.append(json.dumps(line))
        for line in lines:
            with self.subTest(line=line):
                self.assertIsNone(events.parse_caddy(line))
                self.assertIsNone(events.parse_logged(line))

    def test_a_log_can_hold_all_three_formats_but_watch_uses_its_own(self):
        own = (DATA / "access.sample.log").read_text().splitlines()[0]
        skipped = events.Skipped()
        lines = [own, self.ipv4, NGINX, self.ipv6, '{"msg":"unrelated"}']
        self.assertEqual(list(events.read(lines, events.parse_logged, skipped)),
                         [events.parse_request(own), events.parse_caddy(self.ipv4),
                          events.parse_combined(NGINX), events.parse_caddy(self.ipv6)])
        self.assertEqual(skipped.count, 1)
        self.assertIsNone(events.parse_request(self.ipv4))
        self.assertIsNone(events.parse_request(self.ipv6))


class Actors(unittest.TestCase):
    def test_an_ipv4_address_goes_by_itself(self):
        self.assertEqual(events.actor("203.0.113.7"), "203.0.113.7")

    def test_an_ipv6_address_goes_by_the_64_it_is_in(self):
        self.assertEqual(events.actor("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), "2001:db8:1:2::/64")
        self.assertEqual(events.actor("2001:db8:1:2::1"), "2001:db8:1:2::/64")
        self.assertEqual(events.actor("2001:db8:1:3::1"), "2001:db8:1:3::/64")
        # nginx and Zeek leave the zeros out where they can, and so does the name.
        self.assertEqual(events.actor("2001:db8::7"), "2001:db8::/64")

    def test_an_ipv4_client_that_a_socket_for_both_families_reports_goes_by_its_ipv4_address(self):
        # All such addresses are in one /64, which would make one client of every IPv4 visitor.
        self.assertEqual(events.actor("::ffff:203.0.113.7"), "203.0.113.7")

    def test_text_that_is_no_address_is_left_as_it_is(self):
        for text in ("", "unix:", "2001:db8::zz", "not an address"):
            self.assertEqual(events.actor(text), text)

    def test_every_reader_names_a_client_that_way(self):
        request = events.parse_request(
            '{"ts":100.5,"src":"2001:db8:1:2::9","sport":"1","method":"GET","host":"h","uri":"/","status":200,'
            '"bytes_in":1,"bytes_out":2,"rt":0.25,"ua":"x"}')
        combined = events.parse_combined(NGINX.replace("203.0.113.7", "2001:db8:1:2:a:b:c:d"))
        handshake = events.parse_handshake('{"ts":1.0,"id.orig_h":"2001:db8:1:2::9","id.orig_p":1,"ja4":"t13d"}')
        connection = events.parse_connection('{"ts":1.0,"id.orig_h":"2001:db8:1:2::77","id.resp_h":"2001:db8:9::1",'
                                             '"id.resp_p":22,"proto":"tcp"}')
        self.assertEqual({request.src, combined.src, handshake.src, connection.src}, {"2001:db8:1:2::/64"})
        # The machine's own address is left as it is.
        self.assertEqual(connection.dst, "2001:db8:9::1")

    def test_a_person_names_an_actor_by_an_address_in_it_or_as_hlin_prints_it(self):
        self.assertEqual(events.named("203.0.113.7"), "203.0.113.7")
        self.assertEqual(events.named("2001:db8:1:2::9"), "2001:db8:1:2::/64")
        self.assertEqual(events.named("2001:db8:1:2::/64"), "2001:db8:1:2::/64")
        for text in ("203.0.113.0/24", "203.0.113.7/32", "2001:db8::/48", "2001:db8:1:2::9/128", "shop.example", ""):
            with self.assertRaises(ValueError, msg=text):
                events.named(text)

    def test_an_actors_name_is_one_ipv4_address_or_one_ipv6_64(self):
        self.assertEqual(str(events.network("203.0.113.7")), "203.0.113.7/32")
        self.assertEqual(str(events.network("2001:db8:1:2::/64")), "2001:db8:1:2::/64")
        for text in ("203.0.113.0/24", "2001:db8:1:2::9", "2001:db8::/48", "0.0.0.0/0", "::/0", "x"):
            with self.assertRaises(ValueError, msg=text):
                events.network(text)


class InOrder(unittest.TestCase):
    def test_events_a_little_out_of_order_come_out_oldest_first(self):
        self.assertEqual(list(events.in_order([5, 3, 4, 10, 9], lambda at: at)), [3, 4, 5, 9, 10])

    def test_events_of_one_time_keep_the_order_they_were_read_in(self):
        pairs = [(1, "a"), (1, "b"), (0, "c"), (1, "d")]
        self.assertEqual([name for _, name in events.in_order(pairs, lambda pair: pair[0])], ["c", "a", "b", "d"])

    def test_it_reads_no_further_ahead_than_the_slack(self):
        taken = []

        def source():
            for at in range(1000):
                taken.append(at)
                yield at

        ordered = events.in_order(source(), lambda at: at, slack=10)
        self.assertEqual(next(ordered), 0)
        self.assertEqual(len(taken), 12)

    def test_an_event_later_than_the_slack_is_passed_on_when_it_is_read(self):
        self.assertEqual(list(events.in_order([0, 100, 200, 1], lambda at: at, slack=10)), [0, 100, 1, 200])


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
