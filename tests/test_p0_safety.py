"""Regression fixtures for P0 evidence and privacy; all inputs synthetic/offline."""
import contextlib
import io
import json
import os
from pathlib import Path
import socket
import sqlite3
import struct
import sys
import tempfile
import unittest
import urllib.request
from unittest.mock import MagicMock, patch

from tools import dns_probe as dns, history_probe, path_probe, report_export, report_privacy


def rr(name, rtype, data):
    return dns.encode_qname(name) + struct.pack("!HHIH", rtype, 1, 30, len(data)) + data


def packet(qid=123, question="example.test", qtype=1, flags=0x8180, answer=(), authority=(), additional=()):
    header = struct.pack("!HHHHHH", qid, flags, 1, len(answer), len(authority), len(additional))
    return header + dns.encode_qname(question) + struct.pack("!HH", qtype, 1) + b"".join((*answer, *authority, *additional))


def item(source, operator, group, addresses, record="A", transport="doh", path="direct", status="success"):
    return dns.make_result(source, operator, transport, path, path, group, "example.test", record, status, "NOERROR",
                           [dns.Answer("example.test", record, a, 60) for a in addresses], 1, "test")


class DNSWireTests(unittest.TestCase):
    def test_invalid_header_wrong_question_type_or_id_rejected(self):
        for data in (packet(flags=0x0100), packet(flags=0x8380), packet(question="other.test"),
                     packet(qtype=28), packet(qid=321), b"short"):
            with self.subTest(data=data[:12]), self.assertRaises(ValueError):
                dns.parse_dns_response(data, 123, "A", "example.test")

    def test_additional_authority_and_unrelated_answers_not_target(self):
        unrelated = rr("unrelated.test", 1, socket.inet_aton("192.0.2.9"))
        data = packet(answer=(unrelated,), authority=(unrelated,), additional=(unrelated,))
        rcode, answers = dns.parse_dns_response(data, 123, "A", "example.test")
        self.assertEqual(answers, [])
        self.assertEqual(dns.status_from_rcode(rcode, answers), "empty_answer")

    def test_cname_chain_only_returns_matching_destination(self):
        alias = rr("example.test", 5, dns.encode_qname("alias.test"))
        target = rr("alias.test", 1, socket.inet_aton("192.0.2.1"))
        other = rr("unrelated.test", 1, socket.inet_aton("192.0.2.99"))
        rcode, answers = dns.parse_dns_response(packet(answer=(other, alias, target)), 123, "A", "example.test")
        self.assertEqual(rcode, "NOERROR")
        self.assertEqual([a.value for a in answers if a.record_type == "A"], ["192.0.2.1"])
        self.assertEqual([a.value for a in answers if a.record_type == "CNAME"], ["alias.test"])

    def test_cname_only_is_not_success_and_cname_loop_rejected(self):
        alias = rr("example.test", 5, dns.encode_qname("alias.test"))
        rcode, answers = dns.parse_dns_response(packet(answer=(alias,)), 123, "A", "example.test")
        self.assertEqual(dns.status_from_rcode(rcode, answers), "empty_answer")
        loop = rr("alias.test", 5, dns.encode_qname("example.test"))
        with self.assertRaises(ValueError):
            dns.parse_dns_response(packet(answer=(alias, loop)), 123, "A", "example.test")

    def test_negative_reply_cannot_contribute_positive_address(self):
        data = packet(flags=0x8183, answer=(rr("example.test", 1, socket.inet_aton("192.0.2.1")),))
        self.assertEqual(dns.parse_dns_response(data, 123, "A", "example.test"), ("NXDOMAIN", []))

    def test_udp_socket_filters_reply_sender(self):
        raw = MagicMock()
        raw.__enter__.return_value = raw
        raw.recv.return_value = packet(answer=(rr("example.test", 1, socket.inet_aton("192.0.2.1")),))
        with patch.object(dns.socket, "socket", return_value=raw), patch.object(dns, "build_query", return_value=(123, b"query")):
            dns.query_udp_server("192.0.2.53", "example.test", "A", 1)
        raw.connect.assert_called_once_with(("192.0.2.53", 53))
        raw.send.assert_called_once_with(b"query")
        raw.recv.assert_called_once()


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.clean = [item("a", "alpha", "a", ["192.0.2.1"]), item("b", "beta", "b", ["192.0.2.1"])]

    def test_empty_answers_no_clean(self):
        self.assertEqual(dns.verdict([item("a", "alpha", "a", []), item("b", "beta", "b", [])])[0], "insufficient_evidence")

    def test_same_operator_different_groups_is_not_independent(self):
        self.assertFalse(dns.source_is_independent([item("a", "same", "a", ["192.0.2.1"]),
                                                    item("b", "same", "b", ["192.0.2.1"])]))
        self.assertFalse(dns.source_is_independent([item("a", "1.1.1.1", "udp", ["192.0.2.1"], transport="udp53", path="gateway"),
                                                    item("b", "cloudflare-dns.com", "doh", ["192.0.2.1"])]))

    def test_same_operator_divergence_cannot_create_four_source_fingerprint(self):
        values = [item(f"udp-{n}", "same-provider", f"group-{n}", [f"192.0.2.{n}"],
                       transport="udp53", path="gateway") for n in range(1, 5)]
        values.append(item("doh", "reference", "reference", ["198.51.100.1"]))
        verdict, _, reasons = dns.verdict(values)
        self.assertEqual(verdict, "answer_mismatch")
        self.assertNotIn("pollution_fingerprint_matched", reasons)

    def test_system_configured_gateway_does_not_prove_two_sources(self):
        values = [item("s", "system_resolver", "system", ["192.0.2.1"], transport="system", path="unknown"),
                  item("g", "192.0.2.53", "gateway", ["192.0.2.1"], transport="udp53", path="gateway")]
        self.assertEqual(dns.verdict(values)[0], "insufficient_evidence")

    def test_full_fake_ip_range(self):
        for value in ("198.18.0.1", "198.19.255.254"):
            self.assertEqual(dns.verdict([item("a", "alpha", "a", [value])])[0], "fake_ip_suspected")
        self.assertEqual(dns.verdict([item("a", "alpha", "a", ["198.20.0.1"]), item("b", "beta", "b", ["198.20.0.1"])])[0], "clean")

    def test_ipv6_partial_coverage_not_clean(self):
        values = self.clean + [item("v6", "alpha", "a", ["2001:db8::1"], record="AAAA")]
        verdict, _, reasons = dns.verdict(values)
        self.assertEqual(verdict, "insufficient_evidence")
        self.assertIn("AAAA_insufficient_evidence", reasons)

    def test_mixed_paths_do_not_confuse_direct_with_proxy(self):
        links = [{"layer": "tcp", "status": "timeout", "path": "direct"},
                 {"layer": "https", "status": "success", "path": "proxy"},
                 {"layer": "websocket", "status": "success", "path": "proxy"}]
        verdict, _, reasons = dns.verdict(self.clean, links)
        self.assertEqual(verdict, "clean")
        self.assertIn("direct_path_failed_proxy_path_not_failed", reasons)
        links[-1]["status"] = "closed_early"
        self.assertEqual(dns.verdict(self.clean, links)[0], "blocked_after_dns")

    def test_websocket_header_failure_and_early_close_not_clean(self):
        for status in ("closed_early", "handshake_error", "hold_unverified", "websocket_protocol_error"):
            with self.subTest(status=status):
                self.assertEqual(dns.verdict(self.clean, [{"layer": "websocket", "status": status, "status_code": 101}])[0], "blocked_after_dns")

    def test_endpoint_auth_vs_proxy_auth(self):
        self.assertFalse(dns.link_transport_failed([{"layer":"https","status":"http_error","status_code":401,"path":"proxy"}]))
        self.assertTrue(dns.link_transport_failed([{"layer":"https","status":"proxy_auth_error","status_code":407,"path":"proxy"}]))

    def test_failed_probe_does_not_claim_proxy_verified(self):
        self.assertFalse(item("a", "alpha", "a", [], path="proxy", status="resolver_error").proxy_verified)
        self.assertFalse(item("a", "alpha", "a", ["192.0.2.1"], path="proxy").proxy_verified)


class PrivacyTests(unittest.TestCase):
    def test_old_report_redacts_proxy_credentials_json_and_markdown(self):
        old = {"dns_results": [{"source_group":"proxy:http://demo:MOCK_PASSWORD@127.0.0.1:18080",
                                "answers":["192.0.2.1"]}],
               "api_key":"MOCK_KEY", "confirmed_facts":["Authorization: Bearer MOCK_TOKEN"]}
        encoded = json.dumps(report_privacy.sanitize_report(old))
        markdown = report_export.render(old)
        for secret in ("MOCK_PASSWORD", "MOCK_KEY", "MOCK_TOKEN"):
            self.assertNotIn(secret, encoded)
            self.assertNotIn(secret, markdown)
        self.assertIn("127.0.0.1:18080", markdown)

    def test_invalid_proxy_and_doh_rejected_before_execution_never_echo_secret(self):
        for args in (["--proxy","http://user:MOCK_PASSWORD@127.0.0.1:18080"],
                     ["--doh","invalid"], ["--doh","http://example.test/dns-query"], ["--timeout","nan"]):
            with self.subTest(args=args), patch.object(sys, "argv", ["dns_probe","--domain","example.test",*args]), patch.object(dns, "query_system") as network:
                buf = io.StringIO()
                with contextlib.redirect_stderr(buf), self.assertRaises(SystemExit) as ex:
                    dns.main()
                self.assertEqual(ex.exception.code, 2)
                self.assertNotIn("MOCK_PASSWORD", buf.getvalue())
                network.assert_not_called()

    def test_normal_proxy_cli_output_has_no_credentials_and_no_false_verified_claim(self):
        with patch.object(sys,"argv",["dns_probe","--domain","example.test","--record-type","A","--proxy","http://127.0.0.1:18080","--output","json"]), \
             patch.object(dns,"dns_servers",return_value=[]), \
             patch.object(dns,"query_system",return_value=("NOERROR",[dns.Answer("example.test","A","192.0.2.1",0)],1)), \
             patch.object(dns,"query_doh",return_value=("NOERROR",[dns.Answer("example.test","A","192.0.2.1",60)],1)), \
             patch.object(dns,"collect_path_evidence",return_value={}):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                dns.main()
        report = json.loads(out.getvalue())
        proxy = [r for r in report["dns_results"] if r["path"] == "proxy"]
        self.assertEqual(len(proxy),2)
        self.assertTrue(all(r["source_group"] == "proxy:http://127.0.0.1:18080" for r in proxy))
        self.assertTrue(all(not r["proxy_verified"] for r in proxy))
        self.assertEqual(report["tool_version"],dns.TOOL_VERSION)

    def test_explicit_proxy_does_not_honor_ambient_bypass(self):
        request = urllib.request.Request("https://example.test")
        handler = path_probe.ExplicitHTTPProxyHandler({"https":"http://127.0.0.1:18080"})
        with patch("urllib.request.proxy_bypass", return_value=True):
            handler.proxy_open(request, "http://127.0.0.1:18080", "https")
        self.assertEqual(request.host, "127.0.0.1:18080")
        self.assertEqual(request._tunnel_host, "example.test")

    def test_private_report_output_and_sqlite(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"generated"/"latest.md"
            state = Path(tmp)/"state"/"history.sqlite"
            report_privacy.write_private_text(p, "safe")
            report_privacy.ensure_private_state(state)
            with contextlib.closing(sqlite3.connect(state)) as con:
                history_probe.ensure_schema(con)
            self.assertEqual(p.read_text(), "safe")
            if os.name != "nt":
                self.assertEqual(p.stat().st_mode & 0o777, 0o600)
                self.assertEqual(state.stat().st_mode & 0o777, 0o600)

    def test_export_default_is_ignored_output_preserves_template(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_file = root/"report.json"
            input_file.write_text('{"dns_results":[]}')
            old_cwd = Path.cwd()
            try:
                os.chdir(root)
                with patch.object(sys,"argv",["report_export","--input",str(input_file)]), contextlib.redirect_stdout(io.StringIO()):
                    report_export.main()
                self.assertTrue((root/"reports/generated/latest.md").exists())
                self.assertFalse((root/"reports/latest.md").exists())
            finally:
                os.chdir(old_cwd)

    def test_export_rejects_tracked_template(self):
        before = report_export.TEMPLATE_PATH.read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            inp = Path(tmp)/"report.json"; inp.write_text('{"dns_results":[]}')
            with patch.object(sys,"argv",["report_export","--input",str(inp),"--output",str(report_export.TEMPLATE_PATH)]), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                report_export.main()
        self.assertEqual(before, report_export.TEMPLATE_PATH.read_bytes())


if __name__ == "__main__":
    unittest.main()
