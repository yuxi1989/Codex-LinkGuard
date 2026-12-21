import importlib.util
import pathlib
import sys
import unittest

MODULE_PATH = pathlib.Path(__file__).parents[1] / "tools" / "dns_probe.py"
SPEC = importlib.util.spec_from_file_location("dns_probe", MODULE_PATH)
dns_probe = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = dns_probe
SPEC.loader.exec_module(dns_probe)


def result(source, operator, record_type, answers, status="success"):
    return dns_probe.Result(
        source_id=source,
        resolver_operator=operator,
        transport="doh",
        path="direct",
        direct_or_proxy="direct",
        source_group=source,
        target="target",
        record_type=record_type,
        status=status,
        rcode="NOERROR" if status == "success" else None,
        answers=answers,
        cname_chain=[],
        ttl=60,
        elapsed_ms=10,
        observed_at="2026-01-01T00:00:00Z",
    )


class VerdictTests(unittest.TestCase):
    def test_read_name_decodes_ascii_without_idna_error_handler(self):
        encoded = b"\x07chatgpt\x03com\x00"
        name, offset = dns_probe.read_name(encoded, 0)
        self.assertEqual(name, "chatgpt.com")
        self.assertEqual(offset, len(encoded))

    def test_record_types_are_compared_separately(self):
        verdict, _, _ = dns_probe.verdict([
            result("a", "resolver-a", "A", ["1.2.3.x"]),
            result("b", "resolver-b", "A", ["1.2.3.x"]),
            result("a", "resolver-a", "AAAA", ["2001:db8::"]),
            result("b", "resolver-b", "AAAA", ["2001:db8::"]),
        ])
        self.assertEqual(verdict, "clean")

    def test_mismatch_is_not_pollution(self):
        verdict, _, reasons = dns_probe.verdict([
            result("a", "resolver-a", "A", ["1.2.3.x"]),
            result("b", "resolver-b", "A", ["5.6.7.x"]),
        ])
        self.assertEqual(verdict, "answer_mismatch")
        self.assertIn("pollution_not_proven", reasons)

    def test_history_aggregate_detects_drift(self):
        from tools.history_probe import aggregate
        result = aggregate([{"verdict": "clean", "confidence": 0.8, "observed_at": "a"}, {"verdict": "answer_mismatch", "confidence": 0.4, "observed_at": "b"}])
        self.assertTrue(result["drift_detected"])
        self.assertFalse(result["stable"])
        self.assertEqual(result["sample_count"], 2)

    def test_websocket_is_a_separate_layer(self):
        from tools.link_probe import stage
        result = stage("websocket", "handshake_error", 2.5, status_code=200, path="proxy")
        self.assertEqual(result["layer"], "websocket")
        self.assertEqual(result["status"], "handshake_error")
        self.assertEqual(result["status_code"], 200)

    def test_websocket_success_records_persistence_and_endpoint(self):
        from tools.link_probe import stage
        result = stage(
            "websocket", "success", 3005, status_code=101, path="proxy",
            connected_for_ms=3000, closed_early=False,
            endpoint_path="/backend-api/wham/remote/control/",
        )
        self.assertEqual(result["status_code"], 101)
        self.assertFalse(result["closed_early"])
        self.assertEqual(result["endpoint_path"], "/backend-api/wham/remote/control/")

    def test_link_probe_stage_shape(self):
        from tools.link_probe import stage
        result = stage("tcp", "success", 1.25, address="127.0.0.1")
        self.assertEqual(result["layer"], "tcp")
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["address"], "127.0.0.1")

    def test_path_evidence_does_not_include_proxy_credentials(self):
        from tools.path_probe import safe_proxy_url
        self.assertEqual(safe_proxy_url("http://user:secret@127.0.0.1:7897"), "http://127.0.0.1:7897")

    def test_symptom_plan_prioritizes_layers(self):
        self.assertEqual(dns_probe.symptom_plan("network_retry")[:2], ["dns", "proxy"])
        self.assertIn("account_or_service_boundary", dns_probe.symptom_plan("model_busy"))

    def test_fake_ip_is_local_interception_signal(self):
        verdict, confidence, reasons = dns_probe.verdict([
            result("a", "resolver-a", "A", ["198.18.0.x"]),
            result("b", "resolver-b", "A", ["198.18.0.x"]),
        ])
        self.assertEqual(verdict, "fake_ip_suspected")
        self.assertGreaterEqual(confidence, 0.9)
        self.assertIn("pollution_not_proven", reasons)

    def test_summary_omits_addresses(self):
        report = {
            "verdict": "clean",
            "confidence": 0.8,
            "reason_codes": ["independent_sources_agree"],
            "recommended_action": "继续观察，不修改 DNS。",
            "dns_results": [{"source_id": "a", "status": "success", "answers": ["203.0.113.x"]}],
        }
        summary = dns_probe.render_summary(report)
        self.assertIn("verdict=clean", summary)
        self.assertNotIn("203.0.113.x", summary)

    def test_shared_proxy_route_is_not_independent(self):
        results = [
            result("a", "cloudflare", "A", ["1.2.3.4"]),
            result("b", "google", "A", ["1.2.3.4"]),
        ]
        for item in results:
            item.source_group = "proxy:http://127.0.0.1:7897"
            item.path = "proxy"
            item.direct_or_proxy = "proxy"
        verdict, _, _ = dns_probe.verdict(results)
        self.assertEqual(verdict, "insufficient_evidence")

    def test_servfail_is_not_clean(self):
        results = [
            result("a", "resolver-a", "A", [], status="servfail"),
            result("b", "resolver-b", "A", [], status="servfail"),
        ]
        verdict, _, _ = dns_probe.verdict(results)
        self.assertEqual(verdict, "insufficient_evidence")

    def test_same_operator_and_proxy_path_are_not_independent(self):
        results = [
            result("a", "same", "A", ["1.2.3.4"]),
            result("b", "same", "A", ["1.2.3.4"]),
        ]
        for item in results:
            item.source_group = "same"
        verdict, _, _ = dns_probe.verdict(results)
        self.assertEqual(verdict, "insufficient_evidence")

    def test_one_source_is_insufficient(self):
        verdict, _, _ = dns_probe.verdict([
            result("a", "resolver-a", "A", ["1.2.3.x"]),
        ])
        self.assertEqual(verdict, "insufficient_evidence")


if __name__ == "__main__":
    unittest.main()
