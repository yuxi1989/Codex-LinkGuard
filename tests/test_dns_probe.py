import importlib.util
import json
import pathlib
import sys
import unittest

MODULE_PATH = pathlib.Path(__file__).parents[1] / "tools" / "dns_probe.py"
SPEC = importlib.util.spec_from_file_location("dns_probe", MODULE_PATH)
dns_probe = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = dns_probe
SPEC.loader.exec_module(dns_probe)


def result(source, operator, record_type, answers, status="success", transport="doh", path="direct"):
    return dns_probe.Result(
        source_id=source,
        resolver_operator=operator,
        transport=transport,
        path=path,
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


FIXTURE_DIR = pathlib.Path(__file__).parent / "fixtures"


def load_fixture(name):
    return json.loads((FIXTURE_DIR / name).read_text(encoding="utf-8"))


def result_from_fixture(row, target, record_type):
    return dns_probe.Result(
        source_id=row["source_id"],
        resolver_operator=row["resolver_operator"],
        transport=row["transport"],
        path=row["path"],
        direct_or_proxy=row.get("direct_or_proxy", "direct" if row["transport"] == "doh" else row["path"]),
        source_group=row["source_group"],
        target=target,
        record_type=record_type,
        status=row["status"],
        rcode=row["rcode"],
        answers=row["answers"],
        cname_chain=[],
        ttl=row.get("ttl") if row.get("ttl") is not None else 60,
        elapsed_ms=10,
        observed_at="captured-sample",
    )


class FixtureTests(unittest.TestCase):
    """Authoritative verdict tests use the captured polluted-machine sample.

    The local machine has been cleaned, so its live DNS results are NOT a
    valid reference for pollution detection. All verdict fixtures here come
    from the Windows Server 2019 capture in the shared session.
    """

    def test_server2019_capture_is_suspected_pollution(self):
        fixture = load_fixture("server2019-chatgpt-pollution.json")
        items = [result_from_fixture(r, fixture["_target"], fixture["_record_type"])
                 for r in fixture["results"]]
        verdict, confidence, reasons = dns_probe.verdict(items)
        self.assertEqual(verdict, fixture["_expected_verdict"])
        self.assertGreaterEqual(confidence, 0.90)
        self.assertIn("pollution_fingerprint_matched", reasons)
        self.assertIn("known_injection_prefix_hit", reasons)
        self.assertIn("clean_reference_available", reasons)
        self.assertNotIn("no_clean_reference", reasons)

    def test_client2_chatgpt_capture_is_suspected_pollution(self):
        fixture = load_fixture("client2-chatgpt-pollution.json")
        items = [result_from_fixture(r, fixture["_target"], fixture["_record_type"])
                 for r in fixture["results"]]
        verdict, confidence, reasons = dns_probe.verdict(items)
        self.assertEqual(verdict, fixture["_expected_verdict"])
        self.assertGreaterEqual(confidence, 0.90)
        self.assertIn("pollution_fingerprint_matched", reasons)
        self.assertIn("clean_reference_available", reasons)

    def test_client2_api_capture_is_suspected_pollution_with_low_confidence(self):
        # Both DoH answers are also injected (no clean reference). The verdict
        # still holds, but confidence must drop: evidence is statistical now,
        # not a comparison against a known-clean baseline.
        fixture = load_fixture("client2-api-openai-pollution.json")
        items = [result_from_fixture(r, fixture["_target"], fixture["_record_type"])
                 for r in fixture["results"]]
        verdict, confidence, reasons = dns_probe.verdict(items)
        self.assertEqual(verdict, fixture["_expected_verdict"])
        self.assertIn("pollution_fingerprint_matched", reasons)
        self.assertIn("doh_known_injection_prefix_hit", reasons)
        self.assertIn("no_clean_reference", reasons)
        self.assertNotIn("clean_reference_available", reasons)
        self.assertLessEqual(confidence, 0.75)
        self.assertLess(confidence, 0.90)

    def test_confidence_reflects_reference_quality_not_pollution_severity(self):
        # Both are pollution; only the no-reference case is penalized.
        def conf(name):
            f = load_fixture(name)
            items = [result_from_fixture(r, f["_target"], f["_record_type"]) for r in f["results"]]
            return dns_probe.verdict(items)[1]
        with_ref = conf("client2-chatgpt-pollution.json")
        without_ref = conf("client2-api-openai-pollution.json")
        self.assertGreater(with_ref, without_ref)

    def test_fixture_capture_is_not_local_machine_data(self):
        fixture = load_fixture("server2019-chatgpt-pollution.json")
        self.assertIn("Server 2019", fixture["_source"])
        clean_cloudflare = {"104.18.32.47", "172.64.155.209"}
        plaintext = [r for r in fixture["results"]
                     if r["transport"] in ("system", "udp53") and r["status"] == "success"]
        # A clean local machine returns one stable Cloudflare set; the capture
        # instead has many distinct sets, so it cannot be local-machine data.
        self.assertGreater(len({tuple(r["answers"]) for r in plaintext}), 1)
        self.assertFalse(all(set(r["answers"]) == clean_cloudflare for r in plaintext))


class VerdictTests(unittest.TestCase):
    def test_read_name_decodes_ascii_without_idna_error_handler(self):
        encoded = b"\x07chatgpt\x03com\x00"
        name, offset = dns_probe.read_name(encoded, 0)
        self.assertEqual(name, "chatgpt.com")
        self.assertEqual(offset, len(encoded))

    def test_record_types_are_compared_separately(self):
        verdict, _, _ = dns_probe.verdict([
            result("a", "resolver-a", "A", ["192.0.2.1"]),
            result("b", "resolver-b", "A", ["192.0.2.1"]),
            result("a", "resolver-a", "AAAA", ["2001:db8::"]),
            result("b", "resolver-b", "AAAA", ["2001:db8::"]),
        ])
        self.assertEqual(verdict, "clean")

    def test_mismatch_is_not_pollution(self):
        verdict, _, reasons = dns_probe.verdict([
            result("a", "resolver-a", "A", ["192.0.2.1"]),
            result("b", "resolver-b", "A", ["198.51.100.2"]),
        ])
        self.assertEqual(verdict, "answer_mismatch")
        self.assertIn("pollution_not_proven", reasons)

    def test_pollution_fingerprint_detects_random_plaintext_with_clean_doh(self):
        # Synthetic minimal case; the authoritative captured sample is in
        # FixtureTests and must be used for any verdict-logic change.
        items = [
            result("system", "system", "A", ["157.240.15.8"], transport="system", path="unknown"),
            result("udp1", "1.1.1.1", "A", ["199.59.150.39"], transport="udp53", path="gateway"),
            result("udp2", "8.8.8.8", "A", ["162.125.18.129"], transport="udp53", path="gateway"),
            result("udp3", "223.5.5.5", "A", ["31.13.92.5"], transport="udp53", path="gateway"),
            result("doh1", "tencent", "A", ["104.18.32.47", "172.64.155.209"]),
        ]
        verdict, confidence, reasons = dns_probe.verdict(items)
        self.assertEqual(verdict, "suspected_pollution")
        self.assertGreaterEqual(confidence, 0.82)
        self.assertIn("pollution_fingerprint_matched", reasons)
        self.assertIn("known_injection_prefix_hit", reasons)
        self.assertIn("pollution_not_proven", reasons)

    def test_plain_mismatch_without_fingerprint_stays_answer_mismatch(self):
        items = [
            result("system", "system", "A", ["104.18.32.47"], transport="system", path="unknown"),
            result("udp1", "1.1.1.1", "A", ["172.64.155.209"], transport="udp53", path="gateway"),
            result("doh1", "tencent", "A", ["104.18.32.47"]),
        ]
        verdict, _, reasons = dns_probe.verdict(items)
        self.assertEqual(verdict, "answer_mismatch")
        self.assertIn("pollution_not_proven", reasons)
        self.assertNotIn("pollution_fingerprint_matched", reasons)

    def test_known_prefix_hit_alone_is_not_pollution(self):
        verdict, _, reasons = dns_probe.verdict([
            result("a", "resolver-a", "A", ["157.240.1.1"]),
            result("b", "resolver-b", "A", ["157.240.1.1"]),
        ])
        self.assertEqual(verdict, "clean")
        self.assertNotIn("known_injection_prefix_hit", reasons)

    def test_clean_dns_with_transport_failure_is_blocked_after_dns(self):
        items = [
            result("a", "resolver-a", "A", ["104.18.32.47"]),
            result("b", "resolver-b", "A", ["104.18.32.47"]),
        ]
        links = [{"layer": "tcp", "status": "timeout"}, {"layer": "tls", "status": "not_run"}]
        verdict, _, reasons = dns_probe.verdict(items, links)
        self.assertEqual(verdict, "blocked_after_dns")
        self.assertIn("link_transport_failed", reasons)

    def test_http_401_is_not_a_transport_failure(self):
        self.assertFalse(dns_probe.link_transport_failed([
            {"layer": "https", "status": "http_error", "status_code": 401},
            {"layer": "websocket", "status": "handshake_error", "status_code": 403},
        ]))

    def test_history_aggregate_detects_drift(self):
        from tools.history_probe import aggregate
        result = aggregate([{"verdict": "clean", "confidence": 0.8, "observed_at": "a"}, {"verdict": "answer_mismatch", "confidence": 0.4, "observed_at": "b"}])
        self.assertTrue(result["drift_detected"])
        self.assertFalse(result["stable"])
        self.assertEqual(result["sample_count"], 2)

    def test_history_pollution_majority_survives_one_mismatch(self):
        from tools.history_probe import aggregate
        reports = [
            {"verdict": "suspected_pollution", "confidence": 0.86, "observed_at": "a"},
            {"verdict": "answer_mismatch", "confidence": 0.45, "observed_at": "b"},
            {"verdict": "suspected_pollution", "confidence": 0.86, "observed_at": "c"},
        ]
        result = aggregate(reports)
        self.assertEqual(result["dominant_verdict"], "suspected_pollution")
        self.assertEqual(result["effective_verdict"], "suspected_pollution")
        self.assertTrue(result["pollution_stable"])

    def test_history_single_pollution_does_not_upgrade(self):
        from tools.history_probe import aggregate
        result = aggregate([
            {"verdict": "suspected_pollution", "confidence": 0.86, "observed_at": "a"},
            {"verdict": "answer_mismatch", "confidence": 0.45, "observed_at": "b"},
            {"verdict": "answer_mismatch", "confidence": 0.45, "observed_at": "c"},
        ])
        self.assertEqual(result["effective_verdict"], "answer_mismatch")
        self.assertFalse(result["pollution_stable"])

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
            result("a", "resolver-a", "A", ["198.18.0.1"]),
            result("b", "resolver-b", "A", ["198.18.0.1"]),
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
            result("a", "resolver-a", "A", ["192.0.2.1"]),
        ])
        self.assertEqual(verdict, "insufficient_evidence")


if __name__ == "__main__":
    unittest.main()
