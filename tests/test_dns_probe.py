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
        target_hash="target",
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

    def test_one_source_is_insufficient(self):
        verdict, _, _ = dns_probe.verdict([
            result("a", "resolver-a", "A", ["1.2.3.x"]),
        ])
        self.assertEqual(verdict, "insufficient_evidence")


if __name__ == "__main__":
    unittest.main()
