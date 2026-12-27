import unittest
from unittest.mock import patch

from tools import path_probe


class PathEvidenceTests(unittest.TestCase):
    def test_proxy_and_direct_egress_preserve_selected_path(self):
        metadata = {"status": "observed", "enabled": True, "sources": [
            {"kind": "http", "host": "127.0.0.1", "port": "7897"},
        ]}
        explicit_proxy = "http://127.0.0.1:8765"
        for mode, expected in (("proxy", explicit_proxy), ("direct", None)):
            with self.subTest(mode=mode), \
                    patch.object(path_probe, "system_proxy", return_value=metadata), \
                    patch.object(path_probe, "environment_proxy", return_value={}), \
                    patch.object(path_probe, "running_clients", return_value=[]), \
                    patch.object(path_probe, "tun_interfaces", return_value=[]), \
                    patch.object(path_probe, "dns_servers", return_value=[]), \
                    patch.object(path_probe, "observe_egress", return_value={"status": "observed"}) as egress:
                report = path_probe.collect_path_evidence(
                    probe_path=mode, transport="doh", doh_success=True,
                    proxy=explicit_proxy,
                )
                egress.assert_called_once_with(expected)
                self.assertEqual(report["system_proxy"], metadata)
                self.assertEqual(report["egress_observation"], {"status": "observed"})
                self.assertEqual(report["probe_path"], mode)
                self.assertTrue(report["doh_request_observed"])


if __name__ == "__main__":
    unittest.main()
