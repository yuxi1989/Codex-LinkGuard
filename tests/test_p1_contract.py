"""P1/P2 offline application-route, history and version regressions."""
import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from tools import app_probe, dns_probe, history_probe, path_probe, version


def args(**kwargs):
    values = dict(domain="example.test", symptom="network_retry", timeout=1, proxy=None,
                  link_probe=False, record_type=None, sample_timeout=2)
    values.update(kwargs)
    return argparse.Namespace(**values)


class AppRouteTests(unittest.TestCase):
    def test_process_selection_only_current_user_and_known_executable_names(self):
        ps = "502 10 /Applications/ChatGPT.app/Contents/MacOS/codex\n502 11 /app/NodeService\n503 12 /app/codex\n502 13 /usr/bin/node\n"
        self.assertEqual(app_probe.parse_processes(ps, 502), {"rust": {10}, "node": {11}})

    def test_socket_counts_are_aggregate_not_raw_ip_or_bypass_conclusion(self):
        sockets = ("codex 10 u 1u IPv4 dev 0t0 TCP 127.0.0.1:1111->127.0.0.1:7897 (ESTABLISHED)\n"
                   "codex 10 u 2u IPv6 dev 0t0 TCP [2001:db8::1]:111->[2606:4700::1111]:443 (SYN_SENT)\n"
                   "codex 99 u 2u IPv4 dev 0t0 TCP 127.0.0.1:11->127.0.0.1:7897 (ESTABLISHED)")
        result = app_probe.parse_socket_counts(sockets, {10}, {("127.0.0.1", 7897)})
        self.assertEqual(result, {"known_proxy_peer":1,"public_peer":1,"other_peer":0})
        self.assertNotIn("2606", json.dumps(result))

    def test_app_failure_default_skips_dns_and_external_probes(self):
        with patch.object(sys,"argv",["dns_probe","--symptom","stream_disconnect","--output","json"]), \
             patch.object(dns_probe,"collect_path_evidence",return_value={}) as paths, \
             patch.object(dns_probe,"collect_application_evidence",return_value={"status":"observed","evidence_limit":"test"}), \
             patch.object(dns_probe,"query_system") as dns, patch.object(dns_probe,"probe_link") as transport:
            output = io.StringIO()
            with contextlib.redirect_stdout(output): result = dns_probe.main()
        report = json.loads(output.getvalue())
        self.assertEqual(result, 4)
        self.assertEqual(report["diagnosis_route"],"rust")
        self.assertEqual(report["dns_results"], [])
        self.assertEqual(report["verdict"],"insufficient_evidence")
        self.assertFalse(paths.call_args.kwargs["include_egress"])
        dns.assert_not_called()
        transport.assert_not_called()

    def test_explicit_node_route_and_opt_in_transport(self):
        with patch.object(sys,"argv",["dns_probe","--symptom","websocket_failure","--websocket-stack","node","--link-probe","--output","json"]), \
             patch.object(dns_probe,"collect_path_evidence",return_value={}), \
             patch.object(dns_probe,"collect_application_evidence",return_value={"status":"unavailable","evidence_limit":"test"}), \
             patch.object(dns_probe,"probe_link",return_value=[{"layer":"https","status":"success","elapsed_ms":1}]) as transport:
            out = io.StringIO()
            with contextlib.redirect_stdout(out): dns_probe.main()
        self.assertEqual(json.loads(out.getvalue())["diagnosis_route"],"node")
        transport.assert_called_once()

    def test_log_aggregate_filters_retired_pid_and_excludes_raw_content(self):
        import time
        with tempfile.TemporaryDirectory() as tmp:
            db = sqlite3.connect(Path(tmp)/"logs_2.sqlite")
            db.execute("CREATE TABLE logs (ts INTEGER, target TEXT, level TEXT, feedback_log_body TEXT, process_uuid TEXT)")
            rows=[
              (int(time.time()),"codex_api::endpoint::responses_websocket","INFO","connected to Responses WebSocket MOCK_PRIVATE","pid:42:current"),
              (int(time.time()),"codex_api::endpoint::responses_websocket","ERROR","failed MOCK_PRIVATE","pid:99:old"),
              (int(time.time()),"codex_app_server::outgoing_message","TRACE","turn/completed MOCK_PRIVATE","pid:42:current"),
            ]
            db.executemany("INSERT INTO logs VALUES(?,?,?,?,?)",rows)
            db.commit(); db.close()
            with patch.dict(os.environ,{"CODEX_HOME":tmp}):
                result=app_probe.recent_rust_log_counts({42})
            self.assertEqual(result["responses_connected"],1)
            self.assertEqual(result["responses_failed"],0)
            self.assertEqual(result["turn_completed"],1)
            self.assertNotIn("MOCK_PRIVATE",json.dumps(result))

    def test_unsupported_platform_does_not_run_process_command(self):
        with patch.object(app_probe.platform,"system",return_value="Windows"), patch.object(app_probe,"_run") as run:
            self.assertEqual(app_probe.collect_application_evidence({})["status"],"unsupported")
        run.assert_not_called()


class HistoryTests(unittest.TestCase):
    def test_timeout_and_bad_output_remain_samples(self):
        for side_effect, output, expected in (
            (subprocess.TimeoutExpired(["synthetic"], 1), None, "sample_timeout"),
            (None, subprocess.CompletedProcess([],2,"not JSON","MOCK_PRIVATE"), "sample_output_invalid"),
            (None, subprocess.CompletedProcess([],0,"[]",""), "sample_output_invalid"),
            (None, subprocess.CompletedProcess([],0,'{"verdict":[]}',""), "sample_output_invalid"),
        ):
            with self.subTest(expected=expected), patch.object(history_probe.subprocess,"run",side_effect=side_effect,return_value=output):
                result = history_probe.run_sample(args())
            self.assertEqual(result["sample_error"],expected)
            self.assertEqual(result["verdict"],"insufficient_evidence")
            self.assertNotIn("MOCK_PRIVATE",json.dumps(result))

    def test_ties_order_independent_and_single_pollution_not_promoted(self):
        for reports in ([{"verdict":"suspected_pollution"}], [{"verdict":"suspected_pollution"},{"verdict":"clean"}],
                        [{"verdict":"clean"},{"verdict":"suspected_pollution"}]):
            result = history_probe.aggregate(reports)
            self.assertEqual(result["effective_verdict"],"answer_mismatch")
            self.assertFalse(result["pollution_stable"])
        self.assertEqual(history_probe.aggregate([{"verdict":"clean"},{"verdict":"insufficient_evidence"}])["effective_verdict"],"insufficient_evidence")

    def test_fake_ip_observation_not_hidden_by_clean_majority(self):
        result = history_probe.aggregate([{"verdict":"clean"},{"verdict":"fake_ip_suspected"},{"verdict":"clean"}])
        self.assertEqual(result["effective_verdict"],"fake_ip_suspected")
        self.assertFalse(result["stable"])

    def test_errors_not_hidden_by_otherwise_clean_majority(self):
        result = history_probe.aggregate([{"verdict":"clean"},{"verdict":"clean"},
                                          {"verdict":"insufficient_evidence","sample_error":"sample_timeout"}])
        self.assertEqual(result["sample_error_count"],1)
        self.assertEqual(result["effective_verdict"],"insufficient_evidence")

    def test_record_type_dedup_and_pass_options(self):
        report = {"verdict":"clean","confidence":0.8,"schema_version":version.SCHEMA_VERSION,"observed_at":"test","dns_results":[]}
        with patch.object(history_probe.subprocess,"run",return_value=subprocess.CompletedProcess([],0,json.dumps(report),"")) as run:
            history_probe.run_sample(args(record_type=["AAAA","AAAA"],websocket_stack="rust",doh=["https://doh.test/dns-query"]))
        command=run.call_args.args[0]
        self.assertEqual(command.count("--record-type"),1)
        self.assertIn("AAAA",command)
        self.assertNotIn("A",command)
        self.assertIn("--doh",command)
        self.assertIn("--websocket-stack",command)


class PlatformAndContractTests(unittest.TestCase):
    def test_linux_resolver_file_parsed(self):
        from unittest.mock import mock_open
        with patch.object(path_probe.platform,"system",return_value="Linux"), \
             patch("builtins.open",mock_open(read_data="nameserver 127.0.0.53\nnameserver 2001:db8::53\n# nameserver 192.0.2.1\nnameserver garbage\n")):
            self.assertEqual(path_probe.dns_servers(),["127.0.0.53","2001:db8::53"])

    def test_valid_negative_dns_response_is_transport_evidence_not_clean(self):
        row = dns_probe.make_result("doh", "resolver", "doh", "direct", "direct", "direct",
            "example.test", "AAAA", "nxdomain", "NXDOMAIN", [], 1, "test")
        self.assertTrue(row.doh_verified)
        self.assertTrue(row.transport_verified)
        self.assertEqual(dns_probe.verdict([row])[0],"insufficient_evidence")

    def test_windows_resolver_uses_addresses_only(self):
        with patch.object(path_probe.platform,"system",return_value="Windows"), \
             patch.object(path_probe,"command_output",return_value="203.0.113.1\n2001:db8::1\nnot an address"):
            self.assertEqual(path_probe.dns_servers(),["203.0.113.1","2001:db8::1"])

    def test_path_unknown_not_disabled_and_egress_opt_in(self):
        with patch.object(path_probe.platform,"system",return_value="Darwin"), patch.object(path_probe,"command_output",return_value=""):
            self.assertEqual(path_probe.system_proxy()["status"],"unknown")
            self.assertIsNone(path_probe.system_proxy()["enabled"])
        with patch.object(path_probe,"system_proxy",return_value={}), patch.object(path_probe,"dns_servers",return_value=[]), \
             patch.object(path_probe,"running_clients",return_value=[]), patch.object(path_probe,"tun_interfaces",return_value=[]), \
             patch.object(path_probe,"environment_proxy",return_value={}), patch.object(path_probe,"observe_egress") as egress:
            r=path_probe.collect_path_evidence(probe_path="direct",transport="doh",doh_success=True,include_egress=False)
            self.assertFalse(r["application_route_verified"])
            self.assertEqual(r["egress_observation"]["status"],"not_requested")
            egress.assert_not_called()

    def test_version_schema_and_exit_contract(self):
        root=Path(__file__).parents[1]
        kb=(root/"kb.yml").read_text()
        self.assertIn(f"version: {version.TOOL_VERSION}\n",kb)
        self.assertIn(f"schema_version: {version.SCHEMA_VERSION}\n",kb)
        schema=json.loads((root/"schemas/diagnostic-report.schema.json").read_text())
        self.assertEqual(set(schema["properties"]["verdict"]["enum"]),version.VERDICTS)
        self.assertEqual(set(schema["properties"]["symptom"]["enum"]),set(dns_probe.SYMPTOM_PLANS))
        history=json.loads((root/"schemas/history-report.schema.json").read_text())
        self.assertEqual(history["properties"]["samples"]["items"]["$ref"],"diagnostic-report.schema.json")
        for verdict in version.VERDICTS:
            self.assertIn(version.exit_code(verdict),{0,1,4})
        self.assertEqual(version.exit_code("clean"),0)
        self.assertEqual(version.exit_code("insufficient_evidence"),4)


if __name__ == "__main__":
    unittest.main()
