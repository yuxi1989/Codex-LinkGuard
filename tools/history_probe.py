#!/usr/bin/env python3
"""P2 repeated sampling, SQLite history, and diagnostic snapshots."""
from __future__ import annotations

import argparse
import json
import math
import re
import sqlite3
import subprocess
import sys
import time
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
try:
    from report_privacy import sanitize_report, write_private_text, ensure_private_state, protect_template
    from path_probe import validate_proxy_url
    from dns_probe import SYMPTOM_PLANS, symptom_plan, encode_qname
    from version import SCHEMA_VERSION, TOOL_VERSION, KNOWLEDGE_BASE_VERSION, VERDICTS, exit_code
except ModuleNotFoundError:
    from tools.report_privacy import sanitize_report, write_private_text, ensure_private_state, protect_template
    from tools.path_probe import validate_proxy_url
    from tools.dns_probe import SYMPTOM_PLANS, symptom_plan, encode_qname
    from tools.version import SCHEMA_VERSION, TOOL_VERSION, KNOWLEDGE_BASE_VERSION, VERDICTS, exit_code


def failed_sample(args: argparse.Namespace, error: str, code: int | None = None) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION, "tool_version": TOOL_VERSION,
        "knowledge_base_version": KNOWLEDGE_BASE_VERSION, "privacy_mode": "local",
        "observed_at": datetime.now(timezone.utc).isoformat(), "symptom": args.symptom,
        "next_layers": symptom_plan(args.symptom), "verdict": "insufficient_evidence",
        "confidence": 0.0, "recommended_action": "本次采样未完成，保留失败样本，不扩大操作。",
        "reason_codes": [error], "dns_results": [], "link_results": [], "sample_error": error,
        "process_exit_code": code,
    }


def run_sample(args: argparse.Namespace) -> dict[str, Any]:
    command = [sys.executable, str(Path(__file__).with_name("dns_probe.py")), "--domain", args.domain, "--output", "json", "--symptom", args.symptom, "--timeout", str(args.timeout)]
    if args.proxy:
        command += ["--proxy", args.proxy]
    if args.link_probe:
        command.append("--link-probe")
    if getattr(args, "egress", False):
        command.append("--egress")
    for name, flag in (("websocket_path", "--websocket-path"), ("websocket_stack", "--websocket-stack")):
        if getattr(args, name, None):
            command += [flag, getattr(args, name)]
    for name, flag in (("record_type", "--record-type"), ("doh", "--doh"), ("gateway", "--gateway")):
        for value in dict.fromkeys(getattr(args, name, None) or []):
            command += [flag, value]
    deadline = getattr(args, "sample_timeout", None) or max(args.timeout * 30, 90)
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=deadline, check=False)
    except subprocess.TimeoutExpired:
        return failed_sample(args, "sample_timeout")
    except (OSError, UnicodeError):
        return failed_sample(args, "sample_process_error")
    try:
        report = json.loads(completed.stdout)
    except (json.JSONDecodeError, TypeError):
        return failed_sample(args, "sample_output_invalid", completed.returncode)
    if (not isinstance(report, dict) or not isinstance(report.get("verdict"), str)
            or report["verdict"] not in VERDICTS
            or not isinstance(report.get("observed_at"), str)
            or not isinstance(report.get("dns_results"), list)
            or report.get("schema_version") != SCHEMA_VERSION
            or completed.returncode not in (0, 1, 4)
            or completed.returncode != exit_code(report["verdict"])
            or isinstance(report.get("confidence"), bool)
            or not isinstance(report.get("confidence"), (int, float))
            or not 0 <= report["confidence"] <= 1):
        return failed_sample(args, "sample_output_invalid", completed.returncode)
    report["process_exit_code"] = completed.returncode
    return sanitize_report(report)


def ensure_schema(connection: sqlite3.Connection) -> None:
    connection.execute("""CREATE TABLE IF NOT EXISTS samples (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        observed_at TEXT NOT NULL,
        domain TEXT NOT NULL,
        symptom TEXT NOT NULL,
        verdict TEXT NOT NULL,
        confidence REAL NOT NULL,
        report_json TEXT NOT NULL
    )""")
    connection.commit()


def save_sample(connection: sqlite3.Connection, report: dict[str, Any], domain: str, symptom: str) -> None:
    connection.execute("INSERT INTO samples (observed_at, domain, symptom, verdict, confidence, report_json) VALUES (?, ?, ?, ?, ?, ?)", (
        report.get("observed_at", datetime.now(timezone.utc).isoformat()), domain, symptom,
        report.get("verdict", "unknown"), report.get("confidence", 0.0), json.dumps(sanitize_report(report), ensure_ascii=False),
    ))
    connection.commit()


def aggregate(reports: list[dict[str, Any]]) -> dict[str, Any]:
    verdicts = Counter(
        report.get("verdict") if isinstance(report.get("verdict"), str) and report["verdict"] in VERDICTS else "insufficient_evidence"
        for report in reports
    )
    latest = reports[-1] if reports else {}
    total = len(reports)
    leaders = [verdict for verdict, count in verdicts.items() if count == max(verdicts.values(), default=0)]
    dominant = leaders[0] if len(leaders) == 1 else "insufficient_evidence"
    pollution_count = verdicts.get("suspected_pollution", 0)
    sample_errors = sum(bool(r.get("sample_error")) for r in reports)
    pollution_majority = total >= 3 and pollution_count * 2 > total
    pollution_stable = pollution_majority and not bool(verdicts.get("fake_ip_suspected"))
    # Ties cannot depend on sample arrival order. A single suspected sample
    # remains a mismatch signal; do not downgrade mixed evidence to clean.
    if verdicts.get("fake_ip_suspected"):
        effective = "fake_ip_suspected"
    elif pollution_stable:
        effective = "suspected_pollution"
    elif pollution_count:
        effective = "answer_mismatch"
    elif verdicts.get("answer_mismatch"):
        effective = "answer_mismatch"
    elif len(leaders) == 1 and verdicts[dominant] * 2 > total and dominant != "clean":
        effective = dominant
    elif total and verdicts.get("clean") == total and not sample_errors:
        effective = "clean"
    else:
        effective = "insufficient_evidence"

    return {
        "sample_count": total,
        "sample_error_count": sample_errors,
        "verdict_counts": dict(verdicts),
        "dominant_verdict": dominant,
        "tie_detected": len(leaders) > 1,
        "effective_verdict": effective,
        "stable": effective == dominant and len(verdicts) == 1 and bool(reports) and not sample_errors,
        "pollution_majority": pollution_majority, "pollution_stable": pollution_stable,
        "first_observed_at": reports[0].get("observed_at") if reports else None,
        "last_observed_at": latest.get("observed_at"),
        "confidence_min": min((r.get("confidence", 0.0) for r in reports), default=0.0),
        "confidence_max": max((r.get("confidence", 0.0) for r in reports), default=0.0),
        "drift_detected": len(verdicts) > 1,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Repeated DNS/link sampling with SQLite history")
    parser.add_argument("--domain", default="chatgpt.com")
    parser.add_argument("--version", action="version", version=f"Codex-LinkGuard {TOOL_VERSION}")
    parser.add_argument("--record-type", action="append", choices=["A", "AAAA"], default=None)
    parser.add_argument("--symptom", choices=sorted(SYMPTOM_PLANS), default="unspecified")
    parser.add_argument("--doh", action="append")
    parser.add_argument("--gateway", action="append")
    parser.add_argument("--websocket-path")
    parser.add_argument("--websocket-stack", choices=("auto", "rust", "node"), default="auto")
    parser.add_argument("--egress", action="store_true")
    parser.add_argument("--sample-timeout", type=float, help="Whole child-sample deadline in seconds (default: max(90, timeout*30))")
    parser.add_argument("--proxy")
    parser.add_argument("--link-probe", action="store_true")
    parser.add_argument("--samples", type=int, default=3)
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--state", type=Path, default=Path("state/linkguard.sqlite"))
    parser.add_argument("--snapshot", type=Path)
    args = parser.parse_args()
    if args.samples < 1 or args.samples > 100:
        parser.error("--samples must be between 1 and 100")
    if not math.isfinite(args.timeout) or not 0 < args.timeout <= 60 or not math.isfinite(args.interval) or not 0 <= args.interval <= 3600:
        parser.error("timeout must be 0..60 seconds; interval must be 0..3600 seconds")
    if args.sample_timeout is not None and (not math.isfinite(args.sample_timeout) or not 0 < args.sample_timeout <= 3600):
        parser.error("sample-timeout must be 0..3600 seconds")
    try:
        encode_qname(args.domain)
        if not all(re.fullmatch(r"[A-Za-z0-9_-]+", label.encode("idna").decode("ascii")) for label in args.domain.rstrip(".").split(".")):
            raise ValueError("invalid domain")
    except (ValueError, UnicodeError):
        parser.error("invalid DNS domain")

    if args.proxy:
        try:
            validate_proxy_url(args.proxy)
        except ValueError:
            parser.error("proxy must be a plain HTTP URL without credentials")
    try:
        protect_template(args.state)
        if args.snapshot:
            protect_template(args.snapshot)
    except ValueError as exc:
        parser.error(str(exc))
    ensure_private_state(args.state)
    reports: list[dict[str, Any]] = []
    with closing(sqlite3.connect(args.state)) as connection:
        ensure_schema(connection)
        for index in range(args.samples):
            report = run_sample(args)
            reports.append(report)
            save_sample(connection, report, args.domain, args.symptom)
            if index + 1 < args.samples and args.interval > 0:
                time.sleep(args.interval)

    result = {"schema_version": SCHEMA_VERSION, "tool_version": TOOL_VERSION, "knowledge_base_version": KNOWLEDGE_BASE_VERSION, "privacy_mode": "local", "tool": "history_probe", "domain": args.domain, "symptom": args.symptom, "aggregate": aggregate(reports), "samples": reports}
    if args.snapshot:
        write_private_text(args.snapshot, json.dumps(sanitize_report(result), ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"tool": result["tool"], "tool_version": TOOL_VERSION, "knowledge_base_version": KNOWLEDGE_BASE_VERSION, "schema_version": SCHEMA_VERSION, "aggregate": result["aggregate"], "state": str(args.state), "snapshot": str(args.snapshot) if args.snapshot else None}, ensure_ascii=False, indent=2))
    effective = result["aggregate"]["effective_verdict"]
    return exit_code(effective)


if __name__ == "__main__":
    raise SystemExit(main())
