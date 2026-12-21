#!/usr/bin/env python3
"""P2 repeated sampling, SQLite history, and diagnostic snapshots."""
from __future__ import annotations

import argparse
import json
import sqlite3
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def run_sample(args: argparse.Namespace) -> dict[str, Any]:
    command = [sys.executable, str(Path(__file__).with_name("dns_probe.py")), "--domain", args.domain, "--output", "json", "--symptom", args.symptom, "--timeout", str(args.timeout)]
    if args.proxy:
        command += ["--proxy", args.proxy]
    if args.link_probe:
        command.append("--link-probe")
    for record_type in args.record_type:
        command += ["--record-type", record_type]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=max(args.timeout * 10, 30), check=False)
    try:
        report = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"probe_output_invalid: {exc}") from exc
    report["process_exit_code"] = completed.returncode
    return report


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
        report.get("verdict", "unknown"), report.get("confidence", 0.0), json.dumps(report, ensure_ascii=False),
    ))
    connection.commit()


def aggregate(reports: list[dict[str, Any]]) -> dict[str, Any]:
    verdicts = Counter(report.get("verdict", "unknown") for report in reports)
    latest = reports[-1] if reports else {}
    dominant = verdicts.most_common(1)[0][0] if verdicts else "insufficient_evidence"
    total = len(reports)
    pollution_count = verdicts.get("suspected_pollution", 0)
    mismatch_count = verdicts.get("answer_mismatch", 0)

    # A majority of suspected_pollution samples is the stable signal. A single
    # answer_mismatch between them must not downgrade the aggregate verdict.
    pollution_majority = total >= 3 and pollution_count * 2 > total
    pollution_stable = pollution_majority and pollution_count >= mismatch_count
    if pollution_stable:
        effective = "suspected_pollution"
    else:
        effective = dominant

    return {
        "sample_count": total,
        "verdict_counts": dict(verdicts),
        "dominant_verdict": dominant,
        "effective_verdict": effective,
        "stable": effective == dominant and len(verdicts) == 1 and bool(reports),
        "pollution_majority": pollution_majority,
        "pollution_stable": pollution_stable,
        "first_observed_at": reports[0].get("observed_at") if reports else None,
        "last_observed_at": latest.get("observed_at"),
        "confidence_min": min((r.get("confidence", 0.0) for r in reports), default=0.0),
        "confidence_max": max((r.get("confidence", 0.0) for r in reports), default=0.0),
        "drift_detected": len(verdicts) > 1,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Repeated DNS/link sampling with SQLite history")
    parser.add_argument("--domain", required=True)
    parser.add_argument("--record-type", action="append", choices=["A", "AAAA"], default=["A", "AAAA"])
    parser.add_argument("--symptom", default="unspecified")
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

    args.state.parent.mkdir(parents=True, exist_ok=True)
    reports: list[dict[str, Any]] = []
    with sqlite3.connect(args.state) as connection:
        ensure_schema(connection)
        for index in range(args.samples):
            report = run_sample(args)
            reports.append(report)
            save_sample(connection, report, args.domain, args.symptom)
            if index + 1 < args.samples and args.interval > 0:
                time.sleep(args.interval)

    result = {"schema_version": 1, "tool": "history_probe", "domain": args.domain, "symptom": args.symptom, "aggregate": aggregate(reports), "samples": reports}
    if args.snapshot:
        args.snapshot.parent.mkdir(parents=True, exist_ok=True)
        args.snapshot.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"tool": result["tool"], "aggregate": result["aggregate"], "state": str(args.state), "snapshot": str(args.snapshot) if args.snapshot else None}, ensure_ascii=False, indent=2))
    effective = result["aggregate"]["effective_verdict"]
    return 0 if effective == "clean" else 4 if effective == "insufficient_evidence" else 1


if __name__ == "__main__":
    raise SystemExit(main())
