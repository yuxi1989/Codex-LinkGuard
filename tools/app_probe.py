"""Local-only app path evidence. Never prints process arguments or log bodies."""
from __future__ import annotations

import ipaddress
from contextlib import closing
import os
import platform
import re
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


def _run(command: list[str]) -> tuple[bool, str]:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=3, check=False)
        return result.returncode == 0, result.stdout
    except (OSError, subprocess.SubprocessError):
        return False, ""


def classify_process(executable: str) -> str | None:
    name = Path(executable).name.lower()
    if name in {"codex", "codex.exe"}:
        return "rust"
    if name in {"nodeservice", "nodeservice.exe"}:
        return "node"
    return None


def parse_processes(output: str, uid: int) -> dict[str, set[int]]:
    groups: dict[str, set[int]] = {"rust": set(), "node": set()}
    for line in output.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) != 3 or not parts[0].isdigit() or not parts[1].isdigit() or int(parts[0]) != uid:
            continue
        stack = classify_process(parts[2])
        if stack:
            groups[stack].add(int(parts[1]))
    return groups


def _endpoint(value: str) -> tuple[str, int] | None:
    try:
        host, port = value.rsplit(":", 1)
        host = host.strip("[]")
        if host.lower() == "localhost":
            host = "127.0.0.1"
        return str(ipaddress.ip_address(host.split("%", 1)[0])), int(port)
    except (ValueError, TypeError):
        return None


def configured_proxy_peers(path_evidence: dict[str, Any], proxy: str | None) -> set[tuple[str, int]]:
    peers = set()
    values = list(path_evidence.get("environment_proxy", {}).get("variables", {}).values())
    if proxy:
        values.append(proxy)
    for value in values:
        try:
            parsed = urlsplit(value)
            candidate = _endpoint(f"{parsed.hostname}:{parsed.port}") if parsed.hostname and parsed.port else None
        except (ValueError, TypeError):
            candidate = None
        if candidate:
            peers.add(candidate)
    for value in path_evidence.get("system_proxy", {}).get("sources", []):
        candidate = _endpoint(f"{value.get('host')}:{value.get('port')}")
        if candidate:
            peers.add(candidate)
    return peers


def parse_socket_counts(output: str, pids: set[int], proxy_peers: set[tuple[str, int]]) -> dict[str, int]:
    counts = {"known_proxy_peer": 0, "public_peer": 0, "other_peer": 0}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 2 or not parts[1].isdigit() or int(parts[1]) not in pids or "->" not in line:
            continue
        # lsof endpoint is numeric (-nP); no local addresses retained.
        match = re.search(r"->(\S+)", line)
        peer = _endpoint(match.group(1)) if match else None
        if peer is None:
            continue
        if peer in proxy_peers:
            counts["known_proxy_peer"] += 1
        elif ipaddress.ip_address(peer[0]).is_global:
            counts["public_peer"] += 1
        else:
            counts["other_peer"] += 1
    return counts


def recent_rust_log_counts(pids: set[int], lookback_seconds: int = 900) -> dict[str, Any]:
    if not pids:
        return {"status": "no_current_process"}
    path = Path(os.environ.get("CODEX_HOME", str(Path.home() / ".codex"))) / "logs_2.sqlite"
    if not path.is_file():
        return {"status": "unavailable"}
    now = int(time.time())
    counts = {"responses_connected": 0, "responses_failed": 0, "remote_control_reset": 0, "turn_completed": 0}
    try:
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.5)) as con:
            con.execute("PRAGMA query_only=ON")
            # Count allowlisted event signatures in SQLite. Do not retrieve the
            # raw body, thread IDs, request text, URLs or authentication data.
            stmt = """SELECT
                SUM(CASE WHEN target='codex_api::endpoint::responses_websocket' AND feedback_log_body LIKE '%connected to Responses WebSocket%' THEN 1 ELSE 0 END),
                SUM(CASE WHEN target='codex_api::endpoint::responses_websocket' AND level='ERROR' THEN 1 ELSE 0 END),
                SUM(CASE WHEN target='codex_app_server_transport::transport::remote_control::websocket' AND feedback_log_body LIKE '%Connection reset by peer%' THEN 1 ELSE 0 END),
                SUM(CASE WHEN target='codex_app_server::outgoing_message' AND feedback_log_body LIKE '%turn/completed%' THEN 1 ELSE 0 END)
                FROM logs WHERE ts>=? AND process_uuid LIKE ?"""
            for pid in sorted(pids):
                row = con.execute(stmt, (now - lookback_seconds, f"pid:{pid}:%")).fetchone()
                for key, value in zip(counts, row):
                    counts[key] += value or 0
    except (OSError, sqlite3.Error, ValueError):
        return {"status": "unavailable"}
    return {"status": "observed", "lookback_seconds": lookback_seconds, **counts}


def collect_application_evidence(path_evidence: dict[str, Any], proxy: str | None = None) -> dict[str, Any]:
    if platform.system() not in {"Darwin", "Linux"} or not hasattr(os, "getuid"):
        return {"status": "unsupported", "evidence_limit": "Use the platform-specific manual process/socket playbook."}
    ok, output = _run(["ps", "-axo", "uid=,pid=,comm="])
    if not ok:
        return {"status": "unavailable", "evidence_limit": "Process inspection unavailable; no proxy-bypass conclusion."}
    groups = parse_processes(output, os.getuid())
    all_pids = set().union(*groups.values())
    peers = configured_proxy_peers(path_evidence, proxy)
    sockets_ok, sockets = _run(["lsof", "-nP", "-a", "-p", ",".join(map(str, sorted(all_pids))), "-iTCP"]) if all_pids else (False, "")
    result = {
        "status": "observed" if all_pids else "no_current_process",
        "socket_status": "observed" if sockets_ok else "unavailable_or_no_socket",
        "stacks": {stack: {"process_count": len(pids), **parse_socket_counts(sockets, pids, peers)} for stack, pids in groups.items()},
        "rust_logs": recent_rust_log_counts(groups["rust"]),
        "evidence_limit": "Peer observations belong to candidate processes, not necessarily the failing WebSocket. Public peers may be transparently proxied; no direct/bypass or Remote Control success conclusion without correlated evidence.",
    }
    return result


def diagnosis_route(symptom: str, requested_stack: str, evidence: dict[str, Any]) -> str:
    if requested_stack in {"rust", "node"}:
        return requested_stack
    logs = evidence.get("rust_logs", {})
    if symptom == "stream_disconnect" or logs.get("responses_failed", 0) or logs.get("remote_control_reset", 0):
        return "rust"
    return "both"
