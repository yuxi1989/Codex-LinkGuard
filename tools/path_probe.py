#!/usr/bin/env python3
"""Read-only local proxy, TUN, and DNS path inspection.

The module reports observed local state. It does not prove the remote node used
by a proxy or the upstream transport used inside a gateway.
"""
from __future__ import annotations

import os
import platform
import re
import subprocess
from urllib.parse import urlsplit
from typing import Any


def command_output(command: list[str]) -> str:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=3, check=False)
        return result.stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def parse_scutil_proxy(text: str) -> dict[str, Any]:
    values: dict[str, Any] = {}
    for key, value in re.findall(r"^\s*(\w+)\s*:\s*(.+)$", text, re.MULTILINE):
        values[key] = value.strip()
    return values


def system_proxy() -> dict[str, Any]:
    if platform.system() != "Darwin":
        return {"status": "unsupported", "enabled": False, "sources": []}
    raw = command_output(["scutil", "--proxy"])
    parsed = parse_scutil_proxy(raw)
    entries = []
    for kind, enabled_key, host_key, port_key in [
        ("http", "HTTPEnable", "HTTPProxy", "HTTPPort"),
        ("https", "HTTPSEnable", "HTTPSProxy", "HTTPSPort"),
        ("socks", "SOCKSEnable", "SOCKSProxy", "SOCKSPort"),
    ]:
        if parsed.get(enabled_key) == "1":
            entries.append({"kind": kind, "host": parsed.get(host_key), "port": parsed.get(port_key)})
    return {"status": "observed", "enabled": bool(entries), "sources": entries}


def safe_proxy_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
        if parsed.scheme and parsed.hostname:
            host = parsed.hostname
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            port = f":{parsed.port}" if parsed.port else ""
            return f"{parsed.scheme}://{host}{port}"
    except ValueError:
        pass
    return "configured"


def environment_proxy() -> dict[str, Any]:
    keys = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"]
    values = {key: safe_proxy_url(os.environ[key]) for key in keys if os.environ.get(key)}
    return {"enabled": bool(values), "variables": values}


def running_clients() -> list[str]:
    output = command_output(["pgrep", "-afil", "clash|mihomo|sing-box|surge|loon"])
    clients = []
    for line in output.splitlines():
        parts = line.split(None, 2)
        if len(parts) >= 2 and "path_probe" not in line:
            # Keep only the executable name. Do not copy full command lines
            # into reports because they may contain local arguments.
            clients.append(parts[1].rsplit("/", 1)[-1])
    return clients


def tun_interfaces() -> list[str]:
    output = command_output(["ifconfig"])
    return [line.split(":", 1)[0] for line in output.splitlines() if re.match(r"^utun\d+:|^tun\d+:|^wg\d+:", line)]


def collect_path_evidence(*, probe_path: str, transport: str, doh_success: bool) -> dict[str, Any]:
    proxy = system_proxy()
    environment = environment_proxy()
    clients = running_clients()
    tunnels = tun_interfaces()
    return {
        "system_proxy": proxy,
        "environment_proxy": environment,
        "proxy_clients": clients,
        "tun_interfaces": tunnels,
        "probe_path": probe_path,
        "probe_transport": transport,
        "doh_request_observed": bool(transport == "doh" and doh_success),
        "doh_path_evidence": "observed_by_probe" if transport == "doh" and doh_success else "unknown",
        "node_path_verified": False,
        "gateway_upstream_doh_verified": False,
        "evidence_limit": "Local state and this probe path are observed. Proxy node and gateway upstream transport are not proven without connection or gateway evidence.",
    }
