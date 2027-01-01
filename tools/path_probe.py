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
import json
import urllib.request
from urllib.parse import urlsplit
from typing import Any


def command_output(command: list[str]) -> str:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=3, check=False)
        return result.stdout if result.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def parse_scutil_proxy(text: str) -> dict[str, Any]:
    values: dict[str, Any] = {}
    for key, value in re.findall(r"^\s*(\w+)\s*:\s*(.+)$", text, re.MULTILINE):
        values[key] = value.strip()
    return values


def system_proxy() -> dict[str, Any]:
    if platform.system() != "Darwin":
        return {"status": "unsupported", "enabled": None, "sources": []}
    raw = command_output(["scutil", "--proxy"])
    if not raw.strip() or not re.search(r"\b(?:HTTPEnable|HTTPSEnable|SOCKSEnable|ProxyAutoConfigEnable)\b", raw):
        return {"status": "unknown", "enabled": None, "sources": []}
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


def validate_proxy_url(value: str) -> str:
    """Only unauthenticated HTTP CONNECT proxies are supported."""
    parsed = urlsplit(value)
    if (parsed.scheme.lower() != "http" or not parsed.hostname or not parsed.port
            or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment or parsed.path not in ("", "/")
            or any(c.isspace() for c in value)):
        raise ValueError("invalid unauthenticated HTTP proxy")
    return safe_proxy_url(value)


class ExplicitHTTPProxyHandler(urllib.request.ProxyHandler):
    """Use the explicitly requested proxy, not ambient NO_PROXY or PAC."""
    def proxy_open(self, req, proxy, type):
        parsed = urlsplit(validate_proxy_url(proxy))
        req.set_proxy(parsed.netloc, "http")
        return None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Redirects would change the evidence endpoint/path.
        return None


def probe_opener(proxy: str | None):
    handler = ExplicitHTTPProxyHandler({"http": validate_proxy_url(proxy), "https": validate_proxy_url(proxy)}) if proxy else urllib.request.ProxyHandler({})
    return urllib.request.build_opener(handler, NoRedirect())


def environment_proxy() -> dict[str, Any]:
    keys = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"]
    values = {key: safe_proxy_url(os.environ[key]) for key in keys if os.environ.get(key)}
    return {"enabled": bool(values), "variables": values,
            "no_proxy_configured": any(os.environ.get(k) for k in ("NO_PROXY", "no_proxy")),
            "node_use_env_proxy": os.environ.get("NODE_USE_ENV_PROXY") in ("1", "true")}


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


def dns_servers() -> list[str]:
    system = platform.system()
    found = []
    if system == "Darwin":
        values = re.findall(r"nameserver\[\d+\]\s*:\s*([^\s]+)", command_output(["scutil", "--dns"]))
    elif system == "Linux":
        try:
            with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as config:
                values = re.findall(r"(?m)^\s*nameserver\s+(\S+)", config.read(65536))
        except OSError:
            values = []
    elif system == "Windows":
        # Read only configured addresses, not localized full adapter output.
        output = command_output(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                                 "Get-DnsClientServerAddress | ForEach-Object { $_.ServerAddresses }"])
        values = [line.strip() for line in output.splitlines()]
    else:
        values = []
    import ipaddress
    for value in values:
        try:
            address = str(ipaddress.ip_address(value))
        except ValueError:
            continue
        if address not in found:
            found.append(address)
    return found


def observe_egress(proxy: str | None, timeout: float = 5.0) -> dict[str, Any]:
    endpoint = "https://api.ipify.org?format=json"
    try:
        opener = probe_opener(proxy)
        with opener.open(endpoint, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8"))
        ip = data.get("ip")
        if isinstance(ip, str) and ip:
            import ipaddress
            try:
                ip = str(ipaddress.ip_address(ip))
            except ValueError:
                return {"status": "invalid_response", "path": "proxy" if proxy else "direct", "endpoint": endpoint}
            return {"status": "observed", "path": "proxy" if proxy else "direct", "ip": ip, "endpoint": endpoint}
        return {"status": "invalid_response", "path": "proxy" if proxy else "direct", "endpoint": endpoint}
    except Exception as exc:
        return {"status": "error", "path": "proxy" if proxy else "direct", "endpoint": endpoint, "error_type": type(exc).__name__}


def collect_path_evidence(*, probe_path: str, transport: str, doh_success: bool, proxy: str | None = None, include_egress: bool = True) -> dict[str, Any]:
    system_proxy_state = system_proxy()
    environment = environment_proxy()
    clients = running_clients()
    tunnels = tun_interfaces()
    return {
        "system_proxy": system_proxy_state,
        "environment_proxy": environment,
        "proxy_clients": clients,
        "tun_interfaces": tunnels,
        "dns_servers": dns_servers(),
        "egress_observation": observe_egress(proxy if probe_path == "proxy" else None) if include_egress else {"status": "not_requested"},
        "probe_path": probe_path,
        "probe_transport": transport,
        "proxy_requested": probe_path == "proxy",
        "probe_route_enforced": bool(probe_path == "proxy" and doh_success and transport == "doh"),
        "application_route_verified": False,
        "doh_request_observed": bool(transport == "doh" and doh_success),
        "doh_path_evidence": "observed_by_probe" if transport == "doh" and doh_success else "unknown",
        "node_path_verified": False,
        "gateway_upstream_doh_verified": False,
        "evidence_limit": "Local state and this probe path are observed. Proxy node and gateway upstream transport are not proven without connection or gateway evidence.",
    }
