#!/usr/bin/env python3
"""Read-only TCP/TLS/HTTPS layered probe."""
from __future__ import annotations

import socket
import ssl
import time
import urllib.request
from typing import Any


def stage(name: str, status: str, elapsed_ms: float | None, **extra: Any) -> dict[str, Any]:
    result = {"layer": name, "status": status, "elapsed_ms": round(elapsed_ms, 2) if elapsed_ms is not None else None}
    result.update(extra)
    return result


def resolve_addresses(host: str, timeout: float) -> list[tuple]:
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        return socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    finally:
        socket.setdefaulttimeout(old)


def probe_tcp_tls(host: str, timeout: float) -> tuple[dict[str, Any], dict[str, Any], tuple | None]:
    addresses = resolve_addresses(host, timeout)
    if not addresses:
        return stage("tcp", "dns_failed", None), stage("tls", "not_run", None), None
    last_error = None
    for family, socktype, proto, _, sockaddr in addresses:
        started = time.perf_counter()
        try:
            raw = socket.socket(family, socktype, proto)
            raw.settimeout(timeout)
            raw.connect(sockaddr)
            tcp_elapsed = (time.perf_counter() - started) * 1000
            tcp_result = stage("tcp", "success", tcp_elapsed, address=sockaddr[0], port=sockaddr[1])
            tls_started = time.perf_counter()
            context = ssl.create_default_context()
            with context.wrap_socket(raw, server_hostname=host) as tls_sock:
                tls_elapsed = (time.perf_counter() - tls_started) * 1000
                tls_result = stage("tls", "success", tls_elapsed, version=tls_sock.version())
            return tcp_result, tls_result, sockaddr
        except socket.timeout as exc:
            last_error = exc
            status = "timeout"
        except ssl.SSLCertVerificationError as exc:
            last_error = exc
            status = "certificate_error"
            if 'raw' in locals():
                raw.close()
            return tcp_result if 'tcp_result' in locals() else stage("tcp", "success", None), stage("tls", status, (time.perf_counter() - tls_started) * 1000 if 'tls_started' in locals() else None), sockaddr
        except OSError as exc:
            last_error = exc
            status = "connection_error"
        finally:
            if 'raw' in locals():
                try:
                    raw.close()
                except OSError:
                    pass
    return stage("tcp", status, None, error_type=type(last_error).__name__ if last_error else "unknown"), stage("tls", "not_run", None), None


def probe_https(host: str, timeout: float, proxy: str | None) -> dict[str, Any]:
    url = f"https://{host}/"
    request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "Codex-LinkGuard/0.1"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}) if proxy else urllib.request.ProxyHandler({}))
    started = time.perf_counter()
    try:
        with opener.open(request, timeout=timeout) as response:
            return stage("https", "success", (time.perf_counter() - started) * 1000, status_code=response.status, path="proxy" if proxy else "direct")
    except urllib.error.HTTPError as exc:
        return stage("https", "http_error", (time.perf_counter() - started) * 1000, status_code=exc.code, path="proxy" if proxy else "direct")
    except socket.timeout:
        return stage("https", "timeout", (time.perf_counter() - started) * 1000, path="proxy" if proxy else "direct")
    except Exception as exc:
        return stage("https", "connection_error", (time.perf_counter() - started) * 1000, error_type=type(exc).__name__, path="proxy" if proxy else "direct")


def probe_link(host: str, timeout: float = 5.0, proxy: str | None = None) -> list[dict[str, Any]]:
    tcp_result, tls_result, _ = probe_tcp_tls(host, timeout)
    https_result = probe_https(host, timeout, proxy)
    return [tcp_result, tls_result, https_result]
