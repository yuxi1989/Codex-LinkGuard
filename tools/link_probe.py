#!/usr/bin/env python3
"""Read-only TCP/TLS/HTTPS layered probe."""
from __future__ import annotations

import socket
import select
import ssl
import time
import urllib.request
import urllib.parse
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


def probe_link(host: str, timeout: float = 5.0, proxy: str | None = None, websocket_path: str = "/backend-api/wham/remote/control/") -> list[dict[str, Any]]:
    tcp_result, tls_result, _ = probe_tcp_tls(host, timeout)
    https_result = probe_https(host, timeout, proxy)
    websocket_result = probe_websocket(host, timeout, proxy, websocket_path)
    return [tcp_result, tls_result, https_result, websocket_result]


def _read_http_headers(sock: socket.socket, limit: int = 16384) -> tuple[int, bytes]:
    data = bytearray()
    while b"\r\n\r\n" not in data and len(data) < limit:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data.extend(chunk)
    first = bytes(data).split(b"\r\n", 1)[0]
    parts = first.split()
    if len(parts) < 2:
        raise RuntimeError("invalid_http_response")
    try:
        return int(parts[1]), bytes(data)
    except ValueError as exc:
        raise RuntimeError("invalid_http_status") from exc


def probe_websocket(host: str, timeout: float = 5.0, proxy: str | None = None, path: str = "/backend-api/wham/remote/control/", hold_seconds: float = 3.0) -> dict[str, Any]:
    """Perform only the WebSocket HTTP upgrade handshake."""
    started = time.perf_counter()
    raw: socket.socket | None = None
    tls_sock: socket.socket | None = None
    try:
        target_host = host
        target_port = 443
        if proxy:
            parsed = urllib.parse.urlsplit(proxy)
            if not parsed.hostname or not parsed.port:
                raise RuntimeError("invalid_proxy")
            connect_host, connect_port = parsed.hostname, parsed.port
        else:
            connect_host, connect_port = host, 443
        addresses = socket.getaddrinfo(connect_host, connect_port, type=socket.SOCK_STREAM)
        if not addresses:
            raise RuntimeError("proxy_or_host_unresolved")
        family, socktype, proto, _, sockaddr = addresses[0]
        raw = socket.socket(family, socktype, proto)
        raw.settimeout(timeout)
        raw.connect(sockaddr)
        if proxy:
            raw.sendall((f"CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n\r\n").encode("ascii"))
            status, _ = _read_http_headers(raw)
            if status != 200:
                return stage("websocket", "proxy_connect_error", (time.perf_counter() - started) * 1000, status_code=status, path="proxy")
        context = ssl.create_default_context()
        tls_sock = context.wrap_socket(raw, server_hostname=target_host)
        key = "dGhlIHNhbXBsZSBub25jZQ=="
        request = (f"GET {path} HTTP/1.1\r\nHost: {target_host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode("ascii")
        tls_sock.sendall(request)
        status, _ = _read_http_headers(tls_sock)
        elapsed = (time.perf_counter() - started) * 1000
        if status == 101:
            connected_for = 0.0
            closed_early = False
            hold_started = time.perf_counter()
            while connected_for < hold_seconds:
                ready, _, _ = select.select([tls_sock], [], [], min(0.25, hold_seconds - connected_for))
                if ready:
                    chunk = tls_sock.recv(4096)
                    if not chunk:
                        closed_early = True
                        break
                connected_for = time.perf_counter() - hold_started
            return stage("websocket", "closed_early" if closed_early else "success", (time.perf_counter() - started) * 1000, status_code=status, path="proxy" if proxy else "direct", connected_for_ms=round(connected_for * 1000, 2), closed_early=closed_early, endpoint_path=path)
        return stage("websocket", "handshake_error", elapsed, status_code=status, path="proxy" if proxy else "direct")
    except ssl.SSLCertVerificationError:
        return stage("websocket", "certificate_error", (time.perf_counter() - started) * 1000, path="proxy" if proxy else "direct")
    except socket.timeout:
        return stage("websocket", "timeout", (time.perf_counter() - started) * 1000, path="proxy" if proxy else "direct")
    except Exception as exc:
        return stage("websocket", "connection_error", (time.perf_counter() - started) * 1000, error_type=type(exc).__name__, path="proxy" if proxy else "direct")
    finally:
        for sock in (tls_sock, raw):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
