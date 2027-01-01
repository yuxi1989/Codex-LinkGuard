#!/usr/bin/env python3
"""Read-only TCP/TLS/HTTPS/WS probes (direct or explicit HTTP CONNECT)."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import secrets
import select
import socket
import ssl
import time
import urllib.parse
from typing import Any
try:
    from version import TOOL_VERSION
except ModuleNotFoundError:
    from tools.version import TOOL_VERSION

_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_MAX_WS_FRAME = 1024 * 1024


class ProbeError(Exception):
    def __init__(self, status: str, status_code: int | None = None):
        self.status = status
        self.status_code = status_code


def stage(name: str, status: str, elapsed_ms: float | None, **extra: Any) -> dict[str, Any]:
    result = {"layer": name, "status": status, "elapsed_ms": round(elapsed_ms, 2) if elapsed_ms is not None else None}
    result.update(extra)
    return result


def _elapsed(start: float) -> float:
    return (time.perf_counter() - start) * 1000


def _close(sock: socket.socket | None) -> None:
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass


def _host(host: str) -> str:
    if not isinstance(host, str) or not host or not host.isascii():
        raise ProbeError("invalid_host")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        labels = (host[:-1] if host.endswith(".") else host).split(".")
        if len(host) > 253 or not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", x) for x in labels):
            raise ProbeError("invalid_host")
    if "%" in host:  # no scoped IP or percent-encoded delimiters
        raise ProbeError("invalid_host")
    return host


def _authority(host: str, port: int | None = None) -> str:
    name = f"[{host}]" if ":" in host else host
    return f"{name}:{port}" if port is not None else name


def _proxy(proxy: str | None) -> tuple[str, int] | None:
    if proxy is None:
        return None
    # Only plain HTTP CONNECT proxies are supported; never silently try SOCKS,
    # HTTPS-to-proxy, credential-bearing URLs or environment bypass rules.
    if not isinstance(proxy, str) or not proxy.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in proxy):
        raise ProbeError("invalid_proxy")
    try:
        parsed = urllib.parse.urlsplit(proxy)
        if (parsed.scheme != "http" or not parsed.hostname or not parsed.port
                or parsed.username is not None or parsed.password is not None
                or parsed.path not in ("", "/") or "?" in proxy or "#" in proxy):
            raise ProbeError("invalid_proxy")
        return _host(parsed.hostname), parsed.port
    except (ValueError, ProbeError) as exc:
        raise ProbeError("invalid_proxy") from exc


def _path(path: str) -> str:
    if (not isinstance(path, str) or not path.startswith("/") or path.startswith("//")
            or not path.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in path)
            or "#" in path or "\\" in path or re.search(r"%(?![0-9A-Fa-f]{2})", path)
            or re.search(r"%(?:0[0-9a-fA-F]|1[0-9a-fA-F]|7[fF])", path)):
        raise ProbeError("invalid_path")
    return path


def resolve_addresses(host: str, timeout: float) -> list[tuple]:
    # getaddrinfo has platform resolver timing; a socket timeout does not
    # guarantee a DNS deadline. Do not mutate global socket defaults.
    return socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)


def _network_status(exc: BaseException) -> str:
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "certificate_error"
    if isinstance(exc, socket.timeout):
        return "timeout"
    if isinstance(exc, socket.gaierror):
        return "dns_failed"
    return "connection_error"


def probe_tcp_tls(host: str, timeout: float) -> tuple[dict[str, Any], dict[str, Any], tuple | None]:
    direct = {"path": "direct"}
    try:
        addresses = resolve_addresses(_host(host), timeout)
    except ProbeError as exc:
        return stage("tcp", exc.status, None, **direct), stage("tls", "not_run", None, **direct), None
    except OSError as exc:
        return stage("tcp", _network_status(exc), None, error_type=type(exc).__name__, **direct), stage("tls", "not_run", None, **direct), None
    if not addresses:
        return stage("tcp", "dns_failed", None, **direct), stage("tls", "not_run", None, **direct), None
    tcp_failure = None
    established = None
    for family, socktype, proto, _, sockaddr in addresses:
        raw = tls_sock = None
        started = time.perf_counter()
        try:
            raw = socket.socket(family, socktype, proto)
            raw.settimeout(timeout)
            raw.connect(sockaddr)
        except OSError as exc:
            tcp_failure = stage("tcp", _network_status(exc), _elapsed(started), error_type=type(exc).__name__, address=sockaddr[0], port=sockaddr[1], **direct)
            _close(raw)
            continue
        tcp_result = stage("tcp", "success", _elapsed(started), address=sockaddr[0], port=sockaddr[1], **direct)
        tls_started = time.perf_counter()
        try:
            tls_sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
            return tcp_result, stage("tls", "success", _elapsed(tls_started), version=tls_sock.version(), address=sockaddr[0], port=sockaddr[1], **direct), sockaddr
        except OSError as exc:
            tls_result = stage("tls", _network_status(exc), _elapsed(tls_started), error_type=type(exc).__name__, address=sockaddr[0], port=sockaddr[1], **direct)
            if established is None:
                established = (tcp_result, tls_result, sockaddr)
            if isinstance(exc, ssl.SSLCertVerificationError):
                return tcp_result, tls_result, sockaddr
        finally:
            _close(tls_sock)
            _close(raw)
    if established is not None:
        return established
    return tcp_failure or stage("tcp", "connection_error", None, **direct), stage("tls", "not_run", None, **direct), None


def _read_http_headers(sock: socket.socket, limit: int = 16384, timeout: float = 5.0) -> tuple[int, dict[str, list[str]], bytes, str]:
    data = bytearray()
    deadline = time.perf_counter() + timeout
    while b"\r\n\r\n" not in data:
        if len(data) >= limit:
            raise ProbeError("invalid_http_response")
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            raise socket.timeout()
        sock.settimeout(remaining)
        chunk = sock.recv(min(4096, limit - len(data)))
        if not chunk:
            raise ProbeError("invalid_http_response")
        data.extend(chunk)
    head, tail = bytes(data).split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    match = re.fullmatch(rb"(HTTP/1\.[01]) ([1-5][0-9]{2})(?: [\x20-\x7e\x80-\xff]*)?", lines[0])
    if not match:
        raise ProbeError("invalid_http_response")
    headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(b":")
        if not sep or not _TOKEN.fullmatch(name) or any(x < 32 and x != 9 or x == 127 for x in value):
            raise ProbeError("invalid_http_response")
        headers.setdefault(name.decode("ascii").lower(), []).append(value.decode("latin1").strip(" \t"))
    return int(match[2]), headers, tail, match[1].decode("ascii")


def _connect(host: str, timeout: float, proxy: tuple[str, int] | None) -> tuple[socket.socket, socket.socket]:
    """Connect using the selected path, without redirects, implicit proxies or NO_PROXY."""
    raw = tls_sock = None
    try:
        raw = socket.create_connection(proxy or (host, 443), timeout=timeout)
        if proxy:
            authority = _authority(host, 443)
            raw.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii"))
            status, _, tail, _ = _read_http_headers(raw, timeout=timeout)
            if status == 407:
                raise ProbeError("proxy_auth_error", status)
            if status != 200 or tail:
                raise ProbeError("proxy_connect_error", status)
        raw.settimeout(timeout)
        tls_sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
        return raw, tls_sock
    except BaseException:
        _close(tls_sock)
        _close(raw)
        raise


def _error_stage(layer: str, started: float, exc: BaseException, path: str) -> dict[str, Any]:
    if isinstance(exc, ProbeError):
        extra = {"status_code": exc.status_code} if exc.status_code is not None else {}
        return stage(layer, exc.status, _elapsed(started), path=path, **extra)
    return stage(layer, _network_status(exc), _elapsed(started), path=path, error_type=type(exc).__name__)


def probe_https(host: str, timeout: float, proxy: str | None) -> dict[str, Any]:
    path_name = "proxy" if proxy is not None else "direct"
    started = time.perf_counter()
    raw = tls_sock = None
    try:
        host = _host(host)
        raw, tls_sock = _connect(host, timeout, _proxy(proxy))
        tls_sock.sendall(f"HEAD / HTTP/1.1\r\nHost: {_authority(host)}\r\nUser-Agent: Codex-LinkGuard/{TOOL_VERSION}\r\nConnection: close\r\n\r\n".encode("ascii"))
        status, _, _, _ = _read_http_headers(tls_sock, timeout=timeout)
        # Report this actual response; do not follow redirects to a different path.
        result = "proxy_auth_error" if proxy is not None and status == 407 else ("success" if 200 <= status < 400 else "http_error")
        return stage("https", result, _elapsed(started), status_code=status, path=path_name)
    except (OSError, ProbeError, ValueError) as exc:
        return _error_stage("https", started, exc, path_name)
    finally:
        _close(tls_sock)
        _close(raw)


def probe_link(host: str, timeout: float = 5.0, proxy: str | None = None, websocket_path: str = "/backend-api/wham/remote/control/") -> list[dict[str, Any]]:
    tcp_result, tls_result, _ = probe_tcp_tls(host, timeout)
    return [tcp_result, tls_result, probe_https(host, timeout, proxy), probe_websocket(host, timeout, proxy, websocket_path)]


def _tokens(headers: dict[str, list[str]], key: str) -> set[str]:
    return {part.strip().lower() for value in headers.get(key, []) for part in value.split(",")}


def _validate_upgrade(headers: dict[str, list[str]], key: str, protocol: str) -> None:
    expected = base64.b64encode(hashlib.sha1((key + _GUID).encode("ascii")).digest()).decode("ascii")
    if (protocol != "HTTP/1.1" or _tokens(headers, "upgrade") != {"websocket"}
            or "upgrade" not in _tokens(headers, "connection")
            or headers.get("sec-websocket-accept") != [expected]
            or headers.get("sec-websocket-extensions") or headers.get("sec-websocket-protocol")):
        raise ProbeError("handshake_error", 101)


def _ws_frames(buffer: bytearray, fragmented: bool) -> tuple[bool, bool]:
    """Consume only complete server frames; recognize protocol close/control frames."""
    while len(buffer) >= 2:
        a, b = buffer[0], buffer[1]
        fin, opcode = bool(a & 0x80), a & 0x0F
        size, offset = b & 0x7F, 2
        if a & 0x70 or b & 0x80 or opcode not in (0, 1, 2, 8, 9, 10):
            raise ProbeError("websocket_protocol_error", 101)
        if opcode >= 8 and (not fin or size > 125):
            raise ProbeError("websocket_protocol_error", 101)
        if size in (126, 127):
            n = 2 if size == 126 else 8
            if len(buffer) < offset + n:
                break
            actual = int.from_bytes(buffer[offset:offset+n], "big")
            if actual < (126 if size == 126 else 65536):
                raise ProbeError("websocket_protocol_error", 101)
            size, offset = actual, offset + n
        if size > _MAX_WS_FRAME:
            raise ProbeError("websocket_protocol_error", 101)
        if opcode == 8:
            if size == 1:
                raise ProbeError("websocket_protocol_error", 101)
            # Once a close header is visible, the connection is already closing.
            return True, fragmented
        if len(buffer) < offset + size:
            break
        if opcode == 0:
            if not fragmented:
                raise ProbeError("websocket_protocol_error", 101)
            fragmented = not fin
        elif opcode in (1, 2):
            if fragmented:
                raise ProbeError("websocket_protocol_error", 101)
            fragmented = not fin
        del buffer[:offset+size]
    return False, fragmented


def probe_websocket(host: str, timeout: float = 5.0, proxy: str | None = None, path: str = "/backend-api/wham/remote/control/", hold_seconds: float = 3.0) -> dict[str, Any]:
    """Validate a WebSocket upgrade and bounded transport hold, not app authentication."""
    started = time.perf_counter()
    path_name = "proxy" if proxy is not None else "direct"
    raw = tls_sock = None
    hold_started = None
    try:
        host, path = _host(host), _path(path)
        if not 0 < hold_seconds <= 30:
            raise ProbeError("invalid_hold")
        raw, tls_sock = _connect(host, timeout, _proxy(proxy))
        key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        request = (f"GET {path} HTTP/1.1\r\nHost: {_authority(host)}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode("ascii")
        tls_sock.sendall(request)
        status, headers, tail, protocol = _read_http_headers(tls_sock, timeout=timeout)
        if status != 101:
            raise ProbeError("proxy_auth_error" if proxy is not None and status == 407 else "handshake_error", status)
        _validate_upgrade(headers, key, protocol)
        hold_started = time.perf_counter()
        deadline = hold_started + hold_seconds
        buffer, fragmented = bytearray(tail), False
        while True:
            closed, fragmented = _ws_frames(buffer, fragmented)
            if closed:
                break
            remaining = deadline - time.perf_counter()
            ready = bool(tls_sock.pending()) or bool(select.select([tls_sock], [], [], max(0, min(0.25, remaining)))[0])
            if not ready:
                if remaining <= 0 or time.perf_counter() >= deadline:
                    if buffer or fragmented:
                        raise ProbeError("hold_unverified", 101)
                    break
                continue
            tls_sock.settimeout(max(0.001, min(timeout, max(0, remaining))))
            chunk = tls_sock.recv(4096)
            if not chunk:
                closed = True
                break
            buffer.extend(chunk)
            # Keep the hold bounded even if the peer continuously transmits.
            if time.perf_counter() >= deadline:
                closed, fragmented = _ws_frames(buffer, fragmented)
                if not closed and (buffer or fragmented):
                    raise ProbeError("hold_unverified", 101)
                if not closed and (tls_sock.pending() or select.select([tls_sock], [], [], 0)[0]):
                    raise ProbeError("hold_unverified", 101)
                break
        return stage("websocket", "closed_early" if closed else "success", _elapsed(started), status_code=101, path=path_name, connected_for_ms=round(_elapsed(hold_started), 2), closed_early=closed, endpoint_path=path.split("?", 1)[0])
    except (OSError, ProbeError, ValueError) as exc:
        result = _error_stage("websocket", started, exc, path_name)
        if hold_started is not None:
            result.update(status_code=101, connected_for_ms=round(_elapsed(hold_started), 2))
        return result
    finally:
        _close(tls_sock)
        _close(raw)
