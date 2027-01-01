import base64
import hashlib
import socket
import ssl
import time
import unittest
from unittest.mock import Mock, patch

from tools import link_probe as probe


HOST = "example.test"
ADDR = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 443))
PROXY = "http://127.0.0.1:7897"


class FakeSocket:
    def __init__(self, response=None, chunks=()):
        self.response = response
        self.chunks = list(chunks)
        self.sent = []
        self.closed = False

    def sendall(self, data):
        self.sent.append(data)
        if self.response:
            self.chunks.insert(0, self.response(data))

    def recv(self, size):
        if not self.chunks:
            return b""
        data = self.chunks.pop(0)
        if isinstance(data, BaseException):
            raise data
        if len(data) > size:
            self.chunks.insert(0, data[size:])
        return data[:size]

    def pending(self):
        return bool(self.chunks)

    def settimeout(self, timeout):
        pass

    def close(self):
        self.closed = True


def upgrade(request, extra=b"", *, accept=True, connection=b"keep-alive, Upgrade", header_end=b"\r\n\r\n"):
    key = next(line.partition(b": ")[2] for line in request.split(b"\r\n") if line.startswith(b"Sec-WebSocket-Key:"))
    digest = base64.b64encode(hashlib.sha1(key + probe._GUID.encode()).digest()) if accept else b"wrong"
    return (b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: " + connection
            + b"\r\nSec-WebSocket-Accept: " + digest + header_end + extra)


def idle_select(readers, writers, errors, timeout):
    time.sleep(timeout)
    return [], [], []


class LinkProbeTests(unittest.TestCase):
    def test_dns_failure_preserves_other_layers(self):
        err = socket.gaierror(socket.EAI_NONAME, "unresolved")
        with patch.object(probe, "resolve_addresses", side_effect=err), patch.object(probe.socket, "create_connection", side_effect=err):
            rows = probe.probe_link(HOST)
        self.assertEqual([r["status"] for r in rows], ["dns_failed", "not_run", "dns_failed", "dns_failed"])
        self.assertEqual([r["path"] for r in rows], ["direct"] * 4)

    def test_probe_link_full_entry_point_with_only_offline_doubles(self):
        tcp_tls = Mock()
        tcp_tls.version.return_value = "TLSv1.3"
        https_raw = FakeSocket()
        websocket_raw = FakeSocket()
        https_tls = FakeSocket(chunks=[b"HTTP/1.1 204 No Content\r\n\r\n"])
        websocket_tls = FakeSocket(response=upgrade)
        clock = [100.0]
        def tick_select(readers, writers, errors, timeout):
            clock[0] += timeout
            return [], [], []
        with patch.object(probe, "resolve_addresses", return_value=[ADDR]), patch.object(probe.socket, "socket"), patch.object(probe.socket, "create_connection", side_effect=[https_raw, websocket_raw]), patch.object(probe.ssl, "create_default_context") as context, patch.object(probe.select, "select", side_effect=tick_select), patch.object(probe.time, "perf_counter", side_effect=lambda: clock[0]):
            context.return_value.wrap_socket.side_effect = [tcp_tls, https_tls, websocket_tls]
            rows = probe.probe_link(HOST)
        self.assertEqual([r["layer"] for r in rows], ["tcp", "tls", "https", "websocket"])
        self.assertEqual([r["status"] for r in rows], ["success"] * 4)
        self.assertEqual(rows[1]["version"], "TLSv1.3")
        self.assertEqual(rows[2]["status_code"], 204)
        self.assertEqual(rows[3]["status_code"], 101)
        self.assertGreaterEqual(rows[3]["connected_for_ms"], 3000)

    def test_proxy_tls_certificate_error_never_enters_http_or_upgrade(self):
        for fn in (probe.probe_https, probe.probe_websocket):
            raw = FakeSocket(chunks=[b"HTTP/1.1 200 Connection established\r\n\r\n"])
            with patch.object(probe.socket, "create_connection", return_value=raw), patch.object(probe.ssl, "create_default_context") as ctx:
                ctx.return_value.wrap_socket.side_effect = ssl.SSLCertVerificationError()
                result = fn(HOST, 1, PROXY)
            self.assertEqual((result["status"], result["path"]), ("certificate_error", "proxy"))
            ctx.return_value.wrap_socket.assert_called_once_with(raw, server_hostname=HOST)
            self.assertEqual(len(raw.sent), 1)
            self.assertTrue(raw.closed)

    def test_tcp_success_tls_reset_and_timeout_kept(self):
        for exc, status in [(ConnectionResetError(), "connection_error"), (socket.timeout(), "timeout"), (ssl.SSLCertVerificationError(), "certificate_error")]:
            with self.subTest(status=status), patch.object(probe, "resolve_addresses", return_value=[ADDR]), patch.object(probe.socket, "socket") as raw, patch.object(probe.ssl, "create_default_context") as context:
                context.return_value.wrap_socket.side_effect = exc
                tcp, tls, peer = probe.probe_tcp_tls(HOST, 1)
                self.assertEqual((tcp["status"], tls["status"], peer), ("success", status, ADDR[-1]))
                self.assertEqual(tcp["address"], tls["address"])
                self.assertEqual((tcp["path"], tls["path"]), ("direct", "direct"))
                context.return_value.wrap_socket.assert_called_once_with(raw.return_value, server_hostname=HOST)
                raw.return_value.close.assert_called_once()

    def test_later_tcp_failure_cannot_erase_established_connection(self):
        second = (*ADDR[:-1], ("192.0.2.2", 443))
        first_raw, second_raw = Mock(), Mock()
        second_raw.connect.side_effect = OSError()
        with patch.object(probe, "resolve_addresses", return_value=[ADDR, second]), patch.object(probe.socket, "socket", side_effect=[first_raw, second_raw]), patch.object(probe.ssl, "create_default_context") as context:
            context.return_value.wrap_socket.side_effect = ConnectionResetError()
            tcp, tls, peer = probe.probe_tcp_tls(HOST, 1)
            self.assertEqual((tcp["status"], tls["status"], peer), ("success", "connection_error", ADDR[-1]))

    def test_explicit_proxy_connect_407_both_layers(self):
        for fn in (probe.probe_https, probe.probe_websocket):
            raw = FakeSocket(chunks=[b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"])
            with patch.object(probe.socket, "create_connection", return_value=raw) as connect, patch.object(probe.ssl, "create_default_context") as ctx:
                result = fn(HOST, 1, PROXY)
            self.assertEqual((result["status"], result["status_code"], result["path"]), ("proxy_auth_error", 407, "proxy"))
            connect.assert_called_once_with(("127.0.0.1", 7897), timeout=1)
            self.assertIn(b"CONNECT example.test:443", raw.sent[0])
            ctx.assert_not_called()
            self.assertTrue(raw.closed)

    def test_https_direct_and_proxy_path_not_environment_dependent(self):
        for proxy_url, target, path in ((None, (HOST, 443), "direct"), (PROXY, ("127.0.0.1", 7897), "proxy")):
            raw = FakeSocket(chunks=[b"HTTP/1.1 200 Connection established\r\n\r\n"] if proxy_url else [])
            tls = FakeSocket(chunks=[b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"])
            with patch.dict("os.environ", {"NO_PROXY":"*", "HTTPS_PROXY":"http://other.test:8999"}), patch.object(probe.socket, "create_connection", return_value=raw) as connect, patch.object(probe.ssl, "create_default_context") as ctx:
                ctx.return_value.wrap_socket.return_value = tls
                result = probe.probe_https(HOST, 1, proxy_url)
            self.assertEqual((result["status"], result["status_code"], result["path"]), ("http_error", 401, path))
            connect.assert_called_once_with(target, timeout=1)
            self.assertTrue(tls.sent[0].startswith(b"HEAD / HTTP/1.1"))

    def test_invalid_proxy_path_never_dial(self):
        for proxy_url in ("ftp://host:80", "https://host:443", "http://u:p@host:80", "http://host:80/path", "http://host:80?x=1", "http://host:99999", "http://host", "http://host:80\r\n"):
            with self.subTest(proxy=proxy_url), patch.object(probe.socket, "create_connection") as connect:
                self.assertEqual(probe.probe_https(HOST, 1, proxy_url)["status"], "invalid_proxy")
                self.assertEqual(probe.probe_websocket(HOST, 1, proxy_url)["status"], "invalid_proxy")
                connect.assert_not_called()
        for path in ("https://example.test/", "//other.test/", "/bad\r\nInjected: yes", "/bad path", "/a#fragment", "/%0d%0a", "/%zz"):
            with self.subTest(path=path), patch.object(probe.socket, "create_connection") as connect:
                self.assertEqual(probe.probe_websocket(HOST, 1, None, path)["status"], "invalid_path")
                connect.assert_not_called()

    def _ws(self, response, chunks=(), proxy_url=None):
        tls = FakeSocket(response=response, chunks=chunks)
        raw = FakeSocket()
        with patch.object(probe, "_connect", return_value=(raw, tls)), patch.object(probe.select, "select", side_effect=idle_select):
            result = probe.probe_websocket(HOST, 1, proxy_url, hold_seconds=0.002)
        self.assertTrue(tls.closed)
        self.assertTrue(raw.closed)
        return result, tls.sent[0]

    def test_upgrade_requires_random_nonce_and_correct_accept(self):
        first, req1 = self._ws(upgrade)
        second, req2 = self._ws(upgrade, proxy_url=PROXY)
        self.assertEqual((first["status"], second["status"]), ("success", "success"))
        self.assertEqual((first["path"], second["path"]), ("direct", "proxy"))
        self.assertGreaterEqual(first["connected_for_ms"], 2)
        get_key = lambda r: next(x.partition(b": ")[2] for x in r.split(b"\r\n") if x.startswith(b"Sec-WebSocket-Key"))
        self.assertNotEqual(get_key(req1), get_key(req2))
        self.assertEqual(len(base64.b64decode(get_key(req1), validate=True)), 16)

    def test_bare_truncated_or_invalid_upgrade_never_succeeds(self):
        responses = [
            lambda req: b"HTTP/1.1 101 Switching Protocols",
            lambda req: b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
            lambda req: upgrade(req, accept=False),
            lambda req: upgrade(req, connection=b"keep-alive"),
            lambda req: upgrade(req, header_end=b"\r\n"),
            lambda req: upgrade(req).replace(b"Upgrade: websocket", b"Upgrade: not-websocket"),
            lambda req: upgrade(req).replace(b"HTTP/1.1", b"HTTP/1.0"),
            lambda req: upgrade(req, header_end=b"\r\n bad-header\r\n\r\n"),
        ]
        for fn in responses:
            with self.subTest(fn=fn):
                r, _ = self._ws(fn)
                self.assertNotEqual(r["status"], "success")

    def test_early_close_in_header_tail_and_split_frames(self):
        for response, chunks in [
            (lambda req: upgrade(req, b"\x88\x00"), []),
            (lambda req: upgrade(req, b"\x88"), [b"\x00"]),
            (upgrade, [b""]),
            (upgrade, [ConnectionResetError()]),
            (lambda req: upgrade(req, b"\x81\x04abc"), []),
        ]:
            with self.subTest(chunks=chunks):
                r, _ = self._ws(response, chunks)
                self.assertNotEqual(r["status"], "success")
                self.assertEqual(r.get("status_code"), 101)

    def test_valid_server_frame_then_quiet_hold(self):
        r, _ = self._ws(lambda req: upgrade(req, b"\x81\x02ok"))
        self.assertEqual(r["status"], "success")


if __name__ == "__main__":
    unittest.main()
