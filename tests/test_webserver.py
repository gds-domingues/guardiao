import io
import json
import socket
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.client import HTTPConnection
from threading import Thread
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

from guardiao import webserver


class WebserverTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = Mock(return_value={"ação": "conexão permitida"})
        self.server, url = webserver.make_server(self.snapshot, 0)
        self.addCleanup(self.server.server_close)
        self.url = urlsplit(url)
        self.origin = f"http://{self.url.netloc}"
        self.auth = ("Authorization", f"Bearer {self.url.fragment}")
        worker = Thread(target=self.server.serve_forever, args=(0.01,), daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(self.server.shutdown)

    def request(self, path="/api/snapshot", *, method="GET", headers=(), host=True):
        conn = HTTPConnection(*self.server.server_address, timeout=3)
        try:
            conn.putrequest(method, path, skip_host=not host)
            for key, value in headers:
                conn.putheader(key, value)
            conn.endheaders()
            response = conn.getresponse()
            data = response.read()
        finally:
            conn.close()
        self.assertEqual(response.getheader("Cache-Control"), "no-store")
        self.assertEqual(response.getheader("X-Content-Type-Options"), "nosniff")
        self.assertEqual(response.getheader("Referrer-Policy"), "no-referrer")
        self.assertIsNone(response.getheader("Access-Control-Allow-Origin"))
        csp = response.getheader("Content-Security-Policy")
        self.assertIn("default-src 'none'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("connect-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertNotIn(self.url.fragment, response.reason + str(response.headers))
        self.assertNotIn(self.url.fragment.encode(), data)
        return response.status, response.headers, data

    def test_loopback_port_and_new_token_per_server(self):
        self.assertEqual(self.server.server_address, ("127.0.0.1", self.url.port))
        self.assertGreater(self.url.port, 0)
        self.assertEqual(self.url.geturl(), f"http://127.0.0.1:{self.url.port}/#{self.url.fragment}")
        self.assertRegex(self.url.fragment, r"^[A-Za-z0-9_-]{43}$")
        other, url = webserver.make_server(self.snapshot, 0)
        with other:
            self.assertNotEqual(urlsplit(url).fragment, self.url.fragment)
        for port in (-1, 65536, True):
            with self.assertRaises(ValueError):
                webserver.make_server(self.snapshot, port)

    def test_port_already_in_use(self):
        with self.assertRaises(OSError):
            other, _ = webserver.make_server(self.snapshot, self.url.port)
            other.server_close()

    def test_idle_connection_times_out(self):
        with patch.object(self.server.RequestHandlerClass, "timeout", 0.1):
            with socket.create_connection(self.server.server_address, timeout=3) as idle:
                self.assertEqual(idle.recv(1), b"")

    def test_get_fresh_json_in_utf8_with_or_without_local_origin(self):
        for headers in ((self.auth,), (self.auth, ("Origin", self.origin))):
            status, meta, data = self.request(headers=headers)
            self.assertEqual(status, 200)
            self.assertEqual(meta.get_content_type(), "application/json")
            self.assertEqual(meta.get_content_charset(), "utf-8")
            self.assertEqual(int(meta["Content-Length"]), len(data))
            self.assertIn("ação".encode(), data)
            self.assertEqual(json.loads(data), self.snapshot.return_value)
        self.assertEqual(self.snapshot.call_count, 2)

    def test_missing_wrong_and_duplicate_credentials(self):
        for headers in ((), (("Authorization", "Bearer inválido"),),
                        (("Authorization", self.url.fragment),), (self.auth, self.auth),
                        (("Cookie", self.auth[1]),)):
            status, meta, data = self.request(headers=headers)
            self.assertEqual((status, data), (401, b""))
            self.assertEqual(meta["WWW-Authenticate"], "Bearer")
        self.snapshot.assert_not_called()

    def test_host_origin_and_duplicates_checked_even_with_token(self):
        host = ("Host", self.url.netloc)
        origin = ("Origin", self.origin)
        for headers in ((), (("Host", "localhost"),), (host, host),
                        (host, ("Origin", "https://example.org")), (host, ("Origin", "null")),
                        (host, ("Origin", self.origin + "0")), (host, origin, origin)):
            self.assertEqual(self.request(headers=(*headers, self.auth), host=False)[0], 403)
        self.assertEqual(self.request("/", headers=(("Origin", "https://example.org"),))[0], 403)
        self.snapshot.assert_not_called()

    def test_bundled_assets_available_after_installation(self):
        for path, marker in (("/", b"/app.js"), ("/app.js", b"/api/snapshot"),
                             ("/style.css", b".chart"), ("/icon.svg", b"<svg")):
            status, _, data = self.request(path)
            self.assertEqual(status, 200)
            self.assertIn(marker, data)

    @patch.object(webserver, "_WEB")
    def test_only_exact_asset_names_are_public(self, web):
        for path, name, mime in (("/", "index.html", "text/html"),
                                 ("/app.js", "app.js", "text/javascript"),
                                 ("/style.css", "style.css", "text/css"),
                                 ("/icon.svg", "icon.svg", "image/svg+xml")):
            web.__truediv__.return_value.read_bytes.return_value = name.encode()
            status, meta, data = self.request(path)
            web.__truediv__.assert_called_with(name)
            self.assertEqual((status, meta.get_content_type(), data), (200, mime, name.encode()))
        web.reset_mock()
        for path in ("/index.html", "/app.js?x", "//app.js", "/../cli.py", "/%2e%2e/cli.py",
                     "/api/snapshot/", "//api/snapshot", f"/api/snapshot?token={self.url.fragment}"):
            self.assertEqual(self.request(path, headers=(self.auth,))[0], 404)
        web.__truediv__.assert_not_called()
        self.snapshot.assert_not_called()

    def test_read_only(self):
        for method in ("HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE"):
            status, meta, data = self.request(method=method, headers=(self.auth,))
            self.assertEqual((status, meta["Allow"], data), (405, "GET", b""))
        self.snapshot.assert_not_called()

    def test_no_logs_or_error_details(self):
        self.snapshot.side_effect = [RuntimeError("segredo local"), {"erro": float("nan")}, {}]
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            self.assertEqual(self.request(method=self.url.fragment)[0], 405)
            self.assertEqual(self.request("/" + self.url.fragment)[0], 404)
            for _ in range(2):
                status, meta, data = self.request(headers=(self.auth,))
                self.assertEqual((status, data), (503, b""))
                self.assertNotIn("segredo local", str(meta))
            self.assertEqual(self.request(headers=(self.auth,))[0], 200)
        self.assertEqual(output.getvalue(), "")
