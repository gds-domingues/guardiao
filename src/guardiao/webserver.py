"""Servidor de leitura do painel, restrito ao loopback IPv4."""

import json
import secrets
import socket
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path
from threading import Lock


_WEB = Path(__file__).with_name("web")
_ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/icon.svg": ("icon.svg", "image/svg+xml"),
}
_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; worker-src 'none'; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'"
)


class _Server(ThreadingHTTPServer):
    # No Windows, SO_REUSEADDR permite que outra instância ocupe a mesma porta.
    allow_reuse_address = not hasattr(socket, "SO_EXCLUSIVEADDRUSE")

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def __init__(self, snapshot: Callable[[], dict], port: int, token: str):
        super().__init__(("127.0.0.1", port), _Handler)
        self.host = f"127.0.0.1:{self.server_port}"
        self.origin = f"http://{self.host}"
        self.authorization = f"Bearer {token}"
        self.snapshot = snapshot
        self.lock = Lock()

    def handle_error(self, request, client_address):
        # Uma conexão interrompida não deve imprimir traceback no terminal.
        pass


class _Handler(BaseHTTPRequestHandler):
    server: _Server
    timeout = 5

    def log_message(self, format, *args):
        # Nem a URL recebida nem os cabeçalhos devem ir para logs.
        pass

    def _reply(self, code: int, body: bytes = b"", mime: str = "text/plain") -> None:
        self.send_response_only(code)
        self.send_header("Date", self.date_time_string())
        self.send_header("Connection", "close")
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", _CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        if code == 401:
            self.send_header("WWW-Authenticate", "Bearer")
        elif code == 405:
            self.send_header("Allow", "GET")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def send_error(self, code, message=None, explain=None):
        # O erro padrão pode ecoar a linha da requisição. Aceitamos somente GET.
        self._reply(405 if code == 501 else code)

    def do_GET(self):
        if self.request_version not in ("HTTP/1.0", "HTTP/1.1"):
            return self._reply(400)
        if self.headers.get_all("Host") != [self.server.host]:
            return self._reply(403)
        origins = self.headers.get_all("Origin")
        if origins is not None and origins != [self.server.origin]:
            return self._reply(403)

        # self.path pode ter barras iniciais normalizadas pelo http.server.
        path = self.requestline.split()[1]
        if path == "/api/snapshot":
            return self._snapshot()
        if path not in _ASSETS:
            return self._reply(404)
        name, mime = _ASSETS[path]
        try:
            body = (_WEB / name).read_bytes()
        except OSError:
            return self._reply(500)
        self._reply(200, body, mime)

    def _snapshot(self):
        credentials = self.headers.get_all("Authorization", [])
        if (len(credentials) != 1 or not credentials[0].isascii()
                or not secrets.compare_digest(credentials[0], self.server.authorization)):
            return self._reply(401)
        try:
            # Pré-conexões do navegador são independentes, mas a coleta é serial.
            with self.server.lock:
                data = self.server.snapshot()
                body = json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except Exception:
            # Falhas da coleta podem conter dados da máquina ou caminhos locais.
            return self._reply(503)
        self._reply(200, body, "application/json; charset=utf-8")


def make_server(snapshot: Callable[[], dict], port: int) -> tuple[HTTPServer, str]:
    """Criar o servidor e a URL com token por sessão. Porta zero pede uma porta livre."""
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError("a porta deve ser um inteiro de 0 a 65535")
    token = secrets.token_urlsafe(32)
    server = _Server(snapshot, port, token)
    return server, f"{server.origin}/#{token}"
