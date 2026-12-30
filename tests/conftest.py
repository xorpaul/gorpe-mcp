import os
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import server  # noqa: E402


@pytest.fixture(scope="session")
def client_cert(tmp_path_factory):
    """A throwaway self-signed cert, used for both sides of the TLS connection."""
    d = tmp_path_factory.mktemp("tls")
    cert, key = str(d / "cert.pem"), str(d / "key.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
         "-keyout", key, "-out", cert], check=True, capture_output=True)
    return cert, key


class _Gorpe(BaseHTTPRequestHandler):
    """Minimal gorpe daemon: echoes command and arg, `check_slow` waits before it answers."""

    def _answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        arg = urllib.parse.parse_qs(body).get("arg1", [""])[0]
        command = self.path.lstrip("/")
        if command == "check_slow":
            time.sleep(float(arg))
        if command == "check_garbage":
            payload, ctype = b"{not json", "application/json"
        elif command == "check_legacy":
            payload, ctype = b"legacy output\nResult Code: 1\n", "text/plain"
        else:
            payload = ('{"exit_code": 0, "output": "%s|%s\\n"}' % (command, arg)).encode()
            ctype = "application/json"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        try:
            self.wfile.write(payload)
        except OSError:
            pass

    do_GET = do_POST = _answer

    def log_message(self, *args):
        pass


class _QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


@pytest.fixture
def gorpe(client_cert, monkeypatch):
    """A TLS gorpe daemon on 127.0.0.1; server.py is pointed at its port."""
    httpd = _QuietServer(("127.0.0.1", 0), _Gorpe)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*client_cert)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    monkeypatch.setattr(server, "GORPE_PORT", httpd.server_address[1])
    monkeypatch.setattr(server, "_cert", client_cert[0])
    monkeypatch.setattr(server, "_key", client_cert[1])
    yield httpd
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture
def silent_port(client_cert, monkeypatch):
    """A port that accepts TCP connections but never answers the TLS handshake."""
    with socket.create_server(("127.0.0.1", 0)) as s:
        monkeypatch.setattr(server, "GORPE_PORT", s.getsockname()[1])
        monkeypatch.setattr(server, "_cert", client_cert[0])
        monkeypatch.setattr(server, "_key", client_cert[1])
        yield s
