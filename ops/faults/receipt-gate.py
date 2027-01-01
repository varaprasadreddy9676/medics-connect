"""Synthetic receipt-only HTTPS fault gate for first-commit response loss and recovery."""
import hashlib
from http.client import HTTPSConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import socket
import ssl
import threading


CONTROL_HOST = "control"
CONTROL_PORT = 8444
RESULT_PATH = re.compile(r"/api/v1/results/[0-9a-f-]{36}/revisions/[1-9][0-9]{0,8}\Z")
RECEIPT_PATH = "/api/v1/consumer-receipts"
STATE = Path("/fault-state")
LOCK = threading.Lock()


def record(name, data):
    pending = STATE / (name + ".tmp")
    pending.write_text(json.dumps(data, separators=(",", ":")))
    os.replace(pending, STATE / name)


class Gate(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if RESULT_PATH.fullmatch(self.path) is None:
            self.reply(404)
            return
        self.forward(None)

    def do_POST(self):
        size = self.headers.get("Content-Length", "")
        if self.path != RECEIPT_PATH or not size.isascii() or not size.isdigit() or len(size) > 4:
            self.reply(400)
            return
        if not 0 < int(size) <= 4096 or self.headers.get_content_type() != "application/json":
            self.reply(400)
            return

        raw = self.rfile.read(int(size))
        if len(raw) != int(size):
            self.reply(400)
            return

        with LOCK:
            if not (STATE / "allow-receipts").is_file():
                record("delay-observed.json", {"response": 503})
                self.reply(503, retry_after="1")
                return
            self.forward(raw)

    def forward(self, body):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer ") or len(auth) > 8192:
            self.reply(401)
            return
        upstream = HTTPSConnection(CONTROL_HOST, CONTROL_PORT, context=UPSTREAM_TLS, timeout=8)
        try:
            headers = {"Authorization": auth, "Accept": "application/json"}
            if body is not None:
                headers["Content-Type"] = "application/json"
            upstream.request(self.command, self.path, body=body, headers=headers)
            response = upstream.getresponse()
            data = response.read(72 * 1024 + 1)
            if len(data) > 72 * 1024:
                self.reply(502)
                return
            if body is not None and response.status in (200, 201):
                payload_digest = hashlib.sha256(body).hexdigest()
                marker = STATE / "response-dropped.json"
                if not marker.exists():
                    if response.status != 201:
                        self.reply(502)
                        return
                    record("response-dropped.json", {"bodySha256": payload_digest, "upstreamStatus": 201})
                    # The real Control API committed first. The consumer receives no HTTP response.
                    self.close_connection = True
                    try:
                        self.connection.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    return
                first = json.loads(marker.read_text())
                if response.status != 200 or payload_digest != first["bodySha256"]:
                    self.reply(502)
                    return
                record("replay-confirmed.json", {"bodySha256": payload_digest, "upstreamStatus": 200})
            self.reply(response.status, data, response.getheader("Content-Type"),
                       response.getheader("Retry-After"))
        except (OSError, HTTPException):
            self.reply(503, retry_after="1")
        finally:
            upstream.close()

    def reply(self, status, data=b"", content_type="application/json", retry_after=None):
        self.send_response_only(status)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", content_type or "application/json")
        if retry_after is not None and retry_after.isdigit():
            self.send_header("Retry-After", retry_after)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    def log_message(self, *_):
        # Synthetic fixture paths and authenticated request headers are never logged.
        pass


if __name__ == "__main__":
    UPSTREAM_TLS = ssl.create_default_context(cafile="/tls/ca.pem")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain("/tls/server.pem", "/tls/server.key")
    with ThreadingHTTPServer(("0.0.0.0", 8445), Gate) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        server.serve_forever()
