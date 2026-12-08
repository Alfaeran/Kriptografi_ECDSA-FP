from __future__ import annotations

import base64
import binascii
import json
import secrets
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ecdsa_demo import (
    A,
    B,
    G,
    N,
    P,
    canonical_message,
    ecdsa_sign,
    ecdsa_verify,
    point_multiply,
    point_to_hex,
)

ROOT = Path(__file__).parent
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}
PRIVATE_KEY = secrets.randbelow(N - 1) + 1
PUBLIC_KEY = point_multiply(PRIVATE_KEY)
# Fixed signing nonce for the local demo.
NONCE = secrets.randbelow(N - 1) + 1


def make_ticket(name: str, role: str) -> dict[str, Any]:
    payload: dict[str, object] = {
        "id": secrets.token_hex(4).upper(),
        "name": name,
        "role": role,
        "issued_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    r, s = ecdsa_sign(canonical_message(payload), PRIVATE_KEY, NONCE)
    return {"payload": payload, "signature": {"r": f"{r:064x}", "s": f"{s:064x}"}}


def parse_ticket(value: object) -> tuple[dict[str, object], tuple[int, int]]:
    if isinstance(value, str):
        encoded = value.strip()
        if not encoded or len(encoded) > 8192:
            raise ValueError("Encoded ticket kosong atau terlalu panjang.")
        try:
            padded = encoded + "=" * (-len(encoded) % 4)
            decoded = base64.b64decode(padded, altchars=b"-_", validate=True)
            value = json.loads(decoded)
        except (binascii.Error, json.JSONDecodeError, UnicodeDecodeError) as error:
            raise ValueError("Encoded ticket bukan Base64 URL-safe yang valid.") from error
    if not isinstance(value, dict):
        raise ValueError("Ticket harus berupa objek atau encoded ticket.")
    payload = value.get("payload")
    signature = value.get("signature")
    if not isinstance(payload, dict) or not isinstance(signature, dict):
        raise ValueError("Payload atau signature tiket tidak valid.")
    if not all(isinstance(item, str) for item in payload.values()):
        raise ValueError("Semua informasi payload harus berupa teks.")
    r_text, s_text = signature.get("r"), signature.get("s")
    if not isinstance(r_text, str) or not isinstance(s_text, str):
        raise ValueError("Signature harus memiliki nilai r dan s.")
    try:
        r, s = int(r_text, 16), int(s_text, 16)
    except ValueError as error:
        raise ValueError("Nilai r dan s harus berupa hexadecimal.") from error
    return payload, (r, s)


class TicketHandler(BaseHTTPRequestHandler):
    server_version = "ECDSA-Ticket-Lab/1.0"

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/public-key":
            self.send_json(
                200,
                {
                    "algorithm": "ECDSA",
                    "curve": "NIST P-256 / secp256r1",
                    "p": f"{P:064x}",
                    "a": f"{A:064x}",
                    "b": f"{B:064x}",
                    "n": f"{N:064x}",
                    "G": point_to_hex(G),
                    "Q": point_to_hex(PUBLIC_KEY),
                },
            )
            return

        static_file = STATIC_FILES.get(path)
        if static_file is None:
            self.send_error(404, "Not found")
            return
        filename, content_type = static_file
        data = (ROOT / "static" / filename).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            data = self.read_json()
            if path == "/api/tickets":
                self.create_ticket(data)
            elif path == "/api/access":
                self.check_access(data)
            else:
                self.send_json(404, {"error": "Endpoint tidak ditemukan."})
        except ValueError as error:
            self.send_json(400, {"error": str(error)})

    def read_json(self) -> dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as error:
            raise ValueError("Content-Length tidak valid.") from error
        if length < 1 or length > 65536:
            raise ValueError("Ukuran request tidak valid.")
        try:
            data = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise ValueError("Body harus berisi JSON yang valid.") from error
        if not isinstance(data, dict):
            raise ValueError("Body harus berupa objek JSON.")
        return data

    def create_ticket(self, data: dict[str, Any]) -> None:
        name = data.get("name")
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 32:
            raise ValueError("Nama harus berisi 1–32 karakter.")
        role = data.get("role", "guest")
        if role != "guest":
            raise ValueError("Tiket hanya bisa dibuat untuk role guest.")
        self.send_json(201, {"ticket": make_ticket(name.strip(), "guest")})

    def check_access(self, data: dict[str, Any]) -> None:
        payload, signature = parse_ticket(data.get("ticket"))
        valid = ecdsa_verify(canonical_message(payload), signature, PUBLIC_KEY)
        if not valid:
            self.send_json(403, {"error": "Signature tidak valid. Akses ditolak."})
            return
        role = payload.get("role")
        if role not in ("guest", "admin"):
            self.send_json(403, {"error": "Role tiket tidak dikenal."})
            return
        self.send_json(
            200,
            {"page": role, "name": payload.get("name", "Pengunjung"), "ticket_id": payload.get("id")},
        )

    def send_json(self, status: int, value: dict[str, Any]) -> None:
        data = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: object) -> None:
        print(f"[{self.log_date_time_string()}] {format % args}")


if __name__ == "__main__":
    address = ("127.0.0.1", 8000)
    print(f"Demo lokal tersedia di http://{address[0]}:{address[1]}")
    ThreadingHTTPServer(address, TicketHandler).serve_forever()
