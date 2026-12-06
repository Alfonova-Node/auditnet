"""Signed HTTP transport for AuditNet neurons (2026 bittensor stack).

The 11.x SDK publishes endpoints on chain but does not implement the neuron
networking layer ("running the actual axon service is up to the caller").
This module is that layer for AuditNet: a stdlib HTTP server/client where
every message is a JSON payload signed by the sender's hotkey keypair.

Envelope: {"payload": {...}, "hotkey": ss58, "nonce": int, "signature": hex}
Signature covers b"auditnet:" + json(payload, sort_keys) + str(nonce).
"""

import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional, Tuple

from bittensor_core import Keypair

PREFIX = b"auditnet:"


def sign_payload(keypair: Keypair, payload: Dict[str, Any]) -> Dict[str, Any]:
    nonce = int(time.time() * 1000)
    body = PREFIX + json.dumps(payload, sort_keys=True).encode() + str(nonce).encode()
    return {
        "payload": payload,
        "hotkey": keypair.ss58_address,
        "nonce": nonce,
        "signature": keypair.sign(body).hex(),
    }


def verify_envelope(env: Dict[str, Any]) -> Tuple[bool, Optional[Keypair]]:
    try:
        kp = Keypair(ss58_address=env["hotkey"])
        body = (
            PREFIX
            + json.dumps(env["payload"], sort_keys=True).encode()
            + str(env["nonce"]).encode()
        )
        ok = kp.verify(body, bytes.fromhex(env["signature"]))
        # replay guard: nonce must be recent (5 min window)
        recent = abs(int(time.time() * 1000) - int(env["nonce"])) < 300_000
        return ok and recent, kp
    except Exception:
        return False, None


def serve(port: int, handler_fn: Callable[[Dict[str, Any]], Dict[str, Any]]) -> ThreadingHTTPServer:
    """Run a signed-JSON HTTP server; handler_fn(payload)->response payload."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length)
            try:
                env = json.loads(raw)
                ok, _kp = verify_envelope(env)
                if not ok:
                    return self._send(401, {"error": "invalid signature"})
                resp = handler_fn(env["payload"])
                self._send(200, resp)
            except Exception as e:  # noqa: BLE001
                self._send(500, {"error": str(e)})

        def _send(self, code: int, obj: Dict[str, Any]) -> None:
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):  # silence
            pass

    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    return srv


def post(url: str, env: Dict[str, Any], timeout: int = 30) -> Dict[str, Any]:
    import urllib.request

    data = json.dumps(env).encode()
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())
