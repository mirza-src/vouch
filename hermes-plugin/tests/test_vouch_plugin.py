"""Unit tests for the Vouch Hermes plugin."""

from __future__ import annotations

import importlib.util
import json
import os
import socket
import sys
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

PLUGIN_DIR = Path(__file__).resolve().parent.parent
INIT_PATH = PLUGIN_DIR / "__init__.py"

_SPEC = importlib.util.spec_from_file_location("vouch_hermes_plugin", INIT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
vouch_plugin = importlib.util.module_from_spec(_SPEC)
sys.modules["vouch_hermes_plugin"] = vouch_plugin
_SPEC.loader.exec_module(vouch_plugin)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class _FakeVouchHandler(BaseHTTPRequestHandler):
    requests_log: list[dict] = []
    status_override: dict[str, int] = {}

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        self.requests_log.append(
            {
                "method": "GET",
                "path": parsed.path,
                "query": urllib.parse.parse_qs(parsed.query),
                "auth": self.headers.get("Authorization"),
            }
        )
        if parsed.path in self.status_override:
            code = self.status_override[parsed.path]
            self._send_json(code, {"error": f"forced {code}"})
            return

        if parsed.path == "/api/v1/pending":
            self._send_json(
                200,
                {
                    "pending": [
                        {
                            "id": "req-1",
                            "capability": "git",
                            "operation": "push",
                            "target": "origin/main",
                            "summary": "Push commit to main",
                        }
                    ]
                },
            )
            return

        if parsed.path == "/api/v1/audit":
            limit = int(urllib.parse.parse_qs(parsed.query).get("limit", ["20"])[0])
            self._send_json(
                200,
                {
                    "entries": [
                        {"id": f"req-{i}", "decision": "allow"}
                        for i in range(1, min(limit, 3) + 1)
                    ]
                },
            )
            return

        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body_raw = self.rfile.read(length).decode("utf-8") if length else "{}"
        body = json.loads(body_raw)
        parsed = urllib.parse.urlparse(self.path)
        self.requests_log.append(
            {
                "method": "POST",
                "path": parsed.path,
                "auth": self.headers.get("Authorization"),
                "body": body,
            }
        )
        if parsed.path.startswith("/api/v1/pending/") and parsed.path.endswith("/decide"):
            req_id = urllib.parse.unquote(
                parsed.path[len("/api/v1/pending/") : -len("/decide")]
            )
            self._send_json(
                200,
                {
                    "id": req_id,
                    "decision": body.get("decision"),
                    "reason": body.get("reason", ""),
                },
            )
            return

        self._send_json(404, {"error": "not found"})


class TestVouchPlugin(unittest.TestCase):
    server: ThreadingHTTPServer
    thread: threading.Thread
    base_url: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeVouchHandler)
        port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        _FakeVouchHandler.requests_log = []
        _FakeVouchHandler.status_override = {}
        self.env_patcher = mock.patch.dict(
            os.environ,
            {
                "VOUCH_API_URL": self.base_url,
                "VOUCH_API_TOKEN": "secret-token",
            },
            clear=False,
        )
        self.env_patcher.start()

    def tearDown(self) -> None:
        self.env_patcher.stop()

    def test_list_pending(self) -> None:
        res = vouch_plugin.vouch_list_pending()
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["pending"]), 1)
        self.assertEqual(res["pending"][0]["id"], "req-1")
        self.assertEqual(_FakeVouchHandler.requests_log[0]["auth"], "Bearer secret-token")

    def test_decide_approve(self) -> None:
        res = vouch_plugin.vouch_decide("req/1", "approve", reason="looks safe")
        self.assertTrue(res["ok"])
        self.assertEqual(res["id"], "req/1")
        self.assertEqual(res["decision"], "allow")
        self.assertEqual(res["reason"], "looks safe")
        recorded = _FakeVouchHandler.requests_log[0]
        self.assertEqual(recorded["path"], "/api/v1/pending/req%2F1/decide")
        self.assertEqual(recorded["body"], {"decision": "allow", "reason": "looks safe"})

    def test_decide_deny(self) -> None:
        res = vouch_plugin.vouch_decide("req-2", "deny", reason="unexpected push")
        self.assertTrue(res["ok"])
        self.assertEqual(res["decision"], "deny")
        self.assertEqual(res["reason"], "unexpected push")

    def test_decide_validation_errors(self) -> None:
        empty_id = vouch_plugin.vouch_decide("  ", "allow")
        self.assertFalse(empty_id["ok"])
        bad_decision = vouch_plugin.vouch_decide("req-1", "maybe")
        self.assertFalse(bad_decision["ok"])
        self.assertEqual(_FakeVouchHandler.requests_log, [])

    def test_audit_default_and_custom_limit(self) -> None:
        default_res = vouch_plugin.vouch_audit()
        self.assertTrue(default_res["ok"])
        self.assertEqual(_FakeVouchHandler.requests_log[0]["query"], {"limit": ["20"]})

        custom_res = vouch_plugin.vouch_audit(limit=2)
        self.assertTrue(custom_res["ok"])
        self.assertEqual(len(custom_res["entries"]), 2)
        self.assertEqual(_FakeVouchHandler.requests_log[1]["query"], {"limit": ["2"]})

    def test_audit_invalid_limit(self) -> None:
        res = vouch_plugin.vouch_audit(limit=0)
        self.assertFalse(res["ok"])
        self.assertEqual(_FakeVouchHandler.requests_log, [])

    def test_http_error(self) -> None:
        _FakeVouchHandler.status_override["/api/v1/pending"] = 401
        res = vouch_plugin.vouch_list_pending()
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], 401)
        self.assertIn("401", res["error"])

    def test_unreachable_broker(self) -> None:
        closed_port = _find_free_port()
        with mock.patch.dict(
            os.environ,
            {"VOUCH_API_URL": f"http://127.0.0.1:{closed_port}"},
        ):
            res = vouch_plugin.vouch_list_pending(timeout=1.0)
        self.assertFalse(res["ok"])
        self.assertIn("unreachable", res["error"])

    def test_register_hook(self) -> None:
        registered: dict[str, dict] = {}

        class FakeCtx:
            config = {"api_url": self.base_url, "api_token_env": "VOUCH_API_TOKEN"}

            def register_tool(self, *, name, toolset, schema, handler) -> None:
                registered[name] = {
                    "toolset": toolset,
                    "schema": schema,
                    "handler": handler,
                }

        vouch_plugin.register(FakeCtx())
        self.assertEqual(
            set(registered.keys()),
            {"vouch_list_pending", "vouch_decide", "vouch_audit"},
        )
        payload = json.loads(registered["vouch_list_pending"]["handler"]())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["pending"][0]["id"], "req-1")


if __name__ == "__main__":
    unittest.main()
