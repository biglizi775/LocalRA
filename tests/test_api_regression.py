"""LocalRA backend API regression tests.

Uses a temporary data directory and an ephemeral port. Does not touch the
workspace database or port 4175.
"""

from __future__ import annotations

import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import quote


ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable
TEST_API_KEY = "test-key-not-real-xxxx"
DEFAULT_USERNAME = "operator"
SESSION_COOKIE = "localra_session"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _request(
    url: str,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 8.0,
) -> tuple[int, dict[str, str], Any]:
    body = None if payload is None else json.dumps(payload).encode("utf-8")
    req_headers = {"Accept": "application/json"}
    if body is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    request = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
            parsed: Any
            if raw:
                try:
                    parsed = json.loads(raw.decode("utf-8"))
                except json.JSONDecodeError:
                    parsed = raw.decode("utf-8", errors="replace")
            else:
                parsed = None
            return int(response.status), {k.lower(): v for k, v in response.headers.items()}, parsed
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        parsed = None
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                parsed = raw.decode("utf-8", errors="replace")
        return int(exc.code), {k.lower(): v for k, v in exc.headers.items()}, parsed


def _cookie_value(set_cookie: str, name: str) -> str:
    for part in str(set_cookie or "").split(";"):
        item = part.strip()
        prefix = f"{name}="
        if item.lower().startswith(prefix.lower()):
            return item.split("=", 1)[1].strip()
    return ""


class LocalRAServer:
    def __init__(self, data_dir: Path, extra_env: dict[str, str] | None = None) -> None:
        self.data_dir = data_dir
        self.port = _free_port()
        if self.port == 4175:
            self.port = _free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self._session_id = ""
        env = os.environ.copy()
        env["LOCALRA_DATA_DIR"] = str(data_dir)
        env["LOCALRA_HOST"] = "127.0.0.1"
        env["LOCALRA_PORT"] = str(self.port)
        env.pop("LOCALRA_AI_API_KEY", None)
        env.pop("ZHIPU_API_KEY", None)
        env.pop("LOCALRA_AI_BASE_URL", None)
        if extra_env:
            env.update(extra_env)
        self._stderr_chunks: list[bytes] = []
        self.proc = subprocess.Popen(
            [PYTHON, str(ROOT / "server.py")],
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self._stdout_thread = threading.Thread(
            target=self._drain_pipe,
            args=(self.proc.stdout, None),
            daemon=True,
        )
        self._stderr_thread = threading.Thread(
            target=self._drain_pipe,
            args=(self.proc.stderr, self._stderr_chunks),
            daemon=True,
        )
        self._stdout_thread.start()
        self._stderr_thread.start()
        self._wait_ready()

    def _drain_pipe(self, stream: Any, bucket: list[bytes] | None) -> None:
        if stream is None:
            return
        try:
            while True:
                chunk = stream.read(4096)
                if not chunk:
                    break
                if bucket is not None:
                    bucket.append(chunk)
        except Exception:
            return

    def _stderr_text(self) -> str:
        return b"".join(self._stderr_chunks).decode("utf-8", errors="replace")

    def _wait_ready(self) -> None:
        deadline = time.time() + 12
        last_error = ""
        while time.time() < deadline:
            if self.proc.poll() is not None:
                time.sleep(0.05)
                raise RuntimeError(f"server exited early: {self._stderr_text()}")
            try:
                status, _, payload = _request(self.base + "/api/health", timeout=1.0)
                if status == 200 and isinstance(payload, dict) and payload.get("ok") is True:
                    return
            except Exception as exc:  # noqa: BLE001 - startup wait
                last_error = str(exc)
            time.sleep(0.1)
        self.stop()
        raise RuntimeError(f"server did not become ready: {last_error}")

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        if self.proc.stdout:
            self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()
        self._stdout_thread.join(timeout=1)
        self._stderr_thread.join(timeout=1)

    def password(self) -> str:
        path = self.data_dir / "operator.password"
        return path.read_text(encoding="utf-8").strip()

    def login(
        self,
        username: str = DEFAULT_USERNAME,
        password: str | None = None,
    ) -> tuple[int, dict[str, str], Any, str]:
        status, headers, payload = _request(
            self.base + "/api/auth/login",
            method="POST",
            payload={
                "username": username,
                "password": self.password() if password is None else password,
            },
        )
        session_id = _cookie_value(headers.get("set-cookie", ""), SESSION_COOKIE)
        return status, headers, payload, session_id

    def session_id(self) -> str:
        if self._session_id:
            return self._session_id
        status, _, payload, session_id = self.login()
        if status != 200 or not session_id:
            raise RuntimeError(f"login failed: status={status} payload={payload!r}")
        self._session_id = session_id
        return self._session_id

    def auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.session_id()}"}

    def cookie_headers(self) -> dict[str, str]:
        return {"Cookie": f"{SESSION_COOKIE}={self.session_id()}"}


def _message_meta(item: dict[str, Any]) -> dict[str, Any]:
    meta = item.get("meta")
    if isinstance(meta, str):
        try:
            meta = json.loads(meta)
        except json.JSONDecodeError:
            meta = {}
    return meta if isinstance(meta, dict) else {}


class MockAnthropicModel:
    """Scripted Anthropic-compatible model used by the agent-loop tests."""

    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self.responses = list(responses)
        self.bodies: list[str] = []
        self.request_count = 0
        self.lock = threading.Lock()
        self.port = _free_port()
        handler = self._make_handler()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", self.port), handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                body = raw.decode("utf-8", errors="replace")
                with owner.lock:
                    owner.bodies.append(body)
                    owner.request_count += 1
                    index = owner.request_count - 1
                    if index < len(owner.responses):
                        payload = owner.responses[index]
                    else:
                        payload = {
                            "id": f"msg_overflow_{owner.request_count}",
                            "content": [{"type": "text", "text": "结论：研判结束。"}],
                            "stop_reason": "end_turn",
                        }
                data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        return Handler

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/anthropic"

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


def _seed_legacy_db(db_path: Path, *, with_ai_config: bool, api_key: str = "") -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE incidents (
          id TEXT PRIMARY KEY,
          title TEXT NOT NULL,
          host TEXT NOT NULL DEFAULT '',
          severity TEXT NOT NULL CHECK(severity IN ('high','medium','low')),
          status TEXT NOT NULL DEFAULT 'pending',
          status_text TEXT NOT NULL DEFAULT '待处置',
          description TEXT NOT NULL DEFAULT '',
          progress INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE TABLE assets (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          kind TEXT NOT NULL,
          address TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'online',
          tags TEXT NOT NULL DEFAULT '[]',
          last_seen TEXT NOT NULL
        );
        CREATE TABLE playbooks (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          description TEXT NOT NULL DEFAULT '',
          steps TEXT NOT NULL DEFAULT '[]',
          updated_at TEXT NOT NULL
        );
        CREATE TABLE audit_log (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          event_type TEXT NOT NULL,
          actor TEXT NOT NULL DEFAULT 'local-operator',
          entity_id TEXT,
          detail TEXT NOT NULL DEFAULT '{}',
          created_at TEXT NOT NULL
        );
        CREATE TABLE evidence (
          id TEXT PRIMARY KEY,
          incident_id TEXT NOT NULL,
          name TEXT NOT NULL,
          path TEXT NOT NULL,
          size INTEGER NOT NULL DEFAULT 0,
          sha256 TEXT NOT NULL,
          source TEXT NOT NULL DEFAULT 'local-collector',
          created_at TEXT NOT NULL
        );
        """
    )
    stamp = "2026-12-01T00:00:00+00:00"
    conn.execute(
        "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?)",
        ("INC-LEGACY-0001", "旧库事件", "LEGACY-HOST", "high", "pending", "待处置", "迁移保留", 10, stamp, stamp),
    )
    conn.execute(
        "INSERT INTO assets VALUES (?,?,?,?,?,?,?)",
        ("asset-legacy", "LEGACY-HOST", "Linux 服务器", "10.0.0.8", "online", "[]", stamp),
    )
    conn.execute(
        "INSERT INTO playbooks VALUES (?,?,?,?,?)",
        ("pb-legacy", "旧剧本", "保留", "[]", stamp),
    )
    conn.execute(
        "INSERT INTO audit_log(event_type,actor,entity_id,detail,created_at) VALUES (?,?,?,?,?)",
        ("incident.created", "local-operator", "INC-LEGACY-0001", "{}", stamp),
    )
    conn.execute(
        "INSERT INTO evidence VALUES (?,?,?,?,?,?,?,?)",
        ("EVD-LEGACY-0001", "INC-LEGACY-0001", "legacy.txt", str(db_path.parent / "evidence" / "legacy.txt"), 4, "abcd", "legacy", stamp),
    )
    if with_ai_config:
        conn.execute(
            """
            CREATE TABLE ai_config (
              id INTEGER PRIMARY KEY CHECK(id = 1),
              provider TEXT NOT NULL DEFAULT 'openai-compatible',
              base_url TEXT NOT NULL DEFAULT '',
              api_key TEXT NOT NULL DEFAULT '',
              model TEXT NOT NULL DEFAULT 'glm-4.5-air',
              system_prompt TEXT NOT NULL DEFAULT '',
              temperature REAL NOT NULL DEFAULT 0.1,
              max_tokens INTEGER NOT NULL DEFAULT 1200,
              timeout_seconds INTEGER NOT NULL DEFAULT 20,
              updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT INTO ai_config(id,provider,base_url,api_key,model,system_prompt,temperature,max_tokens,timeout_seconds,updated_at) "
            "VALUES (1,'openai-compatible','','', 'glm-4.5-air', 'legacy prompt', 0.1, 1200, 20, ?)",
            (stamp,),
        )
        if api_key:
            conn.execute("UPDATE ai_config SET api_key=? WHERE id=1", (api_key,))
    conn.commit()
    conn.close()


class ApiRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="localra-test-")
        cls.data_dir = Path(cls._tmpdir.name)
        cls.server = LocalRAServer(cls.data_dir)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop()
        cls._tmpdir.cleanup()

    def test_health_is_anonymous(self) -> None:
        status, headers, payload = _request(self.server.base + "/api/health")
        self.assertEqual(status, 200)
        self.assertIsInstance(payload, dict)
        self.assertTrue(payload.get("ok"))
        self.assertIn("mode", payload)
        self.assertIn("ai", payload)
        self.assertIn("model", payload)
        self.assertEqual(int(payload.get("schema_version")), 8)
        self.assertNotEqual(headers.get("access-control-allow-origin"), "*")

    def test_static_index_is_anonymous(self) -> None:
        status, _, payload = _request(self.server.base + "/")
        self.assertEqual(status, 200)
        self.assertIsInstance(payload, str)
        self.assertTrue("LocalRA" in payload or "应急" in payload)
        status, _, payload = _request(self.server.base + "/index.html")
        self.assertEqual(status, 200)
        self.assertIsInstance(payload, str)
        self.assertTrue("LocalRA" in payload or "应急" in payload)

    def test_secret_files_are_not_served_as_static(self) -> None:
        password = self.server.password()
        secret_paths = (
            "/data/operator.password",
            "/data/agent.secret",
            "/data/ai_secret",
            "/data/localra.db",
            "/server.py",
        )
        leaked_markers = [password]
        agent_secret = self.data_dir / "agent.secret"
        if agent_secret.is_file():
            leaked_markers.append(agent_secret.read_text(encoding="utf-8").strip())
        for path in secret_paths:
            status, _, payload = _request(self.server.base + path)
            self.assertEqual(status, 404, path)
            dumped = json.dumps(payload, ensure_ascii=False) if not isinstance(payload, str) else payload
            for marker in leaked_markers:
                if marker:
                    self.assertNotIn(marker, dumped)

    def test_unauthenticated_protected_apis_are_rejected(self) -> None:
        get_paths = (
            "/api/incidents",
            "/api/agents",
            "/api/tasks",
            "/api/messages",
            "/api/tools",
            "/api/agents/rules",
            "/api/ai/config",
        )
        for path in get_paths:
            status, _, payload = _request(self.server.base + path)
            self.assertEqual(status, 401, path)
            self.assertEqual(payload, {"error": "authentication_required"}, path)

        status, _, payload = _request(
            self.server.base + "/api/tasks",
            method="POST",
            payload={"incident_id": "INC-2026-1228-0042", "action": "collect_snapshot"},
        )
        self.assertEqual(status, 401)
        self.assertEqual(payload, {"error": "authentication_required"})

    def test_password_login_success_and_failure(self) -> None:
        password_path = self.data_dir / "operator.password"
        self.assertTrue(password_path.is_file())
        password = self.server.password()
        self.assertTrue(password)

        status, _, payload = _request(
            self.server.base + "/api/auth/login",
            method="POST",
            payload={"username": DEFAULT_USERNAME, "password": "wrong-password"},
        )
        self.assertEqual(status, 401)
        self.assertEqual(payload, {"error": "invalid_credentials"})

        status, _, payload = _request(
            self.server.base + "/api/auth/login",
            method="POST",
            payload={"token": password},
        )
        self.assertEqual(status, 401)
        self.assertEqual(payload, {"error": "invalid_credentials"})

        status, headers, payload, session_id = self.server.login()
        self.assertEqual(status, 200)
        self.assertTrue(payload.get("ok"))
        self.assertTrue(payload.get("authenticated"))
        self.assertEqual(payload.get("username"), DEFAULT_USERNAME)
        self.assertEqual(payload.get("role"), "operator")
        cookie = headers.get("set-cookie", "")
        self.assertIn(f"{SESSION_COOKIE}=", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertIn("Path=/", cookie)
        self.assertTrue(session_id)
        self.assertNotEqual(session_id, password)
        dumped = json.dumps(payload, ensure_ascii=False)
        self.assertNotIn(password, dumped)
        self.assertNotIn(session_id, dumped)

        status, _, payload = _request(
            self.server.base + "/api/incidents",
            headers={"Authorization": f"Bearer {password}"},
        )
        self.assertEqual(status, 401)

        status, _, payload = _request(
            self.server.base + "/api/incidents",
            headers={"Cookie": f"{SESSION_COOKIE}={password}"},
        )
        self.assertEqual(status, 401)

    def test_auth_status_and_session_flow(self) -> None:
        status, _, payload = _request(self.server.base + "/api/auth/status")
        self.assertEqual(status, 200)
        self.assertEqual(payload.get("authenticated"), False)
        self.assertIn("username", payload)
        self.assertIn("role", payload)

        status, _, payload, session_id = self.server.login()
        self.assertEqual(status, 200)
        self.assertTrue(session_id)

        status, _, payload = _request(
            self.server.base + "/api/auth/status",
            headers={"Cookie": f"{SESSION_COOKIE}={session_id}"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload.get("authenticated"), True)
        self.assertEqual(payload.get("username"), DEFAULT_USERNAME)
        self.assertEqual(payload.get("role"), "operator")

        status, _, payload = _request(
            self.server.base + "/api/incidents",
            headers={"Cookie": f"{SESSION_COOKIE}={session_id}"},
        )
        self.assertEqual(status, 200)
        self.assertIsInstance(payload, dict)
        self.assertGreaterEqual(len(payload.get("items", [])), 1)

        status, _, payload = _request(
            self.server.base + "/api/incidents",
            headers={"Authorization": f"Bearer {session_id}"},
        )
        self.assertEqual(status, 200)
        self.assertGreaterEqual(len(payload.get("items", [])), 1)

        status, headers, _ = _request(
            self.server.base + "/api/auth/logout",
            method="POST",
            payload={},
            headers={"Cookie": f"{SESSION_COOKIE}={session_id}"},
        )
        self.assertEqual(status, 200)
        self.assertIn(f"{SESSION_COOKIE}=", headers.get("set-cookie", ""))

        status, _, payload = _request(
            self.server.base + "/api/incidents",
            headers={"Cookie": f"{SESSION_COOKIE}={session_id}"},
        )
        self.assertEqual(status, 401)

    def test_authenticated_phase1_list_apis(self) -> None:
        for path in ("/api/agents", "/api/tasks", "/api/tools"):
            status, _, payload = _request(self.server.base + path, headers=self.server.auth_headers())
            self.assertEqual(status, 200, path)
            self.assertIsInstance(payload, dict)
            self.assertIsInstance(payload.get("items"), list)

        status, _, payload = _request(
            self.server.base + "/api/messages?incident_id=INC-2026-1228-0042",
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200)
        self.assertIsInstance(payload.get("items"), list)

        status, _, payload = _request(self.server.base + "/api/agents/rules", headers=self.server.auth_headers())
        self.assertEqual(status, 200)
        self.assertIsInstance(payload, dict)
        self.assertTrue(str(payload.get("content") or ""))

    def test_ai_config_never_returns_plaintext_key(self) -> None:
        status, _, payload = _request(
            self.server.base + "/api/ai/config",
            method="PUT",
            payload={"api_key": TEST_API_KEY, "provider": "openai-compatible", "base_url": ""},
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200)
        dumped = json.dumps(payload, ensure_ascii=False)
        self.assertNotIn(TEST_API_KEY, dumped)
        self.assertNotIn("api_key", payload)
        self.assertTrue(payload.get("has_api_key"))
        self.assertTrue(str(payload.get("api_key_masked", "")).endswith(TEST_API_KEY[-4:]))

        status, _, payload = _request(self.server.base + "/api/ai/config", headers=self.server.auth_headers())
        self.assertEqual(status, 200)
        dumped = json.dumps(payload, ensure_ascii=False)
        self.assertNotIn(TEST_API_KEY, dumped)
        self.assertNotIn("api_key", payload)

        status, _, payload = _request(self.server.base + "/api/ai/status", headers=self.server.auth_headers())
        self.assertEqual(status, 200)
        dumped = json.dumps(payload, ensure_ascii=False)
        self.assertNotIn(TEST_API_KEY, dumped)
        self.assertNotIn("api_key", payload)

        conn = sqlite3.connect(self.data_dir / "localra.db")
        stored = conn.execute("SELECT api_key FROM ai_config WHERE id=1").fetchone()[0]
        conn.close()
        self.assertEqual(stored, "")
        secret_path = self.data_dir / "ai_secret"
        self.assertTrue(secret_path.is_file())
        self.assertEqual(secret_path.read_text(encoding="utf-8").strip(), TEST_API_KEY)

    def test_illegal_evidence_path_is_rejected(self) -> None:
        outside = Path(tempfile.gettempdir()) / "localra-outside-evidence.txt"
        outside.write_text("should-not-register", encoding="utf-8")
        try:
            status, _, payload = _request(
                self.server.base + "/api/evidence/register",
                method="POST",
                payload={
                    "incident_id": "INC-2026-1228-0042",
                    "name": "outside.txt",
                    "path": str(outside),
                    "sha256": "00",
                },
                headers=self.server.auth_headers(),
            )
            self.assertEqual(status, 400)
            self.assertIsInstance(payload, dict)
            self.assertIn("error", payload)
        finally:
            if outside.exists():
                outside.unlink()

        traversal = str(self.data_dir / "evidence" / ".." / "localra.db")
        status, _, payload = _request(
            self.server.base + "/api/evidence/register",
            method="POST",
            payload={
                "incident_id": "INC-2026-1228-0042",
                "name": "db",
                "path": traversal,
                "sha256": "00",
            },
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 400)

    def test_readonly_task_can_be_created(self) -> None:
        status, _, payload = _request(
            self.server.base + "/api/tasks",
            method="POST",
            payload={
                "incident_id": "INC-2026-1228-0042",
                "agent_id": "agent-local-vm",
                "action": "collect_snapshot",
            },
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 201)
        self.assertIsInstance(payload, dict)
        self.assertEqual(payload.get("action"), "collect_snapshot")
        self.assertEqual(payload.get("status"), "queued")
        task_id = payload.get("id")
        self.assertTrue(task_id)

        status, _, listed = _request(self.server.base + "/api/tasks", headers=self.server.auth_headers())
        self.assertEqual(status, 200)
        ids = {item.get("id") for item in listed.get("items", [])}
        self.assertIn(task_id, ids)

    def test_forbidden_task_actions_are_rejected(self) -> None:
        for action in ("delete_file", "shell"):
            status, _, payload = _request(
                self.server.base + "/api/tasks",
                method="POST",
                payload={
                    "incident_id": "INC-2026-1228-0042",
                    "agent_id": "agent-local-vm",
                    "action": action,
                },
                headers=self.server.auth_headers(),
            )
            self.assertEqual(status, 400, action)
            self.assertIsInstance(payload, dict)
            self.assertEqual(payload.get("status"), "rejected", action)
            self.assertEqual(payload.get("action"), action)

    def test_containment_requires_two_approvals(self) -> None:
        status, _, payload = _request(
            self.server.base + "/api/tasks",
            method="POST",
            payload={
                "incident_id": "INC-2026-1228-0042",
                "agent_id": "agent-local-vm",
                "action": "isolate_host",
            },
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 201)
        self.assertEqual(payload.get("status"), "pending_approval")
        self.assertEqual(int(payload.get("approval_count") or 0), 0)
        task_id = payload["id"]

        status, _, current = _request(
            self.server.base + f"/api/tasks/{task_id}",
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200)
        self.assertEqual(current.get("status"), "pending_approval")

        status, _, first = _request(
            self.server.base + f"/api/tasks/{task_id}/approve",
            method="POST",
            payload={},
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200)
        self.assertEqual(first.get("status"), "pending_approval")
        self.assertEqual(int(first.get("approval_count") or 0), 1)

        status, _, second = _request(
            self.server.base + f"/api/tasks/{task_id}/approve",
            method="POST",
            payload={},
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200)
        self.assertEqual(second.get("status"), "queued")
        self.assertEqual(int(second.get("approval_count") or 0), 2)

    def test_lift_isolation_requires_two_approvals(self) -> None:
        status, _, payload = _request(
            self.server.base + "/api/tasks",
            method="POST",
            payload={
                "incident_id": "INC-2026-1228-0042",
                "agent_id": "agent-local-vm",
                "action": "lift_isolation",
            },
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 201)
        self.assertEqual(payload.get("status"), "pending_approval")
        task_id = payload["id"]

        status, _, first = _request(
            self.server.base + f"/api/tasks/{task_id}/approve",
            method="POST",
            payload={},
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200)
        self.assertEqual(first.get("status"), "pending_approval")

        status, _, second = _request(
            self.server.base + f"/api/tasks/{task_id}/approve",
            method="POST",
            payload={},
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200)
        self.assertEqual(second.get("status"), "queued")

    def test_unconfirmed_action_returns_409(self) -> None:
        status, _, payload = _request(
            self.server.base + "/api/actions",
            method="POST",
            payload={"incident_id": "INC-2026-1228-0042", "action": "isolate"},
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 409)
        self.assertEqual(payload.get("status"), "confirmation_required")

        status, _, payload = _request(
            self.server.base + "/api/actions",
            method="POST",
            payload={
                "incident_id": "INC-2026-1228-0042",
                "action": "isolate",
                "confirmed": True,
                "dry_run": False,
            },
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload.get("status"), "approval_required")

    def test_collect_snapshot_dry_run_does_not_collect(self) -> None:
        evidence_dir = self.data_dir / "evidence"
        before = {p for p in evidence_dir.rglob("*")} if evidence_dir.exists() else set()
        status, _, payload = _request(
            self.server.base + "/api/actions",
            method="POST",
            payload={
                "incident_id": "INC-2026-1228-0042",
                "action": "collect_snapshot",
                "confirmed": True,
                "dry_run": True,
            },
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload.get("status"), "simulated")
        self.assertTrue(payload.get("dry_run"))
        after = {p for p in evidence_dir.rglob("*")} if evidence_dir.exists() else set()
        self.assertEqual(before, after)

    def test_cors_is_not_wildcard(self) -> None:
        status, headers, _ = _request(
            self.server.base + "/api/health",
            headers={"Origin": "http://evil.example"},
        )
        self.assertEqual(status, 200)
        self.assertNotEqual(headers.get("access-control-allow-origin"), "*")
        self.assertNotEqual(headers.get("access-control-allow-origin"), "http://evil.example")

        request = urllib.request.Request(
            self.server.base + "/api/health",
            method="OPTIONS",
            headers={"Origin": "http://evil.example"},
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            allow_origin = response.headers.get("Access-Control-Allow-Origin")
            allow_headers = response.headers.get("Access-Control-Allow-Headers", "")
        self.assertNotEqual(allow_origin, "*")
        self.assertNotEqual(allow_origin, "http://evil.example")
        self.assertIn("Content-Type", allow_headers)
        self.assertIn("Authorization", allow_headers)

        status, headers, _ = _request(
            self.server.base + "/api/health",
            headers={"Origin": self.server.base},
        )
        self.assertEqual(status, 200)
        echoed = headers.get("access-control-allow-origin")
        self.assertIn(echoed, {None, self.server.base})

    def test_audit_actor_is_operator_after_login(self) -> None:
        status, _, payload = _request(
            self.server.base + "/api/incidents",
            method="POST",
            payload={"title": "auth actor check", "severity": "low"},
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 201)
        incident_id = payload["id"]
        status, _, audit = _request(self.server.base + "/api/audit?limit=20", headers=self.server.auth_headers())
        self.assertEqual(status, 200)
        matched = [item for item in audit.get("items", []) if item.get("entity_id") == incident_id]
        self.assertTrue(matched)
        self.assertEqual(matched[0].get("actor"), "operator")

    def test_authenticated_create_incident_appears_in_list(self) -> None:
        title = "regression-create-incident"
        status, _, created = _request(
            self.server.base + "/api/incidents",
            method="POST",
            payload={
                "title": title,
                "host": "TEST-HOST",
                "severity": "high",
                "description": "created by api regression",
            },
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 201, created)
        self.assertIsInstance(created, dict)
        incident_id = created.get("id")
        self.assertTrue(incident_id)
        self.assertEqual(created.get("title"), title)
        self.assertEqual(created.get("severity"), "high")

        status, _, listed = _request(self.server.base + "/api/incidents", headers=self.server.auth_headers())
        self.assertEqual(status, 200)
        self.assertIsInstance(listed, dict)
        ids = {item.get("id") for item in listed.get("items", [])}
        self.assertIn(incident_id, ids)
        matched = [item for item in listed.get("items", []) if item.get("id") == incident_id]
        self.assertEqual(matched[0].get("title"), title)

    def test_reports_require_login(self) -> None:
        status, _, payload = _request(self.server.base + "/api/reports?incident_id=INC-2026-1228-0042")
        self.assertEqual(status, 401, payload)
        self.assertEqual(payload, {"error": "authentication_required"})

    def test_reports_return_incident_bundle(self) -> None:
        incident_id = "INC-2026-1228-0042"
        status, _, payload = _request(
            self.server.base + f"/api/reports?incident_id={incident_id}",
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200, payload)
        self.assertIsInstance(payload, dict)
        for key in ("incident", "tasks", "evidence", "messages", "timeline", "summary"):
            self.assertIn(key, payload, key)
        self.assertIsInstance(payload.get("incident"), dict)
        self.assertEqual(payload["incident"].get("id"), incident_id)
        self.assertIsInstance(payload.get("tasks"), list)
        self.assertIsInstance(payload.get("evidence"), list)
        self.assertIsInstance(payload.get("messages"), list)
        self.assertIsInstance(payload.get("timeline"), list)
        self.assertTrue(str(payload.get("summary") or "").strip())

    def test_password_change_rejects_wrong_current_password(self) -> None:
        status, _, payload = _request(
            self.server.base + "/api/auth/password",
            method="POST",
            payload={
                "current_password": "wrong-current-password",
                "new_password": "new-password-ok",
            },
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 401, payload)
        self.assertIsInstance(payload, dict)
        self.assertEqual(payload.get("error"), "invalid_credentials")

    def test_collect_logs_rejects_etc_passwd(self) -> None:
        status, _, payload = _request(
            self.server.base + "/api/tasks",
            method="POST",
            payload={
                "incident_id": "INC-2026-1228-0042",
                "agent_id": "agent-local-vm",
                "action": "collect_logs",
                "params": {"path": "/etc/passwd"},
            },
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 400, payload)
        self.assertIsInstance(payload, dict)
        self.assertEqual(payload.get("action"), "collect_logs")
        self.assertEqual(payload.get("status"), "rejected")
        self.assertNotEqual(payload.get("error"), "forbidden_action")

    def test_collect_logs_syslog_is_not_forbidden_action(self) -> None:
        status, _, payload = _request(
            self.server.base + "/api/tasks",
            method="POST",
            payload={
                "incident_id": "INC-2026-1228-0042",
                "agent_id": "agent-local-vm",
                "action": "collect_logs",
                "params": {"path": "/var/log/syslog"},
            },
            headers=self.server.auth_headers(),
        )
        self.assertIsInstance(payload, dict, payload)
        self.assertEqual(payload.get("action"), "collect_logs", payload)
        dumped = json.dumps(payload, ensure_ascii=False)
        self.assertNotIn("forbidden_action", dumped)
        self.assertNotEqual(payload.get("error"), "forbidden_action")
        self.assertNotEqual(payload.get("reason"), "forbidden_action")
        if status in {200, 201} or payload.get("status") == "queued":
            self.assertEqual(status, 201, payload)
            self.assertEqual(payload.get("status"), "queued")
        else:
            self.assertEqual(status, 400, payload)
            self.assertEqual(payload.get("status"), "rejected")
            self.assertNotEqual(payload.get("error"), "forbidden_action")

    def _agent_headers(self, agent_id: str, secret: str) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {secret}",
            "X-Agent-Id": agent_id,
        }

    def _create_enroll_token(self) -> dict[str, Any]:
        status, _, payload = _request(
            self.server.base + "/api/agents/enroll-token",
            method="POST",
            payload={},
            headers=self.server.auth_headers(),
        )
        self.assertIn(status, {200, 201}, payload)
        self.assertIsInstance(payload, dict, payload)
        self.assertTrue(str(payload.get("token") or ""), payload)
        return payload

    def _listed_agent(self, agent_id: str) -> dict[str, Any] | None:
        status, _, payload = _request(self.server.base + "/api/agents", headers=self.server.auth_headers())
        self.assertEqual(status, 200, payload)
        self.assertIsInstance(payload, dict, payload)
        for item in payload.get("items", []):
            if item.get("id") == agent_id:
                return item
        return None

    def _ensure_manual_agent(self) -> None:
        existing = self._listed_agent("agent-manual-x")
        if existing:
            return
        status, _, payload = _request(
            self.server.base + "/api/agents",
            method="POST",
            payload={
                "agent_id": "agent-manual-x",
                "secret": "s3cret-manual",
                "hostname": "manual-host",
                "address": "127.0.0.1",
                "push_port": 4176,
                "mode": "both",
            },
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 201, payload)

    def test_enroll_token_requires_auth_and_returns_install_fields(self) -> None:
        status, _, payload = _request(
            self.server.base + "/api/agents/enroll-token",
            method="POST",
            payload={},
        )
        self.assertEqual(status, 401, payload)

        created = self._create_enroll_token()
        for key in ("token", "expires_at", "install_linux", "install_windows"):
            self.assertIn(key, created, created)
        self.assertTrue(str(created.get("expires_at") or ""), created)
        self.assertIn("/agent-install.sh?token=", str(created.get("install_linux") or ""))

    def test_agent_install_script_and_files_honor_token_and_block_traversal(self) -> None:
        created = self._create_enroll_token()
        token = str(created["token"])
        quoted = quote(token, safe="")

        status, headers, body = _request(self.server.base + f"/agent-install.sh?token={quoted}")
        self.assertEqual(status, 200, body)
        content_type = str(headers.get("content-type") or "")
        self.assertIn("text/x-shellscript", content_type)
        self.assertIsInstance(body, str, body)
        self.assertIn("localra-agent", body)
        self.assertIn("/api/agent/enroll", body)

        status, _, bad = _request(self.server.base + "/agent-install.sh?token=invalid-enroll-token")
        self.assertEqual(status, 403, bad)

        for path in (
            f"/agent-files/..%2fserver.py?token={quoted}",
            f"/agent-files/server.py?token={quoted}",
        ):
            status, _, payload = _request(self.server.base + path)
            self.assertEqual(status, 404, (path, payload))
            dumped = json.dumps(payload, ensure_ascii=False) if not isinstance(payload, str) else payload
            self.assertNotIn("SCHEMA_VERSION", dumped)
            self.assertNotIn("ThreadingHTTPServer", dumped)

        status, _, agent_py = _request(self.server.base + f"/agent-files/agent.py?token={quoted}")
        self.assertEqual(status, 200, agent_py)
        self.assertIsInstance(agent_py, str, agent_py)
        self.assertIn("import policy", agent_py, "agent.py body should contain its policy import")

    def test_agent_enroll_is_single_use_and_heartbeat_works(self) -> None:
        created = self._create_enroll_token()
        token = str(created["token"])
        enroll_body = {
            "enroll_token": token,
            "hostname": "test-host",
            "mode": "both",
            "push_port": 4176,
        }
        status, _, enrolled = _request(
            self.server.base + "/api/agent/enroll",
            method="POST",
            payload=enroll_body,
        )
        self.assertEqual(status, 201, enrolled)
        self.assertIsInstance(enrolled, dict, enrolled)
        agent_id = str(enrolled.get("agent_id") or "")
        secret = str(enrolled.get("secret") or "")
        self.assertTrue(agent_id, enrolled)
        self.assertTrue(secret, enrolled)
        self.assertIn("platform", enrolled)

        status, _, reused = _request(
            self.server.base + "/api/agent/enroll",
            method="POST",
            payload=enroll_body,
        )
        self.assertEqual(status, 403, reused)
        dumped = json.dumps(reused, ensure_ascii=False) if not isinstance(reused, str) else reused
        self.assertIn("token_used", dumped)

        status, _, heartbeat = _request(
            self.server.base + "/api/agent/heartbeat",
            method="POST",
            payload={"agent_id": agent_id, "mode": "both"},
            headers=self._agent_headers(agent_id, secret),
        )
        self.assertEqual(status, 200, heartbeat)

    def test_manual_agent_add_duplicate_and_secret_not_listed(self) -> None:
        payload = {
            "agent_id": "agent-manual-x",
            "secret": "s3cret-manual",
            "hostname": "manual-host",
            "address": "127.0.0.1",
            "push_port": 4176,
            "mode": "both",
        }
        if self._listed_agent("agent-manual-x"):
            _request(
                self.server.base + "/api/agents/agent-manual-x/remove",
                method="POST",
                payload={},
                headers=self.server.auth_headers(),
            )
        status, _, created = _request(
            self.server.base + "/api/agents",
            method="POST",
            payload=payload,
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 201, created)

        status, _, duplicate = _request(
            self.server.base + "/api/agents",
            method="POST",
            payload=payload,
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 409, duplicate)

        status, _, listed = _request(self.server.base + "/api/agents", headers=self.server.auth_headers())
        self.assertEqual(status, 200, listed)
        dumped = json.dumps(listed, ensure_ascii=False)
        self.assertNotIn("s3cret-manual", dumped)
        ids = {item.get("id") for item in listed.get("items", [])}
        self.assertIn("agent-manual-x", ids)

    def test_disabled_agent_does_not_pull_queued_task(self) -> None:
        self._ensure_manual_agent()
        status, _, disabled = _request(
            self.server.base + "/api/agents/agent-manual-x/status",
            method="POST",
            payload={"status": "disabled"},
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200, disabled)

        listed = self._listed_agent("agent-manual-x")
        self.assertIsNotNone(listed)
        self.assertEqual(listed.get("status"), "disabled", listed)

        status, _, task = _request(
            self.server.base + "/api/tasks",
            method="POST",
            payload={
                "incident_id": "INC-2026-1228-0042",
                "agent_id": "agent-manual-x",
                "action": "collect_snapshot",
            },
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 201, task)
        self.assertEqual(task.get("status"), "queued", task)
        task_id = task.get("id")
        self.assertTrue(task_id, task)

        agent_headers = self._agent_headers("agent-manual-x", "s3cret-manual")
        status, _, heartbeat = _request(
            self.server.base + "/api/agent/heartbeat",
            method="POST",
            payload={"agent_id": "agent-manual-x", "mode": "both"},
            headers=agent_headers,
        )
        self.assertEqual(status, 200, heartbeat)

        status, _, pulled = _request(
            self.server.base + "/api/agent/pull",
            method="POST",
            payload={"agent_id": "agent-manual-x"},
            headers=agent_headers,
        )
        self.assertEqual(status, 200, pulled)
        self.assertIsInstance(pulled, dict, pulled)
        self.assertIsNone(pulled.get("task"), pulled)

        status, _, current = _request(
            self.server.base + f"/api/tasks/{task_id}",
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200, current)
        self.assertEqual(current.get("status"), "queued", current)

        status, _, enabled = _request(
            self.server.base + "/api/agents/agent-manual-x/status",
            method="POST",
            payload={"status": "enabled"},
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200, enabled)

        status, _, pulled = _request(
            self.server.base + "/api/agent/pull",
            method="POST",
            payload={"agent_id": "agent-manual-x"},
            headers=agent_headers,
        )
        self.assertEqual(status, 200, pulled)
        self.assertIsInstance(pulled, dict, pulled)
        claimed = pulled.get("task")
        self.assertIsInstance(claimed, dict, pulled)
        self.assertEqual(claimed.get("id"), task_id, pulled)
        self.assertEqual(claimed.get("status"), "running", pulled)

    def test_manual_agent_remove_is_idempotent_not_found(self) -> None:
        self._ensure_manual_agent()
        status, _, removed = _request(
            self.server.base + "/api/agents/agent-manual-x/remove",
            method="POST",
            payload={},
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200, removed)
        self.assertIsNone(self._listed_agent("agent-manual-x"))

        status, _, missing = _request(
            self.server.base + "/api/agents/agent-manual-x/remove",
            method="POST",
            payload={},
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 404, missing)

    def test_agent_probe_reports_open_and_closed_ports(self) -> None:
        status, _, open_probe = _request(
            self.server.base + "/api/agents/probe",
            method="POST",
            payload={"address": "127.0.0.1", "ports": [self.server.port]},
            headers=self.server.auth_headers(),
            timeout=15.0,
        )
        self.assertEqual(status, 200, open_probe)
        self.assertIsInstance(open_probe, dict, open_probe)
        results = open_probe.get("results")
        self.assertIsInstance(results, list, open_probe)
        self.assertGreaterEqual(len(results), 1, open_probe)
        self.assertTrue(results[0].get("ok"), open_probe)

        status, _, closed_probe = _request(
            self.server.base + "/api/agents/probe",
            method="POST",
            payload={"address": "127.0.0.1", "ports": [1]},
            headers=self.server.auth_headers(),
            timeout=15.0,
        )
        self.assertEqual(status, 200, closed_probe)
        self.assertIsInstance(closed_probe, dict, closed_probe)
        closed_results = closed_probe.get("results")
        self.assertIsInstance(closed_results, list, closed_probe)
        self.assertGreaterEqual(len(closed_results), 1, closed_probe)
        self.assertFalse(closed_results[0].get("ok"), closed_probe)

    def test_messages_without_model_uses_local_fallback(self) -> None:
        incident_id = "INC-2026-1228-0042"
        status, _, payload = _request(
            self.server.base + "/api/messages",
            method="POST",
            payload={"incident_id": incident_id, "content": "请研判并给出遏制建议"},
            headers=self.server.auth_headers(),
            timeout=30.0,
        )
        self.assertEqual(status, 200, payload)
        self.assertIsInstance(payload, dict, payload)
        self.assertTrue(payload.get("ok"), payload)

        status, _, listed = _request(
            self.server.base + f"/api/messages?incident_id={incident_id}",
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200, listed)
        items = listed.get("items") if isinstance(listed, dict) else None
        self.assertIsInstance(items, list, listed)
        finals = [
            item
            for item in items
            if item.get("role") == "assistant" and _message_meta(item).get("type") == "final"
        ]
        self.assertTrue(finals, listed)
        meta = _message_meta(finals[-1])
        self.assertEqual(meta.get("mode"), "local-fallback", meta)
        self.assertEqual(meta.get("fallback_reason"), "", meta)


class AgentLoopTests(unittest.TestCase):
    INCIDENT_ID = "INC-2026-1228-0042"

    def _agent_env(self, mock: MockAnthropicModel) -> dict[str, str]:
        return {
            "LOCALRA_AI_BASE_URL": mock.base_url,
            "LOCALRA_AI_MODEL": "mock-model",
            "LOCALRA_AGENT_MAX_STEPS": "4",
            "LOCALRA_TOOL_WAIT": "2",
        }

    def _post_messages(self, server: LocalRAServer, content: str = "请研判并给出遏制建议") -> Any:
        status, _, payload = _request(
            server.base + "/api/messages",
            method="POST",
            payload={"incident_id": self.INCIDENT_ID, "content": content},
            headers=server.auth_headers(),
            timeout=30.0,
        )
        self.assertEqual(status, 200, payload)
        self.assertIsInstance(payload, dict, payload)
        self.assertTrue(payload.get("ok"), payload)
        return payload

    def _list_messages(self, server: LocalRAServer) -> list[dict[str, Any]]:
        status, _, listed = _request(
            server.base + f"/api/messages?incident_id={self.INCIDENT_ID}",
            headers=server.auth_headers(),
        )
        self.assertEqual(status, 200, listed)
        self.assertIsInstance(listed, dict, listed)
        items = listed.get("items")
        self.assertIsInstance(items, list, listed)
        return items

    def _list_tasks(self, server: LocalRAServer) -> list[dict[str, Any]]:
        status, _, listed = _request(
            server.base + f"/api/tasks?incident_id={self.INCIDENT_ID}",
            headers=server.auth_headers(),
        )
        self.assertEqual(status, 200, listed)
        self.assertIsInstance(listed, dict, listed)
        items = listed.get("items")
        self.assertIsInstance(items, list, listed)
        return items

    def test_agent_loop_persists_tool_calls_and_pending_containment(self) -> None:
        mock = MockAnthropicModel(
            [
                {
                    "id": "msg_1",
                    "content": [
                        {"type": "text", "text": "我需要先查看平台状态"},
                        {"type": "tool_use", "id": "tu_1", "name": "get_platform_state", "input": {}},
                    ],
                    "stop_reason": "tool_use",
                },
                {
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "tu_2",
                            "name": "propose_containment",
                            "input": {"action": "isolate_host", "params": {}},
                        }
                    ],
                    "stop_reason": "tool_use",
                },
                {
                    "content": [{"type": "text", "text": "结论：建议隔离主机，等待操作员双确认。"}],
                    "stop_reason": "end_turn",
                },
            ]
        )
        try:
            with tempfile.TemporaryDirectory(prefix="localra-agent-loop-") as tmp:
                server = LocalRAServer(Path(tmp), extra_env=self._agent_env(mock))
                try:
                    self._post_messages(server)
                    items = self._list_messages(server)
                    tool_calls = [
                        item
                        for item in items
                        if item.get("role") == "assistant" and _message_meta(item).get("type") == "tool_call"
                    ]
                    self.assertGreaterEqual(len(tool_calls), 2, items)
                    tools = {_message_meta(item).get("tool") for item in tool_calls}
                    self.assertIn("get_platform_state", tools, items)
                    self.assertIn("propose_containment", tools, items)
                    for item in tool_calls:
                        meta = _message_meta(item)
                        self.assertIn("tool", meta, item)
                        self.assertIn("ok", meta, item)
                        self.assertIn("summary", meta, item)

                    finals = [
                        item
                        for item in items
                        if item.get("role") == "assistant" and _message_meta(item).get("type") == "final"
                    ]
                    self.assertTrue(finals, items)
                    final_meta = _message_meta(finals[-1])
                    self.assertEqual(final_meta.get("mode"), "remote-compatible", final_meta)
                    self.assertEqual(final_meta.get("fallback_reason"), "", final_meta)

                    tasks = self._list_tasks(server)
                    isolate = [task for task in tasks if task.get("action") == "isolate_host"]
                    self.assertTrue(isolate, tasks)
                    proposed = isolate[0]
                    self.assertEqual(proposed.get("status"), "pending_approval", proposed)
                    self.assertEqual(int(proposed.get("approval_count") or 0), 0, proposed)
                    self.assertNotEqual(proposed.get("status"), "queued", proposed)

                    self.assertGreaterEqual(mock.request_count, 3, mock.bodies)
                    self.assertTrue(mock.bodies, "mock received no model requests")
                    advertised = mock.bodies[0]
                    for tool_name in (
                        "get_platform_state",
                        "read_evidence",
                        "collect_host_snapshot",
                        "collect_host_logs",
                        "propose_containment",
                    ):
                        self.assertIn(tool_name, advertised, advertised)
                    self.assertTrue(
                        any('"type":"tool_result"' in body or '"type": "tool_result"' in body for body in mock.bodies),
                        mock.bodies,
                    )
                finally:
                    server.stop()
        finally:
            mock.stop()

    def test_agent_loop_forbidden_containment_is_rejected(self) -> None:
        mock = MockAnthropicModel(
            [
                {
                    "id": "msg_forbid",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "tu_forbid",
                            "name": "propose_containment",
                            "input": {"action": "delete_file", "params": {}},
                        }
                    ],
                    "stop_reason": "tool_use",
                },
                {
                    "content": [{"type": "text", "text": "结论：该动作不被允许。"}],
                    "stop_reason": "end_turn",
                },
            ]
        )
        try:
            with tempfile.TemporaryDirectory(prefix="localra-agent-forbid-") as tmp:
                server = LocalRAServer(Path(tmp), extra_env=self._agent_env(mock))
                try:
                    self._post_messages(server)
                    tasks = self._list_tasks(server)
                    rejected = [task for task in tasks if task.get("action") == "delete_file"]
                    self.assertTrue(rejected, tasks)
                    self.assertEqual(rejected[0].get("status"), "rejected", rejected[0])
                    self.assertNotEqual(rejected[0].get("status"), "queued", rejected[0])
                    self.assertNotEqual(rejected[0].get("status"), "pending_approval", rejected[0])
                finally:
                    server.stop()
        finally:
            mock.stop()

    def test_messages_unreachable_model_falls_back_with_reason(self) -> None:
        closed_port = _free_port()
        with tempfile.TemporaryDirectory(prefix="localra-agent-closed-") as tmp:
            server = LocalRAServer(
                Path(tmp),
                extra_env={
                    "LOCALRA_AI_BASE_URL": f"http://127.0.0.1:{closed_port}/anthropic",
                    "LOCALRA_AI_MODEL": "mock-model",
                    "LOCALRA_AGENT_MAX_STEPS": "4",
                    "LOCALRA_TOOL_WAIT": "2",
                },
            )
            try:
                self._post_messages(server)
                items = self._list_messages(server)
                finals = [
                    item
                    for item in items
                    if item.get("role") == "assistant" and _message_meta(item).get("type") == "final"
                ]
                self.assertTrue(finals, items)
                meta = _message_meta(finals[-1])
                self.assertEqual(meta.get("mode"), "local-fallback", meta)
                self.assertTrue(str(meta.get("fallback_reason") or "").strip(), meta)
            finally:
                server.stop()


class PasswordChangeTests(unittest.TestCase):
    def test_password_change_updates_login_and_password_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="localra-password-") as tmp:
            data_dir = Path(tmp)
            server = LocalRAServer(data_dir)
            try:
                password_path = data_dir / "operator.password"
                self.assertTrue(password_path.is_file())
                old_password = password_path.read_text(encoding="utf-8").strip()
                self.assertTrue(old_password)
                new_password = "changed-pass-ok"
                self.assertNotEqual(old_password, new_password)
                self.assertGreaterEqual(len(new_password), 8)

                status, _, _, session_id = server.login(password=old_password)
                self.assertEqual(status, 200)
                self.assertTrue(session_id)

                status, _, payload = _request(
                    server.base + "/api/auth/password",
                    method="POST",
                    payload={
                        "current_password": old_password,
                        "new_password": new_password,
                    },
                    headers={"Authorization": f"Bearer {session_id}"},
                )
                self.assertEqual(status, 200, payload)
                self.assertIsInstance(payload, dict)
                self.assertTrue(payload.get("ok"))
                dumped = json.dumps(payload, ensure_ascii=False)
                self.assertNotIn(old_password, dumped)
                self.assertNotIn(new_password, dumped)
                self.assertEqual(password_path.read_text(encoding="utf-8").strip(), new_password)

                status, _, payload, _ = server.login(password=old_password)
                self.assertEqual(status, 401, payload)
                self.assertEqual(payload, {"error": "invalid_credentials"})

                status, _, payload, new_session = server.login(password=new_password)
                self.assertEqual(status, 200, payload)
                self.assertTrue(payload.get("ok"))
                self.assertTrue(new_session)
            finally:
                server.stop()


class MigrationAndCollectionTests(unittest.TestCase):
    def test_migrates_legacy_db_without_ai_config(self) -> None:
        with tempfile.TemporaryDirectory(prefix="localra-legacy-") as tmp:
            data_dir = Path(tmp)
            _seed_legacy_db(data_dir / "localra.db", with_ai_config=False)
            evidence_file = data_dir / "evidence" / "legacy.txt"
            evidence_file.parent.mkdir(parents=True, exist_ok=True)
            evidence_file.write_text("keep", encoding="utf-8")
            server = LocalRAServer(data_dir)
            try:
                status, _, health = _request(server.base + "/api/health")
                self.assertEqual(status, 200)
                self.assertEqual(int(health.get("schema_version", 0)), 8)
                status, _, incidents = _request(server.base + "/api/incidents", headers=server.auth_headers())
                self.assertEqual(status, 200)
                ids = {item["id"] for item in incidents.get("items", [])}
                self.assertIn("INC-LEGACY-0001", ids)
                status, _, assets = _request(server.base + "/api/assets", headers=server.auth_headers())
                self.assertEqual(status, 200)
                self.assertTrue(any(item["id"] == "asset-legacy" for item in assets.get("items", [])))
                status, _, playbooks = _request(server.base + "/api/playbooks", headers=server.auth_headers())
                self.assertEqual(status, 200)
                self.assertTrue(any(item["id"] == "pb-legacy" for item in playbooks.get("items", [])))
                status, _, evidence = _request(server.base + "/api/evidence", headers=server.auth_headers())
                self.assertEqual(status, 200)
                self.assertTrue(any(item["id"] == "EVD-LEGACY-0001" for item in evidence.get("items", [])))
                status, _, audit = _request(server.base + "/api/audit", headers=server.auth_headers())
                self.assertEqual(status, 200)
                self.assertGreaterEqual(len(audit.get("items", [])), 1)
            finally:
                server.stop()

    def test_migrates_plaintext_api_key_out_of_sqlite(self) -> None:
        with tempfile.TemporaryDirectory(prefix="localra-key-") as tmp:
            data_dir = Path(tmp)
            _seed_legacy_db(data_dir / "localra.db", with_ai_config=True, api_key=TEST_API_KEY)
            server = LocalRAServer(data_dir)
            try:
                conn = sqlite3.connect(data_dir / "localra.db")
                stored = conn.execute("SELECT api_key FROM ai_config WHERE id=1").fetchone()[0]
                conn.close()
                self.assertEqual(stored, "")
                secret_path = data_dir / "ai_secret"
                self.assertTrue(secret_path.is_file())
                self.assertEqual(secret_path.read_text(encoding="utf-8").strip(), TEST_API_KEY)
                status, _, payload = _request(server.base + "/api/ai/config", headers=server.auth_headers())
                self.assertEqual(status, 200)
                dumped = json.dumps(payload, ensure_ascii=False)
                self.assertNotIn(TEST_API_KEY, dumped)
                self.assertTrue(payload.get("has_api_key"))
            finally:
                server.stop()

    def test_collect_snapshot_persists_evidence_when_confirmed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="localra-collect-") as tmp:
            data_dir = Path(tmp)
            server = LocalRAServer(data_dir)
            try:
                status, _, payload = _request(
                    server.base + "/api/actions",
                    method="POST",
                    payload={
                        "incident_id": "INC-2026-1228-0042",
                        "action": "collect_snapshot",
                        "confirmed": True,
                        "dry_run": False,
                    },
                    headers=server.auth_headers(),
                    timeout=20.0,
                )
                self.assertEqual(status, 200)
                self.assertEqual(payload.get("status"), "completed")
                evidence = payload.get("evidence")
                self.assertIsInstance(evidence, list)
                self.assertGreaterEqual(len(evidence), 3)
                status, _, listed = _request(
                    server.base + "/api/evidence?incident_id=INC-2026-1228-0042",
                    headers=server.auth_headers(),
                )
                self.assertEqual(status, 200)
                self.assertGreaterEqual(len(listed.get("items", [])), 3)
                for item in evidence:
                    path = Path(item["path"]).resolve()
                    path.relative_to((data_dir / "evidence").resolve())
                    self.assertTrue(path.is_file())
            finally:
                server.stop()

    def test_env_api_key_is_not_written_back_to_sqlite(self) -> None:
        with tempfile.TemporaryDirectory(prefix="localra-envkey-") as tmp:
            data_dir = Path(tmp)
            server = LocalRAServer(data_dir, extra_env={"LOCALRA_AI_API_KEY": TEST_API_KEY})
            try:
                status, _, payload = _request(server.base + "/api/ai/config", headers=server.auth_headers())
                self.assertEqual(status, 200)
                self.assertTrue(payload.get("has_api_key"))
                dumped = json.dumps(payload, ensure_ascii=False)
                self.assertNotIn(TEST_API_KEY, dumped)
                conn = sqlite3.connect(data_dir / "localra.db")
                stored = conn.execute("SELECT api_key FROM ai_config WHERE id=1").fetchone()[0]
                conn.close()
                self.assertEqual(stored, "")
            finally:
                server.stop()


class HostFactsModelsAndListingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="localra-usability-")
        cls.data_dir = Path(cls._tmpdir.name)
        cls.server = LocalRAServer(cls.data_dir)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop()
        cls._tmpdir.cleanup()

    def test_list_directory_rejects_relative_path(self) -> None:
        status, _, payload = _request(
            self.server.base + "/api/tasks",
            method="POST",
            payload={"incident_id": "INC-2026-1228-0042", "action": "list_directory", "params": {"path": "tmp"}},
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 400, payload)
        self.assertEqual(payload.get("status"), "rejected")

    def test_list_directory_accepts_absolute_path(self) -> None:
        status, _, payload = _request(
            self.server.base + "/api/tasks",
            method="POST",
            payload={"incident_id": "INC-2026-1228-0042", "action": "list_directory", "params": {"path": "/tmp"}},
            headers=self.server.auth_headers(),
        )
        self.assertIn(status, {200, 201}, payload)
        self.assertEqual(payload.get("action"), "list_directory")
        self.assertNotEqual(payload.get("status"), "rejected")

    def test_ai_models_requires_auth_and_hides_key(self) -> None:
        status, _, payload = _request(self.server.base + "/api/ai/models")
        self.assertEqual(status, 401, payload)
        status, _, payload = _request(self.server.base + "/api/ai/models", headers=self.server.auth_headers())
        self.assertEqual(status, 200, payload)
        dumped = json.dumps(payload, ensure_ascii=False)
        self.assertNotIn("api_key", dumped)
        self.assertIn("items", payload)

    def test_recommendations_include_readonly_actions(self) -> None:
        status, _, payload = _request(
            self.server.base + "/api/recommendations?incident_id=INC-2026-1228-0042&agent_id=agent-local-vm",
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200, payload)
        actions = {item.get("action") for item in payload.get("items", []) if item.get("action")}
        self.assertIn("collect_snapshot", actions)
        self.assertIn("list_directory", actions)
        self.assertTrue(any(item.get("kind") == "reference" for item in payload.get("items", [])))

    def test_agent_register_stores_host_ip(self) -> None:
        status, _, agents = _request(self.server.base + "/api/agents", headers=self.server.auth_headers())
        self.assertEqual(status, 200, agents)
        secret_path = self.data_dir / "agent.secret"
        secret = secret_path.read_text(encoding="utf-8").strip()
        status, _, payload = _request(
            self.server.base + "/api/agent/register",
            method="POST",
            payload={
                "agent_id": "agent-local-vm",
                "hostname": "ubuntu-vm",
                "address": "192.0.2.10",
                "mode": "both",
                "facts": {
                    "hostname": "ubuntu-vm",
                    "primary_ip": "192.0.2.10",
                    "ips": ["192.0.2.10"],
                    "system": "Linux",
                    "platform": "Linux-test",
                },
            },
            headers={"Authorization": f"Bearer {secret}", "X-Agent-Id": "agent-local-vm"},
        )
        self.assertEqual(status, 200, payload)
        status, _, agents = _request(self.server.base + "/api/agents", headers=self.server.auth_headers())
        self.assertEqual(status, 200, agents)
        local = next(item for item in agents.get("items", []) if item.get("id") == "agent-local-vm")
        self.assertEqual(local.get("primary_ip"), "192.0.2.10")
        self.assertEqual((local.get("facts") or {}).get("system"), "Linux")


class IncidentResponseWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="localra-ir-")
        cls.data_dir = Path(cls._tmpdir.name)
        cls.server = LocalRAServer(cls.data_dir)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop()
        cls._tmpdir.cleanup()

    def test_persistence_and_accounts_are_readonly_queueable(self) -> None:
        for action in ("collect_persistence", "collect_accounts"):
            status, _, payload = _request(
                self.server.base + "/api/tasks",
                method="POST",
                payload={"incident_id": "INC-2026-1228-0042", "action": action},
                headers=self.server.auth_headers(),
            )
            self.assertIn(status, {200, 201}, payload)
            self.assertEqual(payload.get("action"), action)
            self.assertNotEqual(payload.get("status"), "rejected")
            self.assertNotEqual(payload.get("status"), "pending_approval")

    def test_triage_pack_notes_iocs_and_report_export(self) -> None:
        status, _, packed = _request(
            self.server.base + "/api/triage-pack",
            method="POST",
            payload={"incident_id": "INC-2026-1228-0042", "agent_id": "agent-local-vm"},
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 201, packed)
        self.assertGreaterEqual(len(packed.get("items") or []), 3)

        status, _, note = _request(
            self.server.base + "/api/notes",
            method="POST",
            payload={"incident_id": "INC-2026-1228-0042", "content": "已完成初步主机核对"},
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 201, note)
        self.assertIn("初步主机核对", str(note.get("content") or ""))

        status, _, notes = _request(
            self.server.base + "/api/notes?incident_id=INC-2026-1228-0042",
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200, notes)
        self.assertTrue(any("初步主机核对" in str(item.get("content") or "") for item in notes.get("items", [])))

        status, _, iocs = _request(
            self.server.base + "/api/iocs?incident_id=INC-2026-1228-0042",
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200, iocs)
        self.assertIn("items", iocs)
        self.assertIn("counts", iocs)

        status, _, exported = _request(
            self.server.base + "/api/reports/export?incident_id=INC-2026-1228-0042",
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200, exported)
        self.assertIn("应急响应报告", str(exported.get("content") or ""))
        self.assertIn("研判笔记", str(exported.get("content") or ""))

    def test_notes_and_triage_require_login(self) -> None:
        status, _, payload = _request(
            self.server.base + "/api/notes",
            method="POST",
            payload={"incident_id": "INC-2026-1228-0042", "content": "secret"},
        )
        self.assertEqual(status, 401, payload)
        status, _, payload = _request(
            self.server.base + "/api/triage-pack",
            method="POST",
            payload={"incident_id": "INC-2026-1228-0042"},
        )
        self.assertEqual(status, 401, payload)


class ChatMemoryCompressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="localra-memory-")
        cls.data_dir = Path(cls._tmpdir.name)
        cls.server = LocalRAServer(cls.data_dir)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop()
        cls._tmpdir.cleanup()

    def test_memory_requires_login(self) -> None:
        status, _, payload = _request(self.server.base + "/api/memory?incident_id=INC-2026-1228-0042")
        self.assertEqual(status, 401, payload)

    def test_long_conversation_is_compressed(self) -> None:
        conn = sqlite3.connect(self.data_dir / "localra.db")
        stamp = "2026-12-31T00:00:00+00:00"
        for index in range(8):
            conn.execute(
                "INSERT INTO messages(id,incident_id,role,content,meta,created_at) VALUES (?,?,?,?,?,?)",
                (f"MSG-OP-{index}", "INC-2026-1228-0042", "operator", f"请继续核对第{index}轮线索", '{"mode":"operator"}', stamp),
            )
            conn.execute(
                "INSERT INTO messages(id,incident_id,role,content,meta,created_at) VALUES (?,?,?,?,?,?)",
                (f"MSG-AI-{index}", "INC-2026-1228-0042", "assistant", f"第{index}轮结论：主机仍需继续取证", '{"type":"final"}', stamp),
            )
        conn.commit()
        conn.close()
        status, _, payload = _request(
            self.server.base + "/api/memory?incident_id=INC-2026-1228-0042",
            headers=self.server.auth_headers(),
        )
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload.get("compressed"), payload)
        self.assertGreaterEqual(int(payload.get("source_count") or 0), 4)
        self.assertIn("此前应急会话已压缩", str(payload.get("summary") or ""))
        self.assertGreaterEqual(int(payload.get("total_count") or 0), 16)


if __name__ == "__main__":
    unittest.main()
