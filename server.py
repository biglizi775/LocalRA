from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import policy

ROOT = Path(__file__).resolve().parent
SCHEMA_VERSION = 8
SESSION_COOKIE = "localra_session"
PUBLIC_API_GET = {"/api/health", "/api/auth/status"}
PUBLIC_API_POST = {"/api/auth/login", "/api/auth/logout"}
AGENT_API_POST = {"/api/agent/register", "/api/agent/heartbeat", "/api/agent/pull", "/api/agent/result"}
STATIC_PATHS = {"/", "/index.html"}
SESSION_HOURS = 12
PBKDF2_ROUNDS = 200_000


def current_data_dir() -> Path:
    return Path(os.getenv("LOCALRA_DATA_DIR", ROOT / "data"))


def current_db_path() -> Path:
    return current_data_dir() / "localra.db"


def current_host() -> str:
    return os.getenv("LOCALRA_HOST", "127.0.0.1")


def current_port() -> int:
    return int(os.getenv("LOCALRA_PORT", "4173"))


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def restrict_secret_file(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    if os.name != "nt":
        return
    user = os.environ.get("USERNAME") or os.environ.get("USER")
    if not user:
        return
    try:
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(R,W)"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def write_secret_file(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(path.name + ".tmp")
    tmp_path.write_text(value, encoding="utf-8")
    restrict_secret_file(tmp_path)
    tmp_path.replace(path)
    restrict_secret_file(path)


def operator_token_path() -> Path:
    return current_data_dir() / "operator.token"


def operator_password_path() -> Path:
    return current_data_dir() / "operator.password"


def agent_secret_path() -> Path:
    return current_data_dir() / "agent.secret"


def hash_password(password: str, salt_hex: str | None = None) -> str:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)
    return f"{salt.hex()}:{digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, digest_hex = stored.split(":", 1)
    except ValueError:
        return False
    candidate = hash_password(password, salt_hex)
    return hmac.compare_digest(candidate, stored)


def hash_secret(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def ai_secret_path() -> Path:
    return current_data_dir() / "ai_secret"


def ensure_operator_token() -> str:
    data_dir = current_data_dir()
    data_dir.mkdir(parents=True, exist_ok=True)
    path = operator_token_path()
    if path.is_file():
        token = path.read_text(encoding="utf-8").strip()
        if token:
            restrict_secret_file(path)
            return token
    token = secrets.token_urlsafe(48)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(str(path), flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(token + "\n")
    except FileExistsError:
        existing = path.read_text(encoding="utf-8").strip()
        if existing:
            restrict_secret_file(path)
            return existing
        write_secret_file(path, token + "\n")
    restrict_secret_file(path)
    return token


def load_operator_token() -> str:
    path = operator_token_path()
    if not path.is_file():
        return ensure_operator_token()
    return path.read_text(encoding="utf-8").strip()


def tokens_match(provided: str, expected: str) -> bool:
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def read_ai_secret() -> str:
    path = ai_secret_path()
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8").strip()


def write_ai_secret(value: str) -> None:
    path = ai_secret_path()
    if not value:
        if path.exists():
            path.unlink()
        return
    write_secret_file(path, value)


def env_ai_api_key() -> str:
    return str(os.getenv("LOCALRA_AI_API_KEY") or os.getenv("ZHIPU_API_KEY") or "").strip()


def db() -> sqlite3.Connection:
    data_dir = current_data_dir()
    data_dir.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(current_db_path(), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=8000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
    return bool(row)


def get_schema_version(conn: sqlite3.Connection) -> int:
    if not table_exists(conn, "schema_meta"):
        return 1 if table_exists(conn, "incidents") else 0
    row = conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
    if not row:
        return 1
    try:
        return int(row["value"] if isinstance(row, sqlite3.Row) else row[0])
    except (TypeError, ValueError):
        return 1


def migrate_plaintext_ai_key(conn: sqlite3.Connection) -> None:
    if not table_exists(conn, "ai_config"):
        return
    columns = {row[1] for row in conn.execute("PRAGMA table_info(ai_config)").fetchall()}
    if "api_key" not in columns:
        return
    row = conn.execute("SELECT api_key FROM ai_config WHERE id=1").fetchone()
    stored = str(row["api_key"] if row else "").strip()
    if stored:
        if not read_ai_secret():
            write_ai_secret(stored)
        conn.execute("UPDATE ai_config SET api_key='' WHERE id=1")
    elif row:
        conn.execute("UPDATE ai_config SET api_key='' WHERE id=1 AND api_key!=''")


def ensure_operator_user(conn: sqlite3.Connection) -> None:
    row = conn.execute("SELECT id FROM users WHERE username=?", ("operator",)).fetchone()
    if row:
        return
    password = secrets.token_urlsafe(12)
    conn.execute(
        "INSERT INTO users(id,username,password_hash,role,status,created_at) VALUES (?,?,?,?,?,?)",
        ("user-operator", "operator", hash_password(password), "operator", "active", now_iso()),
    )
    write_secret_file(operator_password_path(), password + "\n")


def ensure_local_agent(conn: sqlite3.Connection) -> str:
    path = agent_secret_path()
    secret = path.read_text(encoding="utf-8").strip() if path.is_file() else ""
    if not secret:
        secret = secrets.token_urlsafe(32)
        write_secret_file(path, secret + "\n")
    existing = conn.execute("SELECT id FROM agents WHERE id=?", ("agent-local-vm",)).fetchone()
    stamp = now_iso()
    if existing:
        conn.execute("UPDATE agents SET secret_hash=?, updated_at=? WHERE id=?", (hash_secret(secret), stamp, "agent-local-vm"))
    else:
        conn.execute(
            """INSERT INTO agents(id,hostname,address,push_port,mode,capabilities,status,secret_hash,last_heartbeat,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (
                "agent-local-vm",
                "local-vm",
                "127.0.0.1",
                4176,
                "both",
                json.dumps(sorted(policy.READONLY_ACTIONS | {"isolate_host", "kill_process", "disable_account"}), ensure_ascii=False),
                "offline",
                hash_secret(secret),
                "",
                stamp,
                stamp,
            ),
        )
    return secret


def init_db() -> None:
    conn = db()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS incidents (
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
        CREATE TABLE IF NOT EXISTS assets (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          kind TEXT NOT NULL,
          address TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'online',
          tags TEXT NOT NULL DEFAULT '[]',
          last_seen TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS playbooks (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          description TEXT NOT NULL DEFAULT '',
          steps TEXT NOT NULL DEFAULT '[]',
          updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_log (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          event_type TEXT NOT NULL,
          actor TEXT NOT NULL DEFAULT 'operator',
          entity_id TEXT,
          detail TEXT NOT NULL DEFAULT '{}',
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS evidence (
          id TEXT PRIMARY KEY,
          incident_id TEXT NOT NULL,
          name TEXT NOT NULL,
          path TEXT NOT NULL,
          size INTEGER NOT NULL DEFAULT 0,
          sha256 TEXT NOT NULL,
          source TEXT NOT NULL DEFAULT 'local-collector',
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS ai_config (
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
        );
        CREATE TABLE IF NOT EXISTS schema_meta (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS users (
          id TEXT PRIMARY KEY,
          username TEXT NOT NULL UNIQUE,
          password_hash TEXT NOT NULL,
          role TEXT NOT NULL DEFAULT 'operator',
          status TEXT NOT NULL DEFAULT 'active',
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          expires_at TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS agents (
          id TEXT PRIMARY KEY,
          hostname TEXT NOT NULL DEFAULT '',
          address TEXT NOT NULL DEFAULT '',
          push_port INTEGER NOT NULL DEFAULT 4176,
          mode TEXT NOT NULL DEFAULT 'both',
          capabilities TEXT NOT NULL DEFAULT '[]',
          status TEXT NOT NULL DEFAULT 'offline',
          secret_hash TEXT NOT NULL DEFAULT '',
          last_heartbeat TEXT NOT NULL DEFAULT '',
          facts TEXT NOT NULL DEFAULT '{}',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tasks (
          id TEXT PRIMARY KEY,
          incident_id TEXT NOT NULL DEFAULT '',
          agent_id TEXT NOT NULL DEFAULT '',
          action TEXT NOT NULL,
          params TEXT NOT NULL DEFAULT '{}',
          status TEXT NOT NULL,
          approval_count INTEGER NOT NULL DEFAULT 0,
          retry_count INTEGER NOT NULL DEFAULT 0,
          max_retries INTEGER NOT NULL DEFAULT 3,
          created_by TEXT NOT NULL DEFAULT 'operator',
          result TEXT NOT NULL DEFAULT '{}',
          error TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS task_attempts (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          task_id TEXT NOT NULL,
          agent_id TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL,
          detail TEXT NOT NULL DEFAULT '{}',
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS approvals (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          task_id TEXT NOT NULL,
          actor TEXT NOT NULL,
          confirm_index INTEGER NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS messages (
          id TEXT PRIMARY KEY,
          incident_id TEXT NOT NULL,
          role TEXT NOT NULL,
          content TEXT NOT NULL,
          meta TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tools (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          filename TEXT NOT NULL,
          size INTEGER NOT NULL DEFAULT 0,
          note TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS enrollments (
          token_hash TEXT PRIMARY KEY,
          created_by TEXT NOT NULL,
          created_at TEXT NOT NULL,
          expires_at TEXT NOT NULL,
          used_at TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS incident_notes (
          id TEXT PRIMARY KEY,
          incident_id TEXT NOT NULL,
          author TEXT NOT NULL DEFAULT 'operator',
          content TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS incident_memory (
          incident_id TEXT PRIMARY KEY,
          summary TEXT NOT NULL DEFAULT '',
          covered_until TEXT NOT NULL DEFAULT '',
          source_count INTEGER NOT NULL DEFAULT 0,
          updated_at TEXT NOT NULL
        );
        """
    )
    seed(conn)
    migrate_plaintext_ai_key(conn)
    messages_columns = {row[1] for row in conn.execute("PRAGMA table_info(messages)").fetchall()}
    if "meta" not in messages_columns:
        conn.execute("ALTER TABLE messages ADD COLUMN meta TEXT NOT NULL DEFAULT ''")
    agents_columns = {row[1] for row in conn.execute("PRAGMA table_info(agents)").fetchall()}
    if "facts" not in agents_columns:
        conn.execute("ALTER TABLE agents ADD COLUMN facts TEXT NOT NULL DEFAULT '{}'")
    ensure_operator_user(conn)
    ensure_local_agent(conn)
    conn.execute(
        "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', ?)",
        (str(SCHEMA_VERSION),),
    )
    conn.commit()
    conn.close()
    token_path = operator_token_path()
    if token_path.exists():
        token_path.unlink()


def seed(conn: sqlite3.Connection) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO ai_config(id,provider,base_url,api_key,model,system_prompt,temperature,max_tokens,timeout_seconds,updated_at) "
        "VALUES (1,'openai-compatible','','','glm-4.5-air',?,0.1,1200,20,?)",
        (
            "你是应急响应分析助手。基于已提供事实输出结构化研判，包括事件摘要、关键证据、影响评估、下一步动作和所需证据。不要建议超出用户授权范围的破坏性操作。",
            now_iso(),
        ),
    )
    if conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 0:
        stamp = now_iso()
        rows = [
            ("INC-2026-1228-0042", "可疑 PowerShell 下载行为", "WIN-ACCT-042 · 终端安全", "high", "running", "研判中", "检测到编码 PowerShell 下载行为", 68, stamp, stamp),
            ("INC-2026-1228-0041", "异常登录与 MFA 失败", "云身份中心", "high", "pending", "待处置", "短时间内出现连续失败登录", 22, stamp, stamp),
            ("INC-2026-1228-0039", "外联域名命中威胁情报", "SRV-PROD-07", "medium", "running", "调查中", "网络外联命中本地情报规则", 54, stamp, stamp),
            ("INC-2026-1228-0036", "Linux 主机计划任务变更", "LINUX-OPS-12", "medium", "done", "已遏制", "计划任务发生未授权修改", 100, stamp, stamp),
        ]
        conn.executemany("INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?)", rows)
    if conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 0:
        stamp = now_iso()
        rows = [
            ("asset-win-acct-042", "WIN-ACCT-042", "Windows 终端", "10.20.4.42", "online", '["财务","EDR"]', stamp),
            ("asset-srv-prod-07", "SRV-PROD-07", "Linux 服务器", "10.20.7.17", "online", '["生产","关键"]', stamp),
            ("asset-linux-ops-12", "LINUX-OPS-12", "Linux 服务器", "10.20.9.12", "offline", '["运维"]', stamp),
        ]
        conn.executemany("INSERT INTO assets VALUES (?,?,?,?,?,?,?)", rows)
    if conn.execute("SELECT COUNT(*) FROM playbooks").fetchone()[0] == 0:
        stamp = now_iso()
        rows = [
            ("pb-contain", "主机隔离与证据保全", "隔离主机并按顺序保全易失证据", json.dumps(["记录当前连接", "采集进程与网络快照", "生成隔离指令", "保存证据哈希", "更新事件状态"], ensure_ascii=False), stamp),
            ("pb-process", "恶意进程清除", "定位、终止并验证可疑进程", json.dumps(["枚举进程", "校验文件哈希", "隔离文件", "终止进程", "复核持久化项"], ensure_ascii=False), stamp),
            ("pb-identity", "账号凭据泄露响应", "锁定账号并审计相关会话", json.dumps(["确认异常会话", "吊销现有会话", "重置凭据", "检查 MFA", "记录审计证据"], ensure_ascii=False), stamp),
        ]
        conn.executemany("INSERT INTO playbooks VALUES (?,?,?,?,?)", rows)


def audit(conn: sqlite3.Connection, event_type: str, entity_id: str | None, detail: dict[str, Any], actor: str = "operator") -> None:
    conn.execute("INSERT INTO audit_log(event_type,actor,entity_id,detail,created_at) VALUES (?,?,?,?,?)", (event_type, actor, entity_id, json.dumps(detail, ensure_ascii=False), now_iso()))


def row_dict(row: sqlite3.Row) -> dict[str, Any]:
    result = dict(row)
    for key in ("tags", "steps", "detail", "meta", "facts"):
        if key in result:
            try:
                result[key] = json.loads(result[key])
            except (TypeError, json.JSONDecodeError):
                pass
    return result


def safe_json_body(payload: dict[str, Any], key: str, default: Any) -> Any:
    """Return a bounded JSON-friendly value for API writes."""
    value = payload.get(key, default)
    if isinstance(value, (dict, list, str, int, float, bool)) or value is None:
        return value
    return default


def evidence_root() -> Path:
    root = current_data_dir() / "evidence"
    root.mkdir(parents=True, exist_ok=True)
    return root.resolve()


def resolve_evidence_path(path_value: str) -> Path:
    raw = str(path_value or "").strip()
    if not raw:
        raise ValueError("evidence path required")
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = evidence_root() / candidate
    resolved = candidate.resolve()
    try:
        resolved.relative_to(evidence_root())
    except ValueError as exc:
        raise ValueError("evidence path must be under the evidence directory") from exc
    return resolved


def path_is_under_evidence(path_value: str) -> bool:
    try:
        resolve_evidence_path(path_value)
        return True
    except (OSError, ValueError):
        return False


def persist_agent_evidence(incident_id: str, item: dict[str, Any]) -> dict[str, Any]:
    safe_incident = "".join(ch for ch in incident_id if ch.isalnum() or ch in "-_") or "unassigned"
    safe_name = "".join(ch for ch in str(item.get("name") or "evidence.txt") if ch.isalnum() or ch in "-_.") or "evidence.txt"
    target_dir = evidence_root() / safe_incident
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / safe_name
    content = item.get("content")
    if isinstance(content, str):
        target.write_text(content, encoding="utf-8")
    elif Path(str(item.get("path") or "")).is_file() and path_is_under_evidence(str(item.get("path"))):
        target = resolve_evidence_path(str(item.get("path")))
    else:
        target.write_text("", encoding="utf-8")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    stored = dict(item)
    stored.update({
        "incident_id": incident_id,
        "name": safe_name,
        "path": str(target),
        "size": target.stat().st_size,
        "sha256": digest,
    })
    stored.pop("content", None)
    return stored


def insert_evidence_record(conn: sqlite3.Connection, incident_id: str, item: dict[str, Any]) -> dict[str, Any]:
    resolved = resolve_evidence_path(str(item.get("path", "")))
    record = {
        "id": str(item.get("id") or f"EVD-{uuid.uuid4().hex[:12]}"),
        "incident_id": incident_id,
        "name": str(item.get("name", "evidence.bin"))[:255],
        "path": str(resolved)[:1000],
        "size": int(item.get("size", 0) or 0),
        "sha256": str(item.get("sha256", ""))[:128],
        "source": str(item.get("source", "local-collector"))[:100],
        "created_at": str(item.get("collected_at") or now_iso()),
    }
    conn.execute("INSERT OR REPLACE INTO evidence VALUES (?,?,?,?,?,?,?,?)", tuple(record.values()))
    return record


def effective_ai_config(conn: sqlite3.Connection) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM ai_config WHERE id=1").fetchone()
    stored = dict(row) if row else {}
    base_url = str(stored.get("base_url") or os.getenv("LOCALRA_AI_BASE_URL") or "").strip()
    api_key = read_ai_secret() or env_ai_api_key()
    provider = str(stored.get("provider") or "openai-compatible").strip()
    if not provider and "/anthropic" in base_url.lower():
        provider = "anthropic"
    return {
        "provider": provider if provider in {"openai-compatible", "anthropic"} else "openai-compatible",
        "base_url": base_url,
        "api_key": api_key,
        "model": str(stored.get("model") or os.getenv("LOCALRA_AI_MODEL") or "glm-4.5-air").strip() or "glm-4.5-air",
        "system_prompt": str(stored.get("system_prompt") or "你是应急响应分析助手。基于已提供事实输出结构化研判。").strip(),
        "temperature": float(stored.get("temperature", 0.1)),
        "max_tokens": int(stored.get("max_tokens") or 1200),
        "timeout_seconds": max(1, min(120, int(stored.get("timeout_seconds") or 20))),
        "updated_at": stored.get("updated_at") or now_iso(),
    }


def public_ai_config(config: dict[str, Any]) -> dict[str, Any]:
    result = dict(config)
    result["has_api_key"] = bool(config.get("api_key"))
    result["api_key_masked"] = f"••••••{config['api_key'][-4:]}" if config.get("api_key") else ""
    result.pop("api_key", None)
    result["mode"] = "remote-model" if config.get("base_url") else "local-fallback"
    return result


def save_ai_config(conn: sqlite3.Connection, payload: dict[str, Any]) -> dict[str, Any]:
    current = effective_ai_config(conn)
    provider = str(payload.get("provider", current["provider"])).strip()
    if provider not in {"openai-compatible", "anthropic", "local-fallback"}:
        raise ValueError("provider must be openai-compatible, anthropic, or local-fallback")
    provider = "openai-compatible" if provider == "local-fallback" else provider
    base_url = "" if str(payload.get("provider")) == "local-fallback" else str(payload.get("base_url", current["base_url"])).strip()[:1000]
    model = str(payload.get("model", current["model"])).strip()[:200] or "glm-4.5-air"
    system_prompt = str(payload.get("system_prompt", current["system_prompt"]))[:8000].strip()
    temperature = max(0.0, min(2.0, float(payload.get("temperature", current["temperature"]))))
    max_tokens = max(64, min(32000, int(payload.get("max_tokens", current["max_tokens"]))))
    timeout_seconds = max(1, min(120, int(payload.get("timeout_seconds", current["timeout_seconds"]))))
    submitted_key = str(payload.get("api_key", "")).strip()
    if submitted_key == "__CLEAR__":
        write_ai_secret("")
    elif submitted_key:
        write_ai_secret(submitted_key[:500])
    conn.execute(
        "UPDATE ai_config SET provider=?,base_url=?,api_key=?,model=?,system_prompt=?,temperature=?,max_tokens=?,timeout_seconds=?,updated_at=? WHERE id=1",
        (provider, base_url, "", model, system_prompt, temperature, max_tokens, timeout_seconds, now_iso()),
    )
    return effective_ai_config(conn)


KNOWN_MODEL_CATALOG = {
    "bigmodel": ["glm-4.5-air", "glm-4.5", "glm-4.6", "glm-4-flash", "glm-4-plus", "glm-4-air", "glm-4", "glm-4.5v"],
    "openai": ["gpt-4.1", "gpt-4o", "gpt-4o-mini", "gpt-4.1-mini"],
}


def catalog_for_base_url(base_url: str) -> list[str]:
    text = str(base_url or "").lower()
    if "bigmodel.cn" in text:
        return list(KNOWN_MODEL_CATALOG["bigmodel"])
    if "openai.com" in text:
        return list(KNOWN_MODEL_CATALOG["openai"])
    return []


def model_list_urls(base_url: str, provider: str) -> list[str]:
    base = str(base_url or "").strip().rstrip("/")
    if not base:
        return []
    urls: list[str] = []

    def _append(url: str) -> None:
        item = str(url or "").strip()
        if item and item not in urls:
            urls.append(item)

    if "bigmodel.cn" in base.lower():
        _append("https://open.bigmodel.cn/api/paas/v4/models")
    if provider == "anthropic" or "/anthropic" in base.lower():
        _append(base + "/v1/models")
        if base.endswith("/anthropic"):
            _append(base[: -len("/anthropic")] + "/paas/v4/models")
            _append(base[: -len("/anthropic")] + "/models")
    _append(base + "/models")
    if not base.endswith("/v1"):
        _append(base + "/v1/models")
    return urls


def parse_model_list_payload(payload: Any) -> list[dict[str, str]]:
    items: list[Any]
    if isinstance(payload, dict):
        raw = payload.get("data", payload.get("models", payload.get("items", [])))
        items = raw if isinstance(raw, list) else []
    elif isinstance(payload, list):
        items = payload
    else:
        items = []
    models: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in items:
        if isinstance(item, str):
            model_id = item.strip()
            owned = ""
        elif isinstance(item, dict):
            model_id = str(item.get("id") or item.get("name") or item.get("model") or "").strip()
            owned = str(item.get("owned_by") or item.get("ownedBy") or "").strip()
        else:
            continue
        if not model_id or model_id in seen:
            continue
        seen.add(model_id)
        models.append({"id": model_id, "owned_by": owned})
    return models


def fetch_remote_models(cfg: dict[str, Any]) -> dict[str, Any]:
    base_url = str(cfg.get("base_url") or "").strip()
    api_key = str(cfg.get("api_key") or "").strip()
    provider = str(cfg.get("provider") or "openai-compatible")
    if not base_url:
        return {"ok": True, "source": "local-fallback", "items": [], "error": ""}
    headers = {"Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
        headers["x-api-key"] = api_key
    last_error = ""
    for url in model_list_urls(base_url, provider):
        request = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=12) as response:
                raw = response.read().decode("utf-8", errors="replace")
            payload = json.loads(raw) if raw else {}
            items = parse_model_list_payload(payload)
            if items:
                return {"ok": True, "source": "remote", "items": items, "error": "", "endpoint": url}
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ValueError) as exc:
            last_error = f"{type(exc).__name__}"
            continue
    fallback = [{"id": item, "owned_by": "catalog"} for item in catalog_for_base_url(base_url)]
    if fallback:
        return {"ok": True, "source": "catalog", "items": fallback, "error": last_error}
    return {"ok": False, "source": "unavailable", "items": [], "error": last_error or "models_unavailable"}


def sanitize_agent_facts(payload: dict[str, Any] | None) -> dict[str, Any]:
    raw = payload if isinstance(payload, dict) else {}
    ips = []
    for item in raw.get("ips") or []:
        text = str(item or "").strip()[:64]
        if text and text not in ips:
            ips.append(text)
    primary = str(raw.get("primary_ip") or "").strip()[:64]
    if primary and primary not in ips:
        ips.insert(0, primary)
    return {
        "hostname": str(raw.get("hostname") or "")[:200],
        "primary_ip": primary,
        "ips": ips[:16],
        "platform": str(raw.get("platform") or "")[:200],
        "system": str(raw.get("system") or "")[:80],
        "release": str(raw.get("release") or "")[:80],
        "machine": str(raw.get("machine") or "")[:80],
        "user": str(raw.get("user") or "")[:80],
        "collected_at": str(raw.get("collected_at") or "")[:64],
    }


def agent_facts_from_row(row: sqlite3.Row | dict[str, Any] | None) -> dict[str, Any]:
    if row is None:
        return {}
    item = row_dict(row) if isinstance(row, sqlite3.Row) else dict(row)
    facts = item.get("facts")
    if isinstance(facts, str):
        try:
            facts = json.loads(facts or "{}")
        except json.JSONDecodeError:
            facts = {}
    return facts if isinstance(facts, dict) else {}


def preferred_agent_address(address: str, facts: dict[str, Any]) -> str:
    primary = str(facts.get("primary_ip") or "").strip()
    current = str(address or "").strip()
    if primary and primary not in {"127.0.0.1", "::1"}:
        return primary
    return current


def build_response_recommendations(
    incident: dict[str, Any],
    agent: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    facts = agent_facts_from_row(agent) if agent else {}
    system = str(facts.get("system") or "").lower()
    windows = "windows" in system
    log_path = r"C:\Windows\System32\winevt\Logs\Security.evtx" if windows else "/var/log/auth.log"
    syslog_path = r"C:\Windows\Temp" if windows else "/var/log/syslog"
    list_path = r"C:\Windows\Temp" if windows else "/tmp"
    host = str((agent or {}).get("hostname") or incident.get("host") or "目标主机")
    ip = preferred_agent_address(str((agent or {}).get("address") or ""), facts) or "未知 IP"
    items = [
        {
            "id": "collect_snapshot",
            "kind": "action",
            "action": "collect_snapshot",
            "params": {},
            "title": "采集主机快照",
            "detail": f"读取 {host}（{ip}）的系统、进程、网络和默认目录列表。",
            "command": "平台动作 collect_snapshot",
            "risk": "readonly",
        },
        {
            "id": "list_directory",
            "kind": "action",
            "action": "list_directory",
            "params": {"path": list_path},
            "title": f"列出 {list_path}",
            "detail": "只返回文件名、类型、大小和时间，不读取文件内容。",
            "command": f"平台动作 list_directory {list_path}",
            "risk": "readonly",
        },
        {
            "id": "collect_auth_log",
            "kind": "action",
            "action": "collect_logs",
            "params": {"path": "/var/log/auth.log" if not windows else "/var/log/syslog"},
            "title": "采集认证/系统日志",
            "detail": "仅允许白名单日志路径。Windows 主机请改用已配置的白名单路径。",
            "command": "平台动作 collect_logs",
            "risk": "readonly",
        },
        {
            "id": "ref_process",
            "kind": "reference",
            "title": "人工核对进程",
            "detail": "平台不会执行任意命令，以下仅供操作员在主机上人工核对。",
            "command": "tasklist /V" if windows else "ps -eo pid,ppid,user,etime,comm,args --sort=-%cpu",
            "risk": "reference",
        },
        {
            "id": "ref_network",
            "kind": "reference",
            "title": "人工核对网络连接",
            "detail": "平台不会执行任意命令，以下仅供操作员在主机上人工核对。",
            "command": "netstat -ano" if windows else "ss -tunap",
            "risk": "reference",
        },
        {
            "id": "collect_persistence",
            "kind": "action",
            "action": "collect_persistence",
            "params": {},
            "title": "采集持久化项",
            "detail": "只读收集计划任务、启动项、定时器和已启用服务。",
            "command": "平台动作 collect_persistence",
            "risk": "readonly",
        },
        {
            "id": "collect_accounts",
            "kind": "action",
            "action": "collect_accounts",
            "params": {},
            "title": "采集账号与登录会话",
            "detail": "只读收集本地账号、当前会话和最近登录，不读取密码哈希。",
            "command": "平台动作 collect_accounts",
            "risk": "readonly",
        },
        {
            "id": "isolate_host",
            "kind": "containment",
            "action": "isolate_host",
            "params": {},
            "title": "申请隔离主机",
            "detail": "遏制动作只会进入待审批，需操作员连续确认两次后才会执行。",
            "command": "平台动作 isolate_host",
            "risk": "containment",
        },
        {
            "id": "lift_isolation",
            "kind": "containment",
            "action": "lift_isolation",
            "params": {},
            "title": "申请解除隔离",
            "detail": "恢复主机网络前需再次连续确认两次。",
            "command": "平台动作 lift_isolation",
            "risk": "containment",
        },
    ]
    if windows:
        items[2]["params"] = {"path": syslog_path}
        items[2]["detail"] = "当前日志采集以平台白名单为准；Windows 请先确认白名单路径。"
    else:
        items[2]["params"] = {"path": log_path}
    return items


def local_analysis(incident: dict[str, Any], prompt: str = "") -> dict[str, Any]:
    text = f"{incident.get('title','')} {incident.get('description','')}".lower()
    evidence = []
    recommendations = ["保全当前主机和网络证据", "关联同一资产近 24 小时的审计事件", "在执行隔离前记录当前连接和登录会话"]
    if "powershell" in text or "下载" in text:
        evidence += ["Encoded PowerShell 行为", "脚本解释器拉取远程内容"]
        recommendations.insert(0, "优先隔离主机并采集进程、网络和内存快照")
    elif "登录" in text or "mfa" in text:
        evidence += ["连续认证失败", "身份上下文异常"]
        recommendations.insert(0, "吊销异常会话并校验账号的 MFA 与来源地址")
    elif "外联" in text or "域名" in text:
        evidence += ["命中本地威胁情报规则", "需要补充 DNS 与连接时间线"]
    else:
        evidence += ["规则引擎命中事件特征", "当前上下文不足以完成定性"]
    return {
        "mode": "local-fallback",
        "model": os.getenv("LOCALRA_AI_MODEL", "local-rule-engine"),
        "confidence": 0.87 if incident.get("severity") == "high" else 0.76,
        "summary": f"{incident.get('title','该事件')}需要结合资产上下文和时间线继续研判。{prompt[:120]}",
        "evidence": evidence,
        "recommendations": recommendations,
        "action_recommendations": build_response_recommendations(incident),
        "generated_at": now_iso(),
    }


def call_model(incident: dict[str, Any], prompt: str = "", config: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = config or {}
    base_url = str(cfg.get("base_url", "")).strip()
    api_key = str(cfg.get("api_key", "")).strip()
    if not base_url:
        return local_analysis(incident, prompt)
    is_anthropic = cfg.get("provider") == "anthropic" or "/anthropic" in base_url.lower()
    endpoint = base_url.rstrip("/")
    model = str(cfg.get("model") or "glm-4.5-air")
    system_prompt = str(cfg.get("system_prompt") or "你是应急响应分析助手。基于已提供事实输出结构化研判。")
    temperature = float(cfg.get("temperature", 0.1))
    max_tokens = int(cfg.get("max_tokens", 1200))
    timeout_seconds = int(cfg.get("timeout_seconds", 20))
    user_content = json.dumps({"incident": incident, "prompt": prompt}, ensure_ascii=False)
    if is_anthropic:
        if endpoint.endswith("/anthropic"):
            endpoint += "/v1/messages"
        elif not endpoint.endswith("/messages"):
            endpoint += "/messages"
        body = {"model": model, "max_tokens": max_tokens, "temperature": temperature, "system": system_prompt, "messages": [{"role": "user", "content": user_content}]}
        headers = {"Content-Type": "application/json", "anthropic-version": "2023-06-01"}
        if api_key:
            headers["x-api-key"] = api_key
            headers["Authorization"] = f"Bearer {api_key}"
    else:
        if not endpoint.endswith("/chat/completions"):
            endpoint += "/chat/completions"
        body = {"model": model, "temperature": temperature, "max_tokens": max_tokens, "messages": [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_content}]}
        headers = {"Content-Type": "application/json"}
        if api_key: headers["Authorization"] = f"Bearer {api_key}"
    request = urllib.request.Request(endpoint, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
            payload = json.loads(response.read().decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("invalid model payload")
        if payload.get("success") is False or payload.get("error"):
            raise ValueError("model provider rejected the request")
        if is_anthropic:
            blocks = payload.get("content", [])
            content = "\n".join(str(block.get("text") or "") for block in blocks if isinstance(block, dict)).strip()
        else:
            content = str(payload.get("choices", [{}])[0].get("message", {}).get("content", "")).strip()
        if not content:
            raise ValueError("empty model content")
        return {"mode": "remote-compatible", "protocol": "anthropic" if is_anthropic else "openai-compatible", "model": model, "confidence": None, "summary": content, "evidence": [], "recommendations": [], "generated_at": now_iso()}
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, KeyError, IndexError, ValueError) as exc:
        fallback = local_analysis(incident, prompt)
        fallback["fallback_reason"] = f"模型调用失败：{type(exc).__name__}"
        return fallback


AGENT_TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "get_platform_state",
        "description": "读取当前事件、子端在线状态、本事件任务、证据清单和允许采集的日志路径。",
        "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "read_evidence",
        "description": "按证据 ID 读取元数据；若文件可读则返回最多 2000 字符内容。",
        "input_schema": {
            "type": "object",
            "properties": {"evidence_id": {"type": "string", "description": "证据 ID"}},
            "required": ["evidence_id"],
        },
    },
    {
        "name": "collect_host_snapshot",
        "description": "向事件选定子端下发只读主机快照采集任务，并等待完成。",
        "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "collect_host_logs",
        "description": "向事件选定子端下发白名单日志采集任务。path 必须是平台允许的绝对路径。",
        "input_schema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "白名单日志绝对路径"}},
            "required": ["path"],
        },
    },
    {
        "name": "list_host_files",
        "description": "向事件选定子端下发只读目录列表任务。只返回文件名、类型、大小和时间，不读取文件内容。path 必须是绝对路径。",
        "input_schema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "要列出的绝对目录路径"}},
            "required": ["path"],
        },
    },
    {
        "name": "collect_host_persistence",
        "description": "向事件选定子端下发只读持久化项采集，包括计划任务、启动项、定时器和已启用服务。",
        "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "collect_host_accounts",
        "description": "向事件选定子端下发只读账号与登录会话采集。不读取密码哈希。",
        "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "propose_containment",
        "description": "提出遏制申请。action 应为 isolate_host、kill_process 或 disable_account。任务只会进入待审批或被策略拒绝，模型不能批准或执行。",
        "input_schema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "isolate_host / kill_process / disable_account"},
                "params": {"type": "object", "description": "动作参数，例如 pid 或 account"},
            },
            "required": ["action"],
        },
    },
]


def message_stamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def insert_message_row(
    conn: sqlite3.Connection,
    incident_id: str,
    role: str,
    content: str,
    meta: dict[str, Any],
) -> str:
    message_id = f"MSG-{uuid.uuid4().hex[:12]}"
    conn.execute(
        "INSERT INTO messages(id,incident_id,role,content,meta,created_at) VALUES (?,?,?,?,?,?)",
        (message_id, incident_id, role, content, json.dumps(meta, ensure_ascii=False), message_stamp()),
    )
    return message_id


def agent_max_steps() -> int:
    try:
        return max(1, int(os.getenv("LOCALRA_AGENT_MAX_STEPS") or "6"))
    except (TypeError, ValueError):
        return 6


def tool_wait_seconds() -> int:
    try:
        return max(1, int(os.getenv("LOCALRA_TOOL_WAIT") or "20"))
    except (TypeError, ValueError):
        return 20


def model_protocol(cfg: dict[str, Any]) -> str:
    base_url = str(cfg.get("base_url") or "").strip()
    if cfg.get("provider") == "anthropic" or "/anthropic" in base_url.lower():
        return "anthropic"
    return "openai-compatible"


def model_endpoint(cfg: dict[str, Any], protocol: str) -> str:
    endpoint = str(cfg.get("base_url") or "").strip().rstrip("/")
    if protocol == "anthropic":
        if endpoint.endswith("/anthropic"):
            endpoint += "/v1/messages"
        elif not endpoint.endswith("/messages"):
            endpoint += "/messages"
        return endpoint
    if not endpoint.endswith("/chat/completions"):
        endpoint += "/chat/completions"
    return endpoint


def agent_tool_payloads(protocol: str) -> list[dict[str, Any]]:
    if protocol == "anthropic":
        return [
            {"name": spec["name"], "description": spec["description"], "input_schema": spec["input_schema"]}
            for spec in AGENT_TOOL_SPECS
        ]
    return [
        {
            "type": "function",
            "function": {
                "name": spec["name"],
                "description": spec["description"],
                "parameters": spec["input_schema"],
            },
        }
        for spec in AGENT_TOOL_SPECS
    ]


def parse_tool_input(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def tool_result_ok(result: dict[str, Any]) -> bool:
    if result.get("ok") is False:
        return False
    status = str(result.get("status") or "")
    if status in {"failed", "rejected", "timeout"}:
        return False
    if result.get("error"):
        return False
    return True


def summarize_tool_result(name: str, result: dict[str, Any]) -> str:
    if name in {"collect_host_snapshot", "collect_host_logs", "list_host_files", "collect_host_persistence", "collect_host_accounts"}:
        evidence = result.get("evidence") if isinstance(result.get("evidence"), list) else []
        status = str(result.get("status") or "unknown")
        extra = f", {result.get('error')}" if result.get("error") else ""
        return f"{status}, evidence {len(evidence)}{extra}"
    if name == "propose_containment":
        status = str(result.get("status") or "unknown")
        task_id = str(result.get("task_id") or "")
        extra = f", {result.get('error')}" if result.get("error") else ""
        return f"{status} {task_id}{extra}".strip()
    if name == "read_evidence":
        if result.get("error"):
            return str(result.get("error"))
        return f"read {result.get('id') or result.get('evidence_id') or ''}".strip()
    if name == "get_platform_state":
        tasks = result.get("tasks") if isinstance(result.get("tasks"), list) else []
        evidence = result.get("evidence") if isinstance(result.get("evidence"), list) else []
        return f"tasks {len(tasks)}, evidence {len(evidence)}"
    if result.get("error"):
        return str(result.get("error"))
    return "ok"


def refresh_db(conn: sqlite3.Connection) -> None:
    conn.commit()


def wait_for_readonly_task(conn: sqlite3.Connection, task_id: str) -> dict[str, Any]:
    deadline = time.time() + tool_wait_seconds()
    last: dict[str, Any] = {}
    while True:
        refresh_db(conn)
        row = conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        last = public_task(row) if row else {"id": task_id, "status": "failed", "error": "task_missing", "result": {}}
        status = str(last.get("status") or "")
        if status in {"succeeded", "failed", "rejected"}:
            return last
        if time.time() >= deadline:
            last["status"] = status or "timeout"
            last["error"] = str(last.get("error") or "timeout")
            last["timed_out"] = True
            return last
        time.sleep(1)


def evidence_brief(items: list[Any]) -> list[dict[str, Any]]:
    brief: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        brief.append({
            "name": item.get("name"),
            "sha256": item.get("sha256"),
            "size": item.get("size"),
        })
    return brief


def collect_task_evidence(conn: sqlite3.Connection, incident_id: str, task: dict[str, Any]) -> list[dict[str, Any]]:
    result = task.get("result") if isinstance(task.get("result"), dict) else {}
    from_result = evidence_brief(result.get("evidence") if isinstance(result.get("evidence"), list) else [])
    if from_result:
        return from_result
    created_at = str(task.get("created_at") or "")
    rows = conn.execute(
        "SELECT name, sha256, size, created_at FROM evidence WHERE incident_id=? ORDER BY created_at DESC",
        (incident_id,),
    ).fetchall()
    collected = []
    for row in rows:
        item = dict(row)
        if created_at and str(item.get("created_at") or "") < created_at:
            continue
        collected.append({"name": item.get("name"), "sha256": item.get("sha256"), "size": item.get("size")})
    return collected


def tool_get_platform_state(conn: sqlite3.Connection, incident: dict[str, Any]) -> dict[str, Any]:
    incident_id = str(incident.get("id") or "")
    agents = []
    for row in conn.execute("SELECT * FROM agents ORDER BY id").fetchall():
        public = public_agent(row)
        facts = public.get("facts") if isinstance(public.get("facts"), dict) else {}
        agents.append({
            "id": public.get("id"),
            "hostname": public.get("hostname"),
            "address": public.get("address"),
            "status": public.get("status"),
            "online": bool(public.get("online")),
            "primary_ip": facts.get("primary_ip") or public.get("address"),
            "system": facts.get("system") or "",
        })
    tasks = []
    for row in conn.execute(
        "SELECT id, action, status, approval_count FROM tasks WHERE incident_id=? ORDER BY created_at DESC",
        (incident_id,),
    ).fetchall():
        item = dict(row)
        tasks.append({
            "id": item.get("id"),
            "action": item.get("action"),
            "status": item.get("status"),
            "approval_count": item.get("approval_count"),
        })
    evidence = []
    for row in conn.execute(
        "SELECT id, name, sha256 FROM evidence WHERE incident_id=? ORDER BY created_at DESC",
        (incident_id,),
    ).fetchall():
        item = dict(row)
        evidence.append({"id": item.get("id"), "name": item.get("name"), "sha256": item.get("sha256")})
    current = incident
    if incident_id:
        stored = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if stored:
            current = row_dict(stored)
    return {
        "incident": current,
        "agents": agents,
        "tasks": tasks,
        "evidence": evidence,
        "log_allowlist": policy.log_allowlist(),
    }


def tool_read_evidence(conn: sqlite3.Connection, incident: dict[str, Any], tool_input: dict[str, Any]) -> dict[str, Any]:
    evidence_id = str(tool_input.get("evidence_id") or "").strip()
    if not evidence_id:
        return {"ok": False, "error": "evidence_id required"}
    row = conn.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,)).fetchone()
    if not row:
        return {"ok": False, "error": "evidence not found", "evidence_id": evidence_id}
    item = row_dict(row)
    incident_id = str(incident.get("id") or "")
    if incident_id and str(item.get("incident_id") or "") != incident_id:
        return {"ok": False, "error": "evidence not in this incident", "evidence_id": evidence_id}
    content = ""
    readable = False
    path_value = str(item.get("path") or "")
    if path_is_under_evidence(path_value):
        try:
            evidence_path = resolve_evidence_path(path_value)
            if evidence_path.exists() and evidence_path.is_file():
                content = evidence_path.read_text(encoding="utf-8", errors="replace")[:2000]
                readable = True
        except (OSError, ValueError):
            readable = False
    return {
        "id": item.get("id"),
        "incident_id": item.get("incident_id"),
        "name": item.get("name"),
        "path": item.get("path"),
        "size": item.get("size"),
        "sha256": item.get("sha256"),
        "source": item.get("source"),
        "created_at": item.get("created_at"),
        "readable": readable,
        "content": content,
    }


def tool_collect_readonly(
    conn: sqlite3.Connection,
    incident: dict[str, Any],
    agent_id: str,
    action: str,
    params: dict[str, Any],
) -> dict[str, Any]:
    incident_id = str(incident.get("id") or "")
    chosen_agent = str(agent_id or "agent-local-vm")
    task = create_task(
        conn,
        {
            "incident_id": incident_id,
            "agent_id": chosen_agent,
            "action": action,
            "params": params,
        },
        "ai-agent",
    )
    refresh_db(conn)
    status = str(task.get("status") or "")
    if status == "rejected":
        return {
            "task_id": task.get("id"),
            "status": "rejected",
            "error": str(task.get("error") or "rejected"),
            "evidence": [],
        }
    finished = wait_for_readonly_task(conn, str(task.get("id") or ""))
    evidence = collect_task_evidence(conn, incident_id, finished)
    payload = {
        "task_id": finished.get("id") or task.get("id"),
        "status": finished.get("status"),
        "error": str(finished.get("error") or ""),
        "evidence": evidence,
    }
    if finished.get("timed_out"):
        payload["status"] = str(finished.get("status") or "timeout")
        payload["error"] = str(finished.get("error") or "timeout")
    return payload


def tool_propose_containment(
    conn: sqlite3.Connection,
    incident: dict[str, Any],
    agent_id: str,
    tool_input: dict[str, Any],
) -> dict[str, Any]:
    action = str(tool_input.get("action") or "").strip()
    params = tool_input.get("params") if isinstance(tool_input.get("params"), dict) else {}
    task = create_task(
        conn,
        {
            "incident_id": str(incident.get("id") or ""),
            "agent_id": str(agent_id or "agent-local-vm"),
            "action": action,
            "params": params,
        },
        "ai-agent",
    )
    refresh_db(conn)
    status = str(task.get("status") or "")
    error = str(task.get("error") or "")
    if status in {"queued", "running", "succeeded"}:
        # Containment must never be auto-queued or executed by the model loop.
        error = error or "containment_must_not_execute"
    return {
        "task_id": task.get("id"),
        "status": status,
        "approval_required": status == "pending_approval",
        "error": error,
    }


def execute_agent_tool(
    conn: sqlite3.Connection,
    incident: dict[str, Any],
    agent_id: str,
    name: str,
    tool_input: dict[str, Any],
) -> dict[str, Any]:
    try:
        if name == "get_platform_state":
            return tool_get_platform_state(conn, incident)
        if name == "read_evidence":
            return tool_read_evidence(conn, incident, tool_input)
        if name == "collect_host_snapshot":
            return tool_collect_readonly(conn, incident, agent_id, "collect_snapshot", {})
        if name == "collect_host_logs":
            return tool_collect_readonly(
                conn,
                incident,
                agent_id,
                "collect_logs",
                {"path": str(tool_input.get("path") or "")},
            )
        if name == "list_host_files":
            return tool_collect_readonly(
                conn,
                incident,
                agent_id,
                "list_directory",
                {"path": str(tool_input.get("path") or "")},
            )
        if name == "collect_host_persistence":
            return tool_collect_readonly(conn, incident, agent_id, "collect_persistence", {})
        if name == "collect_host_accounts":
            return tool_collect_readonly(conn, incident, agent_id, "collect_accounts", {})
        if name == "propose_containment":
            return tool_propose_containment(conn, incident, agent_id, tool_input)
        return {"ok": False, "error": f"unknown_tool:{name}"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def persist_tool_call_message(
    conn: sqlite3.Connection,
    incident_id: str,
    name: str,
    tool_input: dict[str, Any],
    result: dict[str, Any],
) -> None:
    ok = tool_result_ok(result)
    summary = summarize_tool_result(name, result)
    insert_message_row(
        conn,
        incident_id,
        "assistant",
        f"调用工具 {name}",
        {"type": "tool_call", "tool": name, "input": tool_input, "ok": ok, "summary": summary},
    )
    refresh_db(conn)


def persist_final_analysis(
    conn: sqlite3.Connection,
    incident_id: str,
    analysis: dict[str, Any],
) -> None:
    meta = {
        "mode": str(analysis.get("mode") or ""),
        "model": str(analysis.get("model") or ""),
        "protocol": str(analysis.get("protocol") or ""),
        "fallback_reason": str(analysis.get("fallback_reason") or ""),
        "steps": analysis.get("steps", 0),
        "type": "final",
        "recommendations": analysis.get("action_recommendations") or analysis.get("recommendations") or [],
    }
    insert_message_row(conn, incident_id, "assistant", str(analysis.get("summary") or ""), meta)
    refresh_db(conn)


HISTORY_KEEP_RECENT = 8
HISTORY_COMPRESS_AFTER = 12


def conversational_messages(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    result = []
    for item in items:
        meta = item.get("meta") if isinstance(item.get("meta"), dict) else {}
        if str(meta.get("type") or "") == "tool_call":
            continue
        role = str(item.get("role") or "")
        if role in {"operator", "user", "assistant"}:
            result.append(item)
    return result


def compress_history_digest(items: list[dict[str, Any]]) -> str:
    lines = ["此前应急会话已压缩，保留关键问答与结论："]
    for item in items[-24:]:
        role = "操作员" if str(item.get("role") or "") in {"operator", "user"} else "代理"
        content = " ".join(str(item.get("content") or "").split())
        if len(content) > 180:
            content = content[:180] + "…"
        if content:
            lines.append(f"- {role}：{content}")
    return "\n".join(lines)[:3500]


def load_incident_memory(conn: sqlite3.Connection, incident_id: str) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM incident_memory WHERE incident_id=?", (incident_id,)).fetchone()
    return row_dict(row) if row else {"incident_id": incident_id, "summary": "", "covered_until": "", "source_count": 0}


def refresh_incident_memory(conn: sqlite3.Connection, incident_id: str, older: list[dict[str, Any]]) -> dict[str, Any]:
    if not older:
        return load_incident_memory(conn, incident_id)
    covered_until = str(older[-1].get("id") or "")
    current = load_incident_memory(conn, incident_id)
    if str(current.get("covered_until") or "") == covered_until and str(current.get("summary") or "").strip():
        return current
    summary = compress_history_digest(older)
    stamp = now_iso()
    conn.execute(
        """INSERT INTO incident_memory(incident_id,summary,covered_until,source_count,updated_at)
           VALUES (?,?,?,?,?)
           ON CONFLICT(incident_id) DO UPDATE SET summary=excluded.summary, covered_until=excluded.covered_until,
           source_count=excluded.source_count, updated_at=excluded.updated_at""",
        (incident_id, summary, covered_until, len(older), stamp),
    )
    return {"incident_id": incident_id, "summary": summary, "covered_until": covered_until, "source_count": len(older), "updated_at": stamp}


def load_agent_history(conn: sqlite3.Connection, incident_id: str, user_text: str) -> list[dict[str, str]]:
    rows = conn.execute(
        "SELECT * FROM messages WHERE incident_id=? ORDER BY created_at, id",
        (incident_id,),
    ).fetchall()
    items = [row_dict(row) for row in rows]
    if items:
        last = items[-1]
        last_meta = last.get("meta") if isinstance(last.get("meta"), dict) else {}
        if (
            str(last.get("role") or "") == "operator"
            and str(last.get("content") or "") == user_text
            and str(last_meta.get("mode") or "") == "operator"
        ):
            items = items[:-1]
    conversational = conversational_messages(items)
    history: list[dict[str, str]] = []
    recent = conversational
    if len(conversational) > HISTORY_COMPRESS_AFTER:
        older = conversational[:-HISTORY_KEEP_RECENT]
        recent = conversational[-HISTORY_KEEP_RECENT:]
        memory = refresh_incident_memory(conn, incident_id, older)
        summary = str(memory.get("summary") or "").strip()
        if summary:
            history.append({"role": "user", "content": summary})
    for item in recent:
        role = str(item.get("role") or "")
        content = str(item.get("content") or "")
        if role in {"operator", "user"}:
            history.append({"role": "user", "content": content})
        elif role == "assistant":
            history.append({"role": "assistant", "content": content})
    return history


def normalize_anthropic_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    for message in messages:
        role = str(message.get("role") or "user")
        content = message.get("content")
        if role not in {"user", "assistant"}:
            role = "user"
        if normalized and normalized[-1]["role"] == role and isinstance(normalized[-1]["content"], str) and isinstance(content, str):
            normalized[-1]["content"] = f"{normalized[-1]['content']}\n{content}"
            continue
        normalized.append({"role": role, "content": content})
    if not normalized or normalized[0]["role"] != "user":
        normalized.insert(0, {"role": "user", "content": "继续当前应急研判。"})
    return normalized


def invoke_agent_model(
    cfg: dict[str, Any],
    protocol: str,
    system_prompt: str,
    messages: list[dict[str, Any]],
) -> dict[str, Any]:
    api_key = str(cfg.get("api_key") or "").strip()
    model = str(cfg.get("model") or "glm-4.5-air")
    temperature = float(cfg.get("temperature", 0.1))
    max_tokens = int(cfg.get("max_tokens", 1200))
    timeout_seconds = max(int(cfg.get("timeout_seconds") or 20), 30)
    endpoint = model_endpoint(cfg, protocol)
    tools = agent_tool_payloads(protocol)
    if protocol == "anthropic":
        body = {
            "model": model,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "system": system_prompt,
            "messages": normalize_anthropic_messages(messages),
            "tools": tools,
        }
        headers = {"Content-Type": "application/json", "anthropic-version": "2023-06-01"}
        if api_key:
            headers["x-api-key"] = api_key
            headers["Authorization"] = f"Bearer {api_key}"
    else:
        body = {
            "model": model,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "messages": [{"role": "system", "content": system_prompt}, *messages],
            "tools": tools,
        }
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
    request = urllib.request.Request(endpoint, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
    with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
        payload = json.loads(response.read().decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("invalid model payload")
    if payload.get("success") is False or payload.get("error"):
        raise ValueError("model provider rejected the request")
    return payload


def parse_agent_model_response(payload: dict[str, Any], protocol: str) -> dict[str, Any]:
    if protocol == "anthropic":
        blocks = payload.get("content", [])
        if not isinstance(blocks, list):
            raise ValueError("invalid model payload")
        text_parts: list[str] = []
        tool_calls: list[dict[str, Any]] = []
        for block in blocks:
            if not isinstance(block, dict):
                continue
            if block.get("type") == "text":
                text_parts.append(str(block.get("text") or ""))
            elif block.get("type") == "tool_use":
                tool_calls.append({
                    "id": str(block.get("id") or f"tu_{uuid.uuid4().hex[:8]}"),
                    "name": str(block.get("name") or ""),
                    "input": parse_tool_input(block.get("input")),
                })
        return {
            "text": "\n".join(part for part in text_parts if part).strip(),
            "tool_calls": tool_calls,
            "raw_content": blocks,
            "raw_message": None,
        }
    choices = payload.get("choices") or []
    if not choices or not isinstance(choices[0], dict):
        raise ValueError("invalid model payload")
    message = choices[0].get("message") if isinstance(choices[0].get("message"), dict) else {}
    tool_calls = []
    for call in message.get("tool_calls") or []:
        if not isinstance(call, dict):
            continue
        function = call.get("function") if isinstance(call.get("function"), dict) else {}
        tool_calls.append({
            "id": str(call.get("id") or f"call_{uuid.uuid4().hex[:8]}"),
            "name": str(function.get("name") or ""),
            "input": parse_tool_input(function.get("arguments")),
        })
    return {
        "text": str(message.get("content") or "").strip(),
        "tool_calls": tool_calls,
        "raw_content": None,
        "raw_message": message,
    }


def build_agent_system_prompt(cfg: dict[str, Any], incident: dict[str, Any], agent_id: str) -> str:
    configured = str(cfg.get("system_prompt") or "你是应急响应分析助手。基于已提供事实输出结构化研判。").strip()
    return (
        f"{configured}\n\n"
        f"{policy.builtin_rules()}\n"
        f"当前事件：{json.dumps(incident, ensure_ascii=False)}\n"
        f"选定子端：{agent_id}\n"
        "你是应急响应总控代理。自主决定调用哪些工具收集证据，逐步研判，最后给出结构化结论（事件定性、证据、影响、下一步）。"
        "下一步请优先给出平台可执行动作：collect_snapshot、list_directory、collect_logs、propose_containment。"
        "可以附带只读排查命令供操作员人工核对，但必须标明平台不会执行任意 shell。只能通过 propose_containment 提出遏制，操作员会双确认后才执行。"
    )


def analysis_from_final_text(
    cfg: dict[str, Any],
    protocol: str,
    text: str,
    steps: int,
    fallback_reason: str = "",
) -> dict[str, Any]:
    return {
        "mode": "remote-compatible",
        "protocol": protocol,
        "model": str(cfg.get("model") or "glm-4.5-air"),
        "confidence": None,
        "summary": text,
        "evidence": [],
        "recommendations": [],
        "action_recommendations": [],
        "generated_at": now_iso(),
        "fallback_reason": fallback_reason,
        "steps": steps,
    }


def run_agent_loop(
    conn: sqlite3.Connection,
    incident: dict[str, Any],
    user_text: str,
    agent_id: str,
    actor: str,
) -> dict[str, Any]:
    del actor  # containment approvals stay operator-only; tools always create tasks as ai-agent
    incident = dict(incident or {})
    incident_id = str(incident.get("id") or "")
    chosen_agent = str(agent_id or "agent-local-vm")
    cfg = effective_ai_config(conn)
    agent_row = conn.execute("SELECT * FROM agents WHERE id=?", (chosen_agent,)).fetchone()
    recommendations = build_response_recommendations(incident, dict(agent_row) if agent_row else None)
    if not str(cfg.get("base_url") or "").strip():
        analysis = local_analysis(incident, user_text)
        analysis["fallback_reason"] = str(analysis.get("fallback_reason") or "")
        analysis["protocol"] = str(analysis.get("protocol") or "")
        analysis["steps"] = 0
        analysis["action_recommendations"] = recommendations
        persist_final_analysis(conn, incident_id, analysis)
        return analysis

    protocol = model_protocol(cfg)
    system_prompt = build_agent_system_prompt(cfg, incident, chosen_agent)
    messages: list[dict[str, Any]] = [*load_agent_history(conn, incident_id, user_text), {"role": "user", "content": user_text}]
    max_steps = agent_max_steps()
    steps = 0
    last_text = ""
    try:
        while steps < max_steps:
            steps += 1
            payload = invoke_agent_model(cfg, protocol, system_prompt, messages)
            parsed = parse_agent_model_response(payload, protocol)
            last_text = str(parsed.get("text") or "")
            tool_calls = parsed.get("tool_calls") or []
            if not tool_calls:
                if not last_text:
                    raise ValueError("empty model content")
                analysis = analysis_from_final_text(cfg, protocol, last_text, steps)
                analysis["action_recommendations"] = recommendations
                persist_final_analysis(conn, incident_id, analysis)
                return analysis
            executed: list[tuple[dict[str, Any], dict[str, Any]]] = []
            for call in tool_calls:
                name = str(call.get("name") or "")
                tool_input = call.get("input") if isinstance(call.get("input"), dict) else {}
                result = execute_agent_tool(conn, incident, chosen_agent, name, tool_input)
                persist_tool_call_message(conn, incident_id, name, tool_input, result)
                executed.append((call, result))
            if protocol == "anthropic":
                raw_content = parsed.get("raw_content")
                messages.append({"role": "assistant", "content": raw_content if isinstance(raw_content, list) else []})
                messages.append({
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": str(call.get("id") or ""),
                            "content": json.dumps(result, ensure_ascii=False),
                        }
                        for call, result in executed
                    ],
                })
            else:
                raw_message = parsed.get("raw_message") if isinstance(parsed.get("raw_message"), dict) else {}
                assistant_message = {
                    "role": "assistant",
                    "content": raw_message.get("content"),
                    "tool_calls": raw_message.get("tool_calls") or [
                        {
                            "id": str(call.get("id") or ""),
                            "type": "function",
                            "function": {
                                "name": str(call.get("name") or ""),
                                "arguments": json.dumps(call.get("input") or {}, ensure_ascii=False),
                            },
                        }
                        for call, _result in executed
                    ],
                }
                messages.append(assistant_message)
                for call, result in executed:
                    messages.append({
                        "role": "tool",
                        "tool_call_id": str(call.get("id") or ""),
                        "content": json.dumps(result, ensure_ascii=False),
                    })
        summary = last_text or "已达到最大推理步数，请结合已采集证据继续人工研判。"
        analysis = analysis_from_final_text(cfg, protocol, summary, steps, "达到最大推理步数")
        analysis["action_recommendations"] = recommendations
        persist_final_analysis(conn, incident_id, analysis)
        return analysis
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, KeyError, IndexError, ValueError, OSError) as exc:
        fallback = local_analysis(incident, user_text)
        fallback["fallback_reason"] = f"模型调用失败：{type(exc).__name__}"
        fallback["protocol"] = protocol
        fallback["steps"] = steps
        fallback["action_recommendations"] = recommendations
        persist_final_analysis(conn, incident_id, fallback)
        return fallback


AGENT_DOWNLOAD_FILES = {"agent.py", "policy.py", "safe_executor.py"}
DEFAULT_AGENT_CAPABILITIES = sorted(policy.READONLY_ACTIONS | {"isolate_host", "kill_process", "disable_account"})


def sanitize_hostname(hostname: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", str(hostname or "").strip())
    cleaned = cleaned.strip(".-_")[:48]
    return cleaned or "host"


def platform_host_port(handler: "Handler") -> str:
    origin = handler.current_origin()
    if origin.startswith("http://"):
        return origin[len("http://"):]
    if origin.startswith("https://"):
        return origin[len("https://"):]
    return origin


def lookup_enrollment(conn: sqlite3.Connection, token: str) -> sqlite3.Row | None:
    token = str(token or "").strip()
    if not token:
        return None
    return conn.execute("SELECT * FROM enrollments WHERE token_hash=?", (hash_secret(token),)).fetchone()


def enrollment_usable(row: sqlite3.Row | None) -> bool:
    if not row:
        return False
    if str(row["used_at"] or "").strip():
        return False
    expires_at = str(row["expires_at"] or "")
    return bool(expires_at) and expires_at >= now_iso()


def enrollment_error(row: sqlite3.Row | None) -> str:
    if not row:
        return "invalid_token"
    if str(row["used_at"] or "").strip():
        return "token_used"
    expires_at = str(row["expires_at"] or "")
    if not expires_at or expires_at < now_iso():
        return "token_expired"
    return "invalid_token"


def capabilities_json(value: Any) -> str:
    if isinstance(value, list):
        items = [str(item) for item in value]
    elif isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
            items = [str(item) for item in parsed] if isinstance(parsed, list) else list(DEFAULT_AGENT_CAPABILITIES)
        except json.JSONDecodeError:
            items = list(DEFAULT_AGENT_CAPABILITIES)
    else:
        items = list(DEFAULT_AGENT_CAPABILITIES)
    return json.dumps(items, ensure_ascii=False)


def linux_install_script(host_port: str, token: str) -> str:
    platform_url = f"http://{host_port}"
    return f"""#!/usr/bin/env bash
set -e
AGENT_DIR="${{AGENT_DIR:-/opt/localra-agent}}"
UNIT_NAME="${{UNIT_NAME:-localra-agent.service}}"
PLATFORM_URL="{platform_url}"
ENROLL_TOKEN="{token}"

mkdir -p "$AGENT_DIR"

download_file() {{
  local name="$1"
  local dest="$AGENT_DIR/$name"
  local url="$PLATFORM_URL/agent-files/$name?token=$ENROLL_TOKEN"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$dest" "$url"
  else
    echo "curl or wget is required" >&2
    exit 1
  fi
}}

download_file agent.py
download_file policy.py
download_file safe_executor.py

ENROLL_JSON=$(curl -fsS -X POST "$PLATFORM_URL/api/agent/enroll" \\
  -H "Content-Type: application/json" \\
  -d "{{\\"enroll_token\\":\\"$ENROLL_TOKEN\\",\\"hostname\\":\\"$(hostname)\\",\\"mode\\":\\"both\\",\\"push_port\\":4176}}")
AGENT_ID=$(printf '%s' "$ENROLL_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["agent_id"])')
AGENT_SECRET=$(printf '%s' "$ENROLL_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["secret"])')

cat > "$AGENT_DIR/agent.env" <<EOF
LOCALRA_PLATFORM=$PLATFORM_URL
LOCALRA_AGENT_ID=$AGENT_ID
LOCALRA_AGENT_SECRET=$AGENT_SECRET
LOCALRA_AGENT_MODE=both
LOCALRA_AGENT_HOST=0.0.0.0
LOCALRA_AGENT_PORT=4176
LOCALRA_AGENT_DATA=$AGENT_DIR/data
EOF
chmod 600 "$AGENT_DIR/agent.env"
mkdir -p "$AGENT_DIR/data"

cat > "/etc/systemd/system/$UNIT_NAME" <<EOF
[Unit]
Description=LocalRA controlled response agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$AGENT_DIR
EnvironmentFile=$AGENT_DIR/agent.env
ExecStart=/usr/bin/python3 $AGENT_DIR/agent.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now "$UNIT_NAME"
sleep 1
systemctl is-active "$UNIT_NAME"
curl -fsS "$PLATFORM_URL/api/health"
echo
echo "deployed agent_id=$AGENT_ID dir=$AGENT_DIR unit=$UNIT_NAME platform=$PLATFORM_URL"
"""


def windows_install_script(host_port: str, token: str) -> str:
    platform_url = f"http://{host_port}"
    return f"""$ErrorActionPreference = 'Stop'
$dir = 'C:\\localra-agent'
$platform = '{platform_url}'
$token = '{token}'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
foreach ($name in @('agent.py', 'policy.py', 'safe_executor.py')) {{
  $uri = $platform + '/agent-files/' + $name + '?token=' + $token
  Invoke-WebRequest -UseBasicParsing -Uri $uri -OutFile (Join-Path $dir $name)
}}
$hostname = $env:COMPUTERNAME
$body = @{{ enroll_token = $token; hostname = $hostname; mode = 'both'; push_port = 4176 }} | ConvertTo-Json
$enroll = Invoke-RestMethod -Method Post -Uri ($platform + '/api/agent/enroll') -ContentType 'application/json' -Body $body
$envPath = Join-Path $dir 'agent.env'
@(
  "LOCALRA_PLATFORM=$platform"
  "LOCALRA_AGENT_ID=$($enroll.agent_id)"
  "LOCALRA_AGENT_SECRET=$($enroll.secret)"
  'LOCALRA_AGENT_MODE=both'
  'LOCALRA_AGENT_HOST=0.0.0.0'
  'LOCALRA_AGENT_PORT=4176'
  "LOCALRA_AGENT_DATA=$dir\\data"
) | Set-Content -Path $envPath -Encoding ASCII
New-Item -ItemType Directory -Force -Path (Join-Path $dir 'data') | Out-Null
Write-Host "Agent enrolled: $($enroll.agent_id)"
Write-Host "Load environment from $envPath, then run:"
Write-Host "  cd $dir"
Write-Host "  Get-Content .\\agent.env | ForEach-Object {{ if ($_ -match '^([^=]+)=(.*)$') {{ Set-Item -Path ('Env:' + $matches[1]) -Value $matches[2] }} }}"
Write-Host "  python agent.py"
Write-Host "Hint: create a scheduled task that loads agent.env and starts python agent.py at boot."
"""


def tcp_probe(address: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((address, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write("[localra] " + (fmt % args) + "\n")

    def request_origin(self) -> str:
        return str(self.headers.get("Origin") or "").strip()

    def current_origin(self) -> str:
        host = str(self.headers.get("Host") or f"{current_host()}:{current_port()}").strip()
        return f"http://{host}"

    def cors_origin(self) -> str | None:
        origin = self.request_origin()
        if origin and origin.rstrip("/") == self.current_origin().rstrip("/"):
            return origin
        return None

    def apply_cors_headers(self) -> None:
        origin = self.cors_origin()
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Credentials", "true")

    def send_json(self, payload: Any, status: int = 200, extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.apply_cors_headers()
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    def send_bytes(self, raw: bytes, content_type: str, status: int = 200, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.apply_cors_headers()
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    def read_body(self) -> dict[str, Any]:
        size = int(self.headers.get("Content-Length", "0"))
        if size > 2_000_000:
            raise ValueError("request body too large")
        raw = self.rfile.read(size) if size else b"{}"
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("JSON object required")
        return payload

    def extract_request_token(self) -> str:
        auth = str(self.headers.get("Authorization") or "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        raw_cookie = str(self.headers.get("Cookie") or "")
        if not raw_cookie:
            return ""
        cookie = SimpleCookie()
        try:
            cookie.load(raw_cookie)
        except Exception:
            return ""
        morsel = cookie.get(SESSION_COOKIE)
        return morsel.value.strip() if morsel else ""

    def current_session(self) -> dict[str, Any] | None:
        session_id = self.extract_request_token()
        if not session_id:
            return None
        conn = db()
        try:
            row = conn.execute(
                "SELECT sessions.id, sessions.user_id, sessions.expires_at, users.username, users.role, users.status FROM sessions JOIN users ON users.id=sessions.user_id WHERE sessions.id=?",
                (session_id,),
            ).fetchone()
            if not row or row["status"] != "active":
                return None
            if str(row["expires_at"]) < now_iso():
                conn.execute("DELETE FROM sessions WHERE id=?", (session_id,))
                conn.commit()
                return None
            return row_dict(row)
        finally:
            conn.close()

    def is_authenticated(self) -> bool:
        return self.current_session() is not None

    def require_auth(self) -> bool:
        if self.is_authenticated():
            return True
        self.send_json({"error": "authentication_required"}, 401)
        return False

    def agent_identity(self) -> dict[str, Any] | None:
        secret = self.extract_request_token()
        agent_id = str(self.headers.get("X-Agent-Id") or "").strip()
        if not secret or not agent_id:
            return None
        conn = db()
        try:
            row = conn.execute("SELECT * FROM agents WHERE id=?", (agent_id,)).fetchone()
            if not row:
                return None
            if not hmac.compare_digest(str(row["secret_hash"]), hash_secret(secret)):
                return None
            return row_dict(row)
        finally:
            conn.close()

    def session_cookie_header(self, token: str, *, clear: bool = False) -> str:
        if clear:
            return f"{SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
        return f"{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/"

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.apply_cors_headers()
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS")
        self.end_headers()

    def do_PUT(self) -> None:
        path = urlparse(self.path).path
        if not path.startswith("/api/"):
            self.send_json({"error": "API endpoint required"}, 404)
            return
        if not self.require_auth():
            return
        try:
            payload = self.read_body()
        except (ValueError, json.JSONDecodeError) as exc:
            self.send_json({"error": str(exc)}, 400)
            return
        conn = db()
        try:
            if path == "/api/ai/config":
                cfg = save_ai_config(conn, payload)
                audit(conn, "ai.config.updated", None, {"provider": cfg["provider"], "model": cfg["model"], "base_url": cfg["base_url"] or "", "has_api_key": bool(cfg["api_key"]), "temperature": cfg["temperature"], "max_tokens": cfg["max_tokens"], "timeout_seconds": cfg["timeout_seconds"]})
                conn.commit()
                self.send_json(public_ai_config(cfg))
            elif path.startswith("/api/incidents/"):
                incident_id = path.split("/")[-1]
                current = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
                if not current:
                    self.send_json({"error": "incident not found"}, 404)
                    return
                allowed = {"title", "host", "severity", "status", "status_text", "description", "progress"}
                fields = {key: payload[key] for key in allowed if key in payload}
                if not fields:
                    self.send_json(row_dict(current))
                    return
                if "severity" in fields and fields["severity"] not in {"high", "medium", "low"}:
                    self.send_json({"error": "invalid severity"}, 400)
                    return
                if "progress" in fields:
                    fields["progress"] = max(0, min(100, int(fields["progress"])))
                fields["updated_at"] = now_iso()
                assignments = ",".join(f"{key}=?" for key in fields)
                conn.execute(f"UPDATE incidents SET {assignments} WHERE id=?", (*fields.values(), incident_id))
                audit(conn, "incident.updated", incident_id, fields)
                conn.commit()
                self.send_json(row_dict(conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()))
            elif path.startswith("/api/assets/"):
                asset_id = path.split("/")[-1]
                current = conn.execute("SELECT * FROM assets WHERE id=?", (asset_id,)).fetchone()
                if not current:
                    self.send_json({"error": "asset not found"}, 404)
                    return
                fields = {key: payload[key] for key in ("name", "kind", "address", "status", "tags") if key in payload}
                if "tags" in fields:
                    fields["tags"] = json.dumps(fields["tags"] if isinstance(fields["tags"], list) else [], ensure_ascii=False)
                if fields:
                    assignments = ",".join(f"{key}=?" for key in fields)
                    conn.execute(f"UPDATE assets SET {assignments}, last_seen=? WHERE id=?", (*fields.values(), now_iso(), asset_id))
                    audit(conn, "asset.updated", asset_id, fields)
                    conn.commit()
                self.send_json(row_dict(conn.execute("SELECT * FROM assets WHERE id=?", (asset_id,)).fetchone()))
            else:
                self.send_json({"error": "unknown endpoint"}, 404)
        except Exception as exc:
            self.send_json({"error": str(exc)}, 500)
        finally:
            conn.close()

    def handle_agent_bootstrap(self, path: str, query: dict[str, list[str]]) -> None:
        token = str((query.get("token") or [""])[0] or "").strip()
        conn = db()
        try:
            row = lookup_enrollment(conn, token)
            if not enrollment_usable(row):
                self.send_json({"error": "invalid_token"}, 403)
                return
        finally:
            conn.close()
        host_port = platform_host_port(self)
        if path == "/agent-install.sh":
            raw = linux_install_script(host_port, token).encode("utf-8")
            self.send_bytes(
                raw,
                "text/x-shellscript; charset=utf-8",
                extra_headers={"Content-Disposition": 'attachment; filename="agent-install.sh"'},
            )
            return
        if path == "/agent-install.ps1":
            raw = windows_install_script(host_port, token).encode("utf-8")
            self.send_bytes(
                raw,
                "text/plain; charset=utf-8",
                extra_headers={"Content-Disposition": 'attachment; filename="agent-install.ps1"'},
            )
            return
        name = path[len("/agent-files/"):]
        if name not in AGENT_DOWNLOAD_FILES:
            self.send_json({"error": "not found"}, 404)
            return
        target = (ROOT / name).resolve()
        try:
            target.relative_to(ROOT.resolve())
        except ValueError:
            self.send_json({"error": "not found"}, 404)
            return
        if not target.is_file() or target.name != name:
            self.send_json({"error": "not found"}, 404)
            return
        self.send_bytes(target.read_bytes(), "application/octet-stream")

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if path in STATIC_PATHS:
            self.path = "/index.html"
            return super().do_GET()
        if path in {"/agent-install.sh", "/agent-install.ps1"} or path.startswith("/agent-files/"):
            self.handle_agent_bootstrap(path, parse_qs(parsed.query))
            return
        if not path.startswith("/api/"):
            self.send_json({"error": "not found"}, 404)
            return
        query = parse_qs(parsed.query)
        if path not in PUBLIC_API_GET and not self.require_auth():
            return
        conn = db()
        try:
            if path == "/api/health":
                cfg = effective_ai_config(conn)
                self.send_json({
                    "ok": True,
                    "mode": "offline-first",
                    "db": str(current_db_path()),
                    "ai": cfg["base_url"] or "local-fallback",
                    "model": cfg["model"],
                    "schema_version": get_schema_version(conn) or SCHEMA_VERSION,
                })
            elif path == "/api/auth/status":
                session = self.current_session()
                self.send_json({
                    "authenticated": bool(session),
                    "username": session.get("username") if session else "",
                    "role": session.get("role") if session else "",
                })
            elif path == "/api/agents":
                self.send_json({"items": [public_agent(row) for row in conn.execute("SELECT * FROM agents ORDER BY id").fetchall()]})
            elif path == "/api/tasks":
                incident_id = query.get("incident_id", [""])[0]
                if incident_id:
                    rows = conn.execute("SELECT * FROM tasks WHERE incident_id=? ORDER BY created_at DESC", (incident_id,)).fetchall()
                else:
                    rows = conn.execute("SELECT * FROM tasks ORDER BY created_at DESC LIMIT 200").fetchall()
                self.send_json({"items": [public_task(row) for row in rows]})
            elif path.startswith("/api/tasks/"):
                task_id = path.split("/")[-1]
                row = conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
                if not row:
                    self.send_json({"error": "task not found"}, 404)
                else:
                    item = public_task(row)
                    item["attempts"] = [row_dict(attempt) for attempt in conn.execute("SELECT * FROM task_attempts WHERE task_id=? ORDER BY id DESC", (task_id,)).fetchall()]
                    item["approvals"] = [row_dict(approval) for approval in conn.execute("SELECT * FROM approvals WHERE task_id=? ORDER BY id", (task_id,)).fetchall()]
                    self.send_json(item)
            elif path == "/api/messages":
                incident_id = query.get("incident_id", [""])[0]
                rows = conn.execute("SELECT * FROM messages WHERE incident_id=? ORDER BY created_at, id", (incident_id,)).fetchall()
                self.send_json({"items": [row_dict(row) for row in rows]})
            elif path == "/api/memory":
                incident_id = str(query.get("incident_id", [""])[0] or "").strip()
                if not incident_id:
                    self.send_json({"error": "incident_id required"}, 400)
                    return
                rows = conn.execute("SELECT * FROM messages WHERE incident_id=? ORDER BY created_at, id", (incident_id,)).fetchall()
                conversational = conversational_messages([row_dict(row) for row in rows])
                memory = {"incident_id": incident_id, "summary": "", "covered_until": "", "source_count": 0, "compressed": False}
                if len(conversational) > HISTORY_COMPRESS_AFTER:
                    older = conversational[:-HISTORY_KEEP_RECENT]
                    memory = refresh_incident_memory(conn, incident_id, older)
                    memory["compressed"] = True
                    conn.commit()
                else:
                    stored = load_incident_memory(conn, incident_id)
                    memory.update(stored)
                    memory["compressed"] = bool(str(stored.get("summary") or "").strip())
                memory["recent_count"] = min(len(conversational), HISTORY_KEEP_RECENT if memory.get("compressed") else len(conversational))
                memory["total_count"] = len(conversational)
                self.send_json(memory)
            elif path == "/api/tools":
                self.send_json({"items": [row_dict(row) for row in conn.execute("SELECT * FROM tools ORDER BY created_at DESC").fetchall()]})
            elif path == "/api/agents/rules":
                self.send_json({"content": policy.builtin_rules()})
            elif path == "/api/timeline":
                incident_id = query.get("incident_id", [""])[0]
                rows = conn.execute(
                    "SELECT * FROM audit_log WHERE entity_id=? OR detail LIKE ? ORDER BY id DESC LIMIT 200",
                    (incident_id, f"%{incident_id}%"),
                ).fetchall()
                self.send_json({"items": [row_dict(row) for row in rows]})
            elif path == "/api/reports":
                incident_id = str(query.get("incident_id", [""])[0] or "").strip()
                if not incident_id:
                    self.send_json({"error": "incident_id required"}, 400)
                    return
                report = build_incident_report(conn, incident_id)
                if not report:
                    self.send_json({"error": "incident not found"}, 404)
                    return
                self.send_json(report)
            elif path == "/api/reports/export":
                incident_id = str(query.get("incident_id", [""])[0] or "").strip()
                if not incident_id:
                    self.send_json({"error": "incident_id required"}, 400)
                    return
                report = build_incident_report(conn, incident_id)
                if not report:
                    self.send_json({"error": "incident not found"}, 404)
                    return
                self.send_json({
                    "filename": f"{incident_id}-report.md",
                    "content": render_report_markdown(report),
                })
            elif path == "/api/iocs":
                incident_id = str(query.get("incident_id", [""])[0] or "").strip()
                if not incident_id:
                    self.send_json({"error": "incident_id required"}, 400)
                    return
                self.send_json(extract_incident_iocs(conn, incident_id))
            elif path == "/api/notes":
                incident_id = str(query.get("incident_id", [""])[0] or "").strip()
                if not incident_id:
                    self.send_json({"error": "incident_id required"}, 400)
                    return
                self.send_json({"items": list_incident_notes(conn, incident_id)})
            elif path == "/api/ai/status":
                cfg = effective_ai_config(conn)
                self.send_json({"ready": True, **public_ai_config(cfg), "network": bool(cfg["base_url"])})
            elif path == "/api/ai/config":
                self.send_json(public_ai_config(effective_ai_config(conn)))
            elif path == "/api/ai/models":
                self.send_json(fetch_remote_models(effective_ai_config(conn)))
            elif path == "/api/recommendations":
                incident_id = query.get("incident_id", [""])[0]
                agent_id = query.get("agent_id", ["agent-local-vm"])[0]
                incident_row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone() if incident_id else None
                agent_row = conn.execute("SELECT * FROM agents WHERE id=?", (agent_id,)).fetchone()
                incident = row_dict(incident_row) if incident_row else {"id": incident_id, "title": "应急会话"}
                self.send_json({"items": build_response_recommendations(incident, dict(agent_row) if agent_row else None)})
            elif path == "/api/incidents":
                clauses, args = [], []
                if query.get("severity", ["all"])[0] != "all": clauses.append("severity=?"); args.append(query["severity"][0])
                if query.get("search", [""])[0]:
                    clauses.append("(id LIKE ? OR title LIKE ? OR host LIKE ? OR description LIKE ?)"); needle = f"%{query['search'][0]}%"; args += [needle] * 4
                where = " WHERE " + " AND ".join(clauses) if clauses else ""
                rows = conn.execute(f"SELECT * FROM incidents{where} ORDER BY CASE severity WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, updated_at DESC", args).fetchall()
                self.send_json({"items": [row_dict(row) for row in rows]})
            elif path == "/api/assets":
                self.send_json({"items": [row_dict(row) for row in conn.execute("SELECT * FROM assets ORDER BY name").fetchall()]})
            elif path == "/api/playbooks":
                self.send_json({"items": [row_dict(row) for row in conn.execute("SELECT * FROM playbooks ORDER BY name").fetchall()]})
            elif path == "/api/audit":
                limit = min(int(query.get("limit", ["100"])[0]), 500)
                self.send_json({"items": [row_dict(row) for row in conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]})
            elif path == "/api/evidence":
                incident_id = query.get("incident_id", [""])[0]
                if incident_id:
                    rows = conn.execute("SELECT * FROM evidence WHERE incident_id=? ORDER BY created_at DESC", (incident_id,)).fetchall()
                else:
                    rows = conn.execute("SELECT * FROM evidence ORDER BY created_at DESC LIMIT ?", (min(int(query.get("limit", ["100"])[0]), 500),)).fetchall()
                self.send_json({"items": [row_dict(row) for row in rows]})
            elif path.startswith("/api/evidence/"):
                evidence_id = path.split("/")[-1]
                row = conn.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,)).fetchone()
                if not row:
                    self.send_json({"error": "evidence not found"}, 404)
                else:
                    item = row_dict(row)
                    if path_is_under_evidence(str(item.get("path", ""))):
                        evidence_path = resolve_evidence_path(str(item["path"]))
                        if evidence_path.exists() and evidence_path.is_file():
                            item["content"] = evidence_path.read_text(encoding="utf-8", errors="replace")[:200000]
                    self.send_json(item)
            elif path == "/api/metrics":
                total = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
                open_count = conn.execute("SELECT COUNT(*) FROM incidents WHERE status NOT IN ('done','closed')").fetchone()[0]
                high = conn.execute("SELECT COUNT(*) FROM incidents WHERE severity='high' AND status NOT IN ('done','closed')").fetchone()[0]
                self.send_json({"incidents": total, "open": open_count, "high_priority": high, "assets": conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0], "evidence": conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]})
            elif path.startswith("/api/incidents/"):
                incident_id = path.split("/")[-1]
                row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
                if not row: self.send_json({"error": "incident not found"}, 404)
                else: self.send_json(row_dict(row))
            else:
                self.send_json({"error": "unknown endpoint"}, 404)
        except Exception as exc:
            self.send_json({"error": str(exc)}, 500)
        finally:
            conn.close()

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if not path.startswith("/api/"):
            self.send_json({"error": "API endpoint required"}, 404); return
        if path == "/api/agent/enroll":
            pass
        elif path in AGENT_API_POST:
            if not self.agent_identity() and path != "/api/agent/register":
                self.send_json({"error": "authentication_required"}, 401)
                return
        elif path not in PUBLIC_API_POST and not self.require_auth():
            return
        try: payload = self.read_body()
        except (ValueError, json.JSONDecodeError) as exc: self.send_json({"error": str(exc)}, 400); return
        conn = db()
        try:
            if path == "/api/auth/login":
                username = str(payload.get("username", "")).strip()
                password = str(payload.get("password", "")).strip()
                row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
                if not row or row["status"] != "active" or not verify_password(password, str(row["password_hash"])):
                    audit(conn, "auth.login", None, {"ok": False}, actor="anonymous")
                    conn.commit()
                    self.send_json({"error": "invalid_credentials"}, 401)
                    return
                session_id = secrets.token_urlsafe(32)
                expires = (datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)).isoformat(timespec="seconds")
                conn.execute(
                    "INSERT INTO sessions(id,user_id,expires_at,created_at) VALUES (?,?,?,?)",
                    (session_id, row["id"], expires, now_iso()),
                )
                audit(conn, "auth.login", None, {"ok": True, "username": username})
                conn.commit()
                self.send_json(
                    {"ok": True, "authenticated": True, "username": username, "role": row["role"]},
                    extra_headers={"Set-Cookie": self.session_cookie_header(session_id)},
                )
            elif path == "/api/auth/logout":
                session = self.current_session()
                if session:
                    conn.execute("DELETE FROM sessions WHERE id=?", (session["id"],))
                    audit(conn, "auth.logout", None, {"ok": True})
                    conn.commit()
                self.send_json(
                    {"ok": True, "authenticated": False},
                    extra_headers={"Set-Cookie": self.session_cookie_header("", clear=True)},
                )
            elif path == "/api/auth/password":
                session = self.current_session()
                if not session:
                    self.send_json({"error": "authentication_required"}, 401)
                    return
                current_password = str(payload.get("current_password", "")).strip()
                new_password = str(payload.get("new_password", "")).strip()
                if len(new_password) < 8:
                    self.send_json({"error": "new_password must be at least 8 characters"}, 400)
                    return
                user = conn.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
                if not user or user["status"] != "active" or not verify_password(current_password, str(user["password_hash"])):
                    audit(conn, "auth.password", None, {"ok": False}, actor=str(session.get("username") or "operator"))
                    conn.commit()
                    self.send_json({"error": "invalid_credentials"}, 401)
                    return
                conn.execute(
                    "UPDATE users SET password_hash=? WHERE id=?",
                    (hash_password(new_password), user["id"]),
                )
                if str(user["username"]) == "operator":
                    write_secret_file(operator_password_path(), new_password + "\n")
                conn.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
                audit(conn, "auth.password", user["id"], {"ok": True, "username": user["username"]}, actor=str(user["username"]))
                conn.commit()
                self.send_json(
                    {"ok": True, "reauth_required": True},
                    extra_headers={"Set-Cookie": self.session_cookie_header("", clear=True)},
                )
            elif path == "/api/agent/enroll":
                enroll_token = str(payload.get("enroll_token") or "").strip()
                row = lookup_enrollment(conn, enroll_token)
                if not enrollment_usable(row):
                    self.send_json({"error": enrollment_error(row)}, 403)
                    return
                hostname = str(payload.get("hostname") or "").strip() or "host"
                agent_id = f"agent-{sanitize_hostname(hostname)}-{uuid.uuid4().hex[:6]}"
                secret = secrets.token_urlsafe(32)
                stamp = now_iso()
                try:
                    push_port = int(payload.get("push_port") or 4176)
                except (TypeError, ValueError):
                    push_port = 4176
                mode = str(payload.get("mode") or "both").strip() or "both"
                marked = conn.execute(
                    "UPDATE enrollments SET used_at=? WHERE token_hash=? AND used_at='' AND expires_at>=?",
                    (stamp, hash_secret(enroll_token), stamp),
                )
                if marked.rowcount != 1:
                    current = lookup_enrollment(conn, enroll_token)
                    self.send_json({"error": enrollment_error(current)}, 403)
                    return
                conn.execute(
                    """INSERT INTO agents(id,hostname,address,push_port,mode,capabilities,status,secret_hash,last_heartbeat,created_at,updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        agent_id,
                        hostname,
                        "",
                        push_port,
                        mode,
                        capabilities_json(payload.get("capabilities")),
                        "offline",
                        hash_secret(secret),
                        "",
                        stamp,
                        stamp,
                    ),
                )
                audit(conn, "agent.enrolled", agent_id, {"agent_id": agent_id, "hostname": hostname, "mode": mode}, actor="enroll")
                conn.commit()
                self.send_json(
                    {"agent_id": agent_id, "secret": secret, "platform": f"http://{platform_host_port(self)}"},
                    201,
                )
            elif path == "/api/agent/register":
                agent_id = str(payload.get("agent_id") or "").strip()
                secret = self.extract_request_token()
                row = conn.execute("SELECT * FROM agents WHERE id=?", (agent_id,)).fetchone()
                if not row or not secret or not hmac.compare_digest(str(row["secret_hash"]), hash_secret(secret)):
                    self.send_json({"error": "authentication_required"}, 401)
                    return
                next_status = "disabled" if str(row["status"]) == "disabled" else "online"
                facts = sanitize_agent_facts(payload.get("facts") if isinstance(payload.get("facts"), dict) else {})
                if not facts.get("hostname"):
                    facts["hostname"] = str(payload.get("hostname") or row["hostname"])
                address = preferred_agent_address(str(payload.get("address") or row["address"]), facts)
                conn.execute(
                    "UPDATE agents SET hostname=?, address=?, push_port=?, mode=?, capabilities=?, status=?, last_heartbeat=?, facts=?, updated_at=? WHERE id=?",
                    (
                        str(payload.get("hostname") or facts.get("hostname") or row["hostname"]),
                        address,
                        int(payload.get("push_port") or row["push_port"] or 4176),
                        str(payload.get("mode") or row["mode"] or "both"),
                        json.dumps(payload.get("capabilities") or [], ensure_ascii=False),
                        next_status,
                        now_iso(),
                        json.dumps(facts, ensure_ascii=False),
                        now_iso(),
                        agent_id,
                    ),
                )
                audit(conn, "agent.register", agent_id, {"mode": payload.get("mode")}, actor=agent_id)
                conn.commit()
                self.send_json({"ok": True, "agent": public_agent(conn.execute("SELECT * FROM agents WHERE id=?", (agent_id,)).fetchone())})
            elif path == "/api/agent/heartbeat":
                agent = self.agent_identity()
                if not agent:
                    self.send_json({"error": "authentication_required"}, 401)
                    return
                next_status = "disabled" if str(agent.get("status") or "") == "disabled" else "online"
                facts = sanitize_agent_facts(payload.get("facts") if isinstance(payload.get("facts"), dict) else agent_facts_from_row(agent))
                hostname = str(payload.get("hostname") or facts.get("hostname") or agent.get("hostname") or "")
                address = preferred_agent_address(str(payload.get("address") or agent.get("address") or ""), facts)
                conn.execute(
                    "UPDATE agents SET status=?, last_heartbeat=?, hostname=?, address=?, facts=?, updated_at=? WHERE id=?",
                    (next_status, now_iso(), hostname, address, json.dumps(facts, ensure_ascii=False), now_iso(), agent["id"]),
                )
                conn.commit()
                self.send_json({"ok": True, "agent_id": agent["id"]})
            elif path == "/api/agent/pull":
                agent = self.agent_identity()
                if not agent:
                    self.send_json({"error": "authentication_required"}, 401)
                    return
                task = claim_task(conn, agent["id"])
                conn.commit()
                self.send_json({"task": task})
            elif path == "/api/agent/result":
                agent = self.agent_identity()
                if not agent:
                    self.send_json({"error": "authentication_required"}, 401)
                    return
                task = finish_task(conn, str(payload.get("task_id") or ""), agent["id"], payload.get("outcome") if isinstance(payload.get("outcome"), dict) else {})
                conn.commit()
                self.send_json({"ok": True, "task": task})
            elif path == "/api/agents/enroll-token":
                session = self.current_session() or {}
                try:
                    ttl_minutes = int(payload.get("ttl_minutes", 30))
                except (TypeError, ValueError):
                    ttl_minutes = 30
                if ttl_minutes < 1:
                    ttl_minutes = 30
                ttl_minutes = min(ttl_minutes, 1440)
                token = secrets.token_urlsafe(24)
                stamp = now_iso()
                expires_at = (datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)).isoformat(timespec="seconds")
                conn.execute(
                    "INSERT INTO enrollments(token_hash,created_by,created_at,expires_at,used_at) VALUES (?,?,?,?,?)",
                    (hash_secret(token), str(session.get("username") or "operator"), stamp, expires_at, ""),
                )
                host_port = platform_host_port(self)
                audit(conn, "agent.enroll_token.created", None, {"expires_at": expires_at, "ttl_minutes": ttl_minutes}, actor=str(session.get("username") or "operator"))
                conn.commit()
                self.send_json({
                    "token": token,
                    "expires_at": expires_at,
                    "install_linux": f"curl -fsSL http://{host_port}/agent-install.sh?token={token} | bash",
                    "install_windows": f"irm http://{host_port}/agent-install.ps1?token={token} | iex",
                })
            elif path == "/api/agents/probe":
                address = str(payload.get("address") or "").strip()
                if not address:
                    self.send_json({"error": "address required"}, 400)
                    return
                ports_raw = payload.get("ports", [22, 4176])
                if not isinstance(ports_raw, list) or not ports_raw:
                    ports_raw = [22, 4176]
                results = []
                for item in ports_raw:
                    try:
                        port = int(item)
                    except (TypeError, ValueError):
                        continue
                    results.append({"port": port, "ok": tcp_probe(address, port, 2.0)})
                self.send_json({"address": address, "results": results})
            elif path == "/api/agents":
                agent_id = str(payload.get("agent_id") or "").strip()
                secret = str(payload.get("secret") or "").strip()
                if not agent_id or not secret:
                    self.send_json({"error": "agent_id and secret required"}, 400)
                    return
                existing = conn.execute("SELECT id FROM agents WHERE id=?", (agent_id,)).fetchone()
                if existing:
                    self.send_json({"error": "agent_id exists"}, 409)
                    return
                hostname = str(payload.get("hostname") or "").strip()
                address = str(payload.get("address") or "").strip()
                try:
                    push_port = int(payload.get("push_port") or 4176)
                except (TypeError, ValueError):
                    push_port = 4176
                mode = str(payload.get("mode") or "both").strip() or "both"
                stamp = now_iso()
                conn.execute(
                    """INSERT INTO agents(id,hostname,address,push_port,mode,capabilities,status,secret_hash,last_heartbeat,created_at,updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        agent_id,
                        hostname,
                        address,
                        push_port,
                        mode,
                        capabilities_json(payload.get("capabilities")),
                        "offline",
                        hash_secret(secret),
                        "",
                        stamp,
                        stamp,
                    ),
                )
                session = self.current_session() or {}
                audit(conn, "agent.created", agent_id, {"hostname": hostname, "address": address, "mode": mode}, actor=str(session.get("username") or "operator"))
                conn.commit()
                self.send_json(public_agent(conn.execute("SELECT * FROM agents WHERE id=?", (agent_id,)).fetchone()), 201)
            elif path.startswith("/api/agents/") and path.endswith("/status"):
                agent_id = path[len("/api/agents/"):-len("/status")].strip("/")
                row = conn.execute("SELECT * FROM agents WHERE id=?", (agent_id,)).fetchone()
                if not row:
                    self.send_json({"error": "agent not found"}, 404)
                    return
                requested = str(payload.get("status") or "").strip()
                if requested not in {"disabled", "enabled"}:
                    self.send_json({"error": "status must be disabled or enabled"}, 400)
                    return
                next_status = "disabled" if requested == "disabled" else "offline"
                conn.execute("UPDATE agents SET status=?, updated_at=? WHERE id=?", (next_status, now_iso(), agent_id))
                session = self.current_session() or {}
                audit(conn, "agent.status", agent_id, {"status": requested}, actor=str(session.get("username") or "operator"))
                conn.commit()
                self.send_json(public_agent(conn.execute("SELECT * FROM agents WHERE id=?", (agent_id,)).fetchone()))
            elif path.startswith("/api/agents/") and path.endswith("/remove"):
                agent_id = path[len("/api/agents/"):-len("/remove")].strip("/")
                row = conn.execute("SELECT * FROM agents WHERE id=?", (agent_id,)).fetchone()
                if not row:
                    self.send_json({"error": "agent not found"}, 404)
                    return
                conn.execute("DELETE FROM agents WHERE id=?", (agent_id,))
                session = self.current_session() or {}
                audit(conn, "agent.removed", agent_id, {"agent_id": agent_id}, actor=str(session.get("username") or "operator"))
                conn.commit()
                self.send_json({"ok": True, "agent_id": agent_id})
            elif path == "/api/tasks":
                session = self.current_session() or {}
                task = create_task(conn, payload, str(session.get("username") or "operator"))
                conn.commit()
                self.send_json(task, 201 if task.get("status") != "rejected" else 400)
            elif path.startswith("/api/tasks/") and path.endswith("/approve"):
                task_id = path.split("/")[-2]
                session = self.current_session() or {}
                try:
                    task = approve_task(conn, task_id, str(session.get("username") or "operator"))
                except KeyError:
                    self.send_json({"error": "task not found"}, 404)
                    return
                except ValueError as exc:
                    self.send_json({"error": str(exc)}, 409)
                    return
                conn.commit()
                self.send_json(task)
            elif path == "/api/messages":
                incident_id = str(payload.get("incident_id") or "")
                content = str(payload.get("content") or "").strip()[:8000]
                if not incident_id or not content:
                    self.send_json({"error": "incident_id and content required"}, 400)
                    return
                insert_message_row(conn, incident_id, "operator", content, {"mode": "operator"})
                incident_row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
                incident = row_dict(incident_row) if incident_row else {"id": incident_id, "title": "应急会话"}
                if not incident.get("id"):
                    incident["id"] = incident_id
                session = self.current_session() or {}
                analysis = run_agent_loop(
                    conn,
                    incident,
                    content,
                    str(payload.get("agent_id") or "agent-local-vm"),
                    str(session.get("username") or "operator"),
                )
                audit(conn, "ai.chat", incident_id, {"mode": analysis.get("mode"), "steps": analysis.get("steps")})
                conn.commit()
                self.send_json({"ok": True, "analysis": analysis, "suggested_task": None})
            elif path == "/api/tools":
                name = str(payload.get("name") or "").strip()[:200]
                filename = "".join(ch for ch in str(payload.get("filename") or name) if ch.isalnum() or ch in "-_.") or "tool.txt"
                if not name:
                    self.send_json({"error": "name required"}, 400)
                    return
                tool_id = f"TOOL-{uuid.uuid4().hex[:10]}"
                tools_dir = current_data_dir() / "tools"
                tools_dir.mkdir(parents=True, exist_ok=True)
                content = str(payload.get("content") or "")
                target = tools_dir / filename
                target.write_text(content, encoding="utf-8")
                conn.execute(
                    "INSERT INTO tools(id,name,filename,size,note,created_at) VALUES (?,?,?,?,?,?)",
                    (tool_id, name, filename, target.stat().st_size, str(payload.get("note") or "")[:500], now_iso()),
                )
                audit(conn, "tool.uploaded", tool_id, {"name": name, "filename": filename})
                conn.commit()
                self.send_json(row_dict(conn.execute("SELECT * FROM tools WHERE id=?", (tool_id,)).fetchone()), 201)
            elif path == "/api/incidents":
                title = str(payload.get("title", "未命名应急事件")).strip()[:200]
                severity = payload.get("severity", "medium") if payload.get("severity") in {"high", "medium", "low"} else "medium"
                stamp = now_iso(); incident_id = f"INC-{datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
                conn.execute("INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?)", (incident_id, title or "未命名应急事件", str(payload.get("host", "本机采集 · 手工录入"))[:200], severity, "pending", "待处置", str(payload.get("description", ""))[:4000], 0, stamp, stamp)); audit(conn, "incident.created", incident_id, {"title": title, "severity": severity}); conn.commit(); self.send_json(row_dict(conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()), 201)
            elif path == "/api/assets":
                asset_id = str(payload.get("id") or f"asset-{uuid.uuid4().hex[:10]}")[:100]
                name = str(payload.get("name", "未命名资产"))[:200]
                tags = payload.get("tags", []) if isinstance(payload.get("tags", []), list) else []
                stamp = now_iso()
                conn.execute("INSERT INTO assets VALUES (?,?,?,?,?,?,?)", (asset_id, name, str(payload.get("kind", "未知"))[:100], str(payload.get("address", ""))[:200], str(payload.get("status", "online"))[:40], json.dumps(tags, ensure_ascii=False), stamp))
                audit(conn, "asset.created", asset_id, {"name": name})
                conn.commit()
                self.send_json(row_dict(conn.execute("SELECT * FROM assets WHERE id=?", (asset_id,)).fetchone()), 201)
            elif path == "/api/analyze":
                incident_id = payload.get("incident_id")
                row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone() if incident_id else None
                incident = row_dict(row) if row else payload.get("incident", {})
                cfg = effective_ai_config(conn)
                result = call_model(incident, str(payload.get("prompt", "")), cfg); audit(conn, "ai.analyze", incident_id, {"mode": result.get("mode"), "model": result.get("model")}); conn.commit(); self.send_json(result)
            elif path == "/api/ai/chat":
                prompt = str(payload.get("message", payload.get("prompt", ""))).strip()[:4000]
                incident_id = payload.get("incident_id")
                row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone() if incident_id else None
                result = call_model(row_dict(row) if row else {"title": "通用应急响应咨询"}, prompt, effective_ai_config(conn))
                audit(conn, "ai.chat", incident_id, {"mode": result.get("mode"), "model": result.get("model"), "prompt_length": len(prompt)})
                conn.commit()
                self.send_json({"message": result.get("summary", ""), "analysis": result})
            elif path == "/api/ai/models":
                cfg = effective_ai_config(conn)
                override = dict(cfg)
                if str(payload.get("provider") or "").strip():
                    override["provider"] = str(payload.get("provider") or cfg["provider"])
                if "base_url" in payload:
                    override["base_url"] = str(payload.get("base_url") or "").strip()
                submitted_key = str(payload.get("api_key") or "").strip()
                if submitted_key:
                    override["api_key"] = submitted_key
                self.send_json(fetch_remote_models(override))
            elif path == "/api/ai/test":
                cfg = effective_ai_config(conn)
                result = call_model({"title": "连接测试", "severity": "low", "description": "验证可配置 AI 接口连通性"}, "只回复 READY", cfg)
                ok = (result.get("mode") == "remote-compatible" and bool(str(result.get("summary") or "").strip())) or not cfg["base_url"]
                audit(conn, "ai.test", None, {"mode": result.get("mode"), "model": result.get("model"), "ok": ok})
                conn.commit()
                self.send_json({"ok": ok, "status": "local-ready" if not cfg["base_url"] else ("ready" if ok else "failed"), "analysis": result})
            elif path == "/api/notes":
                incident_id = str(payload.get("incident_id") or "").strip()
                if not incident_id:
                    self.send_json({"error": "incident_id required"}, 400)
                    return
                session = self.current_session() or {}
                try:
                    note = add_incident_note(conn, incident_id, str(session.get("username") or "operator"), str(payload.get("content") or ""))
                except ValueError as exc:
                    self.send_json({"error": str(exc)}, 400)
                    return
                conn.commit()
                self.send_json(note, 201)
            elif path == "/api/triage-pack":
                incident_id = str(payload.get("incident_id") or "").strip()
                agent_id = str(payload.get("agent_id") or "agent-local-vm").strip() or "agent-local-vm"
                if not incident_id:
                    self.send_json({"error": "incident_id required"}, 400)
                    return
                session = self.current_session() or {}
                tasks = queue_triage_pack(conn, incident_id, agent_id, str(session.get("username") or "operator"))
                conn.commit()
                self.send_json({"ok": True, "items": tasks}, 201)
            elif path == "/api/playbooks/run":
                playbook_id = str(payload.get("playbook_id", ""))
                incident_id = str(payload.get("incident_id", ""))
                row = conn.execute("SELECT * FROM playbooks WHERE id=?", (playbook_id,)).fetchone()
                if not row:
                    self.send_json({"error": "playbook not found"}, 404)
                    return
                playbook = row_dict(row)
                plan = {"id": f"PLAN-{uuid.uuid4().hex[:12]}", "playbook_id": playbook_id, "incident_id": incident_id, "steps": [{"index": index + 1, "title": step, "status": "pending"} for index, step in enumerate(playbook.get("steps", []))], "status": "pending_confirmation", "created_at": now_iso()}
                audit(conn, "playbook.plan", incident_id, plan)
                conn.commit()
                self.send_json(plan, 201)
            elif path == "/api/evidence/register":
                incident_id = str(payload.get("incident_id", ""))
                if not incident_id:
                    self.send_json({"error": "incident_id required"}, 400)
                    return
                try:
                    item = insert_evidence_record(conn, incident_id, payload)
                except ValueError as exc:
                    self.send_json({"error": str(exc)}, 400)
                    return
                audit(conn, "evidence.registered", incident_id, item)
                conn.commit()
                self.send_json(item, 201)
            elif path == "/api/actions":
                incident_id = str(payload.get("incident_id", "")); action = str(payload.get("action", "")); confirmed = bool(payload.get("confirmed", False)); dry_run = bool(payload.get("dry_run", True))
                allowed = {"isolate", "collect_snapshot", "terminate_process", "close_incident"}
                if action not in allowed: self.send_json({"error": "unsupported action"}, 400); return
                if not confirmed: self.send_json({"status": "confirmation_required", "action": action, "message": "需要操作者确认后执行"}, 409); return
                result = execute_action(action, incident_id, dry_run, conn)
                audit(conn, f"action.{action}", incident_id, result); conn.commit(); self.send_json(result)
            else:
                self.send_json({"error": "unknown endpoint"}, 404)
        except sqlite3.IntegrityError as exc: self.send_json({"error": str(exc)}, 409)
        except Exception as exc: self.send_json({"error": str(exc)}, 500)
        finally: conn.close()


def public_agent(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    item = row_dict(row) if isinstance(row, sqlite3.Row) else dict(row)
    item.pop("secret_hash", None)
    if isinstance(item.get("capabilities"), str):
        try:
            item["capabilities"] = json.loads(item["capabilities"])
        except json.JSONDecodeError:
            item["capabilities"] = []
    facts = item.get("facts")
    if isinstance(facts, str):
        try:
            facts = json.loads(facts or "{}")
        except json.JSONDecodeError:
            facts = {}
    item["facts"] = facts if isinstance(facts, dict) else {}
    item["primary_ip"] = preferred_agent_address(str(item.get("address") or ""), item["facts"])
    if str(item.get("status") or "") == "disabled":
        item["status"] = "disabled"
        item["online"] = False
        return item
    last = str(item.get("last_heartbeat") or "")
    item["online"] = bool(last) and last >= (datetime.now(timezone.utc) - timedelta(seconds=20)).isoformat(timespec="seconds")
    if item["online"]:
        item["status"] = "online"
    return item


IOC_IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b")
IOC_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
IOC_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]{1,63}\.)+(?:com|net|org|cn|io|ru|info|xyz|top|cc|local)\b")
IOC_SKIP_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.255"}


def read_evidence_text(item: dict[str, Any], limit: int = 20000) -> str:
    path = Path(str(item.get("path") or ""))
    try:
        if path.is_file() and path_is_under_evidence(str(path)):
            return path.read_text(encoding="utf-8", errors="replace")[:limit]
    except (OSError, ValueError):
        return ""
    return str(item.get("content") or "")[:limit]


def extract_incident_iocs(conn: sqlite3.Connection, incident_id: str) -> dict[str, Any]:
    rows = conn.execute("SELECT * FROM evidence WHERE incident_id=? ORDER BY created_at DESC", (incident_id,)).fetchall()
    found: dict[str, dict[str, Any]] = {}

    def _add(kind: str, value: str, source: str) -> None:
        key = f"{kind}:{value.lower()}"
        item = found.setdefault(key, {"kind": kind, "value": value, "sources": [], "count": 0})
        item["count"] += 1
        if source and source not in item["sources"]:
            item["sources"].append(source)

    for row in rows:
        item = row_dict(row)
        text = read_evidence_text(item)
        source = str(item.get("name") or item.get("id") or "")
        sha = str(item.get("sha256") or "")
        if sha:
            _add("sha256", sha, source)
        for match in IOC_SHA256_RE.findall(text):
            _add("sha256", match.lower(), source)
        for match in IOC_IP_RE.findall(text):
            if match not in IOC_SKIP_IPS:
                _add("ip", match, source)
        for match in IOC_DOMAIN_RE.findall(text):
            _add("domain", match.lower(), source)
    items = sorted(found.values(), key=lambda entry: (-int(entry.get("count") or 0), str(entry.get("kind")), str(entry.get("value"))))
    return {
        "incident_id": incident_id,
        "items": items[:200],
        "counts": {
            "ip": sum(1 for item in items if item["kind"] == "ip"),
            "domain": sum(1 for item in items if item["kind"] == "domain"),
            "sha256": sum(1 for item in items if item["kind"] == "sha256"),
        },
    }


def list_incident_notes(conn: sqlite3.Connection, incident_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM incident_notes WHERE incident_id=? ORDER BY created_at DESC",
        (incident_id,),
    ).fetchall()
    return [row_dict(row) for row in rows]


def add_incident_note(conn: sqlite3.Connection, incident_id: str, author: str, content: str) -> dict[str, Any]:
    text = str(content or "").strip()[:4000]
    if not text:
        raise ValueError("note content required")
    note_id = f"NOTE-{uuid.uuid4().hex[:12]}"
    stamp = now_iso()
    conn.execute(
        "INSERT INTO incident_notes(id,incident_id,author,content,created_at) VALUES (?,?,?,?,?)",
        (note_id, incident_id, author[:80], text, stamp),
    )
    audit(conn, "incident.note", incident_id, {"note_id": note_id}, actor=author)
    return row_dict(conn.execute("SELECT * FROM incident_notes WHERE id=?", (note_id,)).fetchone())


def queue_triage_pack(conn: sqlite3.Connection, incident_id: str, agent_id: str, actor: str) -> list[dict[str, Any]]:
    jobs = [
        {"action": "collect_snapshot", "params": {}},
        {"action": "collect_persistence", "params": {}},
        {"action": "collect_accounts", "params": {}},
        {"action": "collect_logs", "params": {"path": "/var/log/auth.log"}},
        {"action": "collect_logs", "params": {"path": "/var/log/syslog"}},
    ]
    created = []
    for job in jobs:
        created.append(
            create_task(
                conn,
                {
                    "incident_id": incident_id,
                    "agent_id": agent_id,
                    "action": job["action"],
                    "params": job["params"],
                },
                actor,
            )
        )
    audit(conn, "incident.triage_pack", incident_id, {"agent_id": agent_id, "tasks": [item.get("id") for item in created]}, actor=actor)
    return created


def render_report_markdown(report: dict[str, Any]) -> str:
    incident = report.get("incident") or {}
    lines = [
        f"# 应急响应报告 {incident.get('id') or ''}",
        "",
        f"- 标题：{incident.get('title') or ''}",
        f"- 主机：{incident.get('host') or ''}",
        f"- 等级：{incident.get('severity') or ''}",
        f"- 状态：{incident.get('status_text') or incident.get('status') or ''}",
        f"- 进度：{incident.get('progress') or 0}%",
        "",
        "## 摘要",
        str(report.get("summary") or ""),
        "",
        "## 事件描述",
        str(incident.get("description") or "暂无描述"),
        "",
        "## 线索 IOC",
    ]
    iocs = (report.get("iocs") or {}).get("items") or []
    if iocs:
        for item in iocs[:50]:
            lines.append(f"- [{item.get('kind')}] {item.get('value')} · 出现 {item.get('count')} 次")
    else:
        lines.append("- 暂无线索")
    lines.extend(["", "## 研判笔记"])
    notes = report.get("notes") or []
    if notes:
        for note in notes:
            lines.append(f"- {note.get('created_at') or ''} {note.get('author') or ''}: {note.get('content') or ''}")
    else:
        lines.append("- 暂无笔记")
    lines.extend(["", "## 任务"])
    for task in report.get("tasks") or []:
        lines.append(f"- {task.get('id')} · {task.get('action')} · {task.get('status')}")
    lines.extend(["", "## 证据"])
    for item in report.get("evidence") or []:
        lines.append(f"- {item.get('name')} · {item.get('source')} · {str(item.get('sha256') or '')[:16]}")
    return "\n".join(lines) + "\n"


def build_incident_report(conn: sqlite3.Connection, incident_id: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if not row:
        return None
    incident = row_dict(row)
    tasks = [public_task(item) for item in conn.execute("SELECT * FROM tasks WHERE incident_id=? ORDER BY created_at DESC", (incident_id,)).fetchall()]
    evidence = [row_dict(item) for item in conn.execute("SELECT * FROM evidence WHERE incident_id=? ORDER BY created_at DESC", (incident_id,)).fetchall()]
    messages = [row_dict(item) for item in conn.execute("SELECT * FROM messages WHERE incident_id=? ORDER BY created_at", (incident_id,)).fetchall()]
    timeline = [
        row_dict(item)
        for item in conn.execute(
            "SELECT * FROM audit_log WHERE entity_id=? OR detail LIKE ? ORDER BY id DESC LIMIT 200",
            (incident_id, f"%{incident_id}%"),
        ).fetchall()
    ]
    pending_approvals = sum(1 for task in tasks if str(task.get("status") or "") == "pending_approval")
    status_text = str(incident.get("status_text") or incident.get("status") or "未知")
    title = str(incident.get("title") or incident_id)
    summary = f"事件「{title}」当前状态为{status_text}，已采集 {len(evidence)} 条证据，待审批任务 {pending_approvals} 项。"
    return {
        "incident": incident,
        "tasks": tasks,
        "evidence": evidence,
        "messages": messages,
        "timeline": timeline,
        "summary": summary,
        "iocs": extract_incident_iocs(conn, incident_id),
        "notes": list_incident_notes(conn, incident_id),
    }


def public_task(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    item = row_dict(row) if isinstance(row, sqlite3.Row) else dict(row)
    for key in ("params", "result"):
        if isinstance(item.get(key), str):
            try:
                item[key] = json.loads(item[key])
            except json.JSONDecodeError:
                item[key] = {}
    return item


def create_task(conn: sqlite3.Connection, payload: dict[str, Any], actor: str) -> dict[str, Any]:
    action = str(payload.get("action") or "").strip()
    params = payload.get("params") if isinstance(payload.get("params"), dict) else {}
    decision = policy.evaluate_task(action, params)
    stamp = now_iso()
    task_id = f"TASK-{uuid.uuid4().hex[:12]}"
    status = "rejected" if not decision.get("ok") else str(decision["decision"])
    conn.execute(
        """INSERT INTO tasks(id,incident_id,agent_id,action,params,status,approval_count,retry_count,max_retries,created_by,result,error,created_at,updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            task_id,
            str(payload.get("incident_id") or ""),
            str(payload.get("agent_id") or "agent-local-vm"),
            str(decision.get("action") or action),
            json.dumps(decision.get("params") or params, ensure_ascii=False),
            status,
            0,
            0,
            3,
            actor,
            "{}",
            "" if decision.get("ok") else str(decision.get("reason") or "rejected"),
            stamp,
            stamp,
        ),
    )
    audit(conn, "task.created", task_id, {"action": action, "status": status, "reason": decision.get("reason")}, actor=actor)
    return public_task(conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone())


def approve_task(conn: sqlite3.Connection, task_id: str, actor: str) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
    if not row:
        raise KeyError("task not found")
    task = public_task(row)
    if task["status"] != "pending_approval":
        raise ValueError("task is not waiting for approval")
    count = int(task.get("approval_count") or 0) + 1
    conn.execute(
        "INSERT INTO approvals(task_id,actor,confirm_index,created_at) VALUES (?,?,?,?)",
        (task_id, actor, count, now_iso()),
    )
    status = "queued" if count >= 2 else "pending_approval"
    conn.execute(
        "UPDATE tasks SET approval_count=?, status=?, updated_at=? WHERE id=?",
        (count, status, now_iso(), task_id),
    )
    audit(conn, "task.approved", task_id, {"approval_count": count, "status": status}, actor=actor)
    return public_task(conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone())


def claim_task(conn: sqlite3.Connection, agent_id: str) -> dict[str, Any] | None:
    agent = conn.execute("SELECT status FROM agents WHERE id=?", (agent_id,)).fetchone()
    if not agent or str(agent["status"]) == "disabled":
        return None
    row = conn.execute(
        "SELECT * FROM tasks WHERE agent_id=? AND status='queued' ORDER BY created_at LIMIT 1",
        (agent_id,),
    ).fetchone()
    if not row:
        return None
    conn.execute("UPDATE tasks SET status='running', updated_at=? WHERE id=?", (now_iso(), row["id"]))
    conn.execute(
        "INSERT INTO task_attempts(task_id,agent_id,status,detail,created_at) VALUES (?,?,?,?,?)",
        (row["id"], agent_id, "running", "{}", now_iso()),
    )
    return public_task(conn.execute("SELECT * FROM tasks WHERE id=?", (row["id"],)).fetchone())


def finish_task(conn: sqlite3.Connection, task_id: str, agent_id: str, outcome: dict[str, Any]) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
    if not row:
        raise KeyError("task not found")
    if str(row["status"]) == "succeeded":
        return public_task(row)
    ok = bool(outcome.get("ok"))
    status = "succeeded" if ok else "failed"
    retry_count = int(row["retry_count"] or 0)
    if not ok and retry_count + 1 < int(row["max_retries"] or 3) and outcome.get("status") != "rejected":
        status = "queued"
        retry_count += 1
    conn.execute(
        "UPDATE tasks SET status=?, retry_count=?, result=?, error=?, updated_at=? WHERE id=?",
        (status, retry_count, json.dumps(outcome, ensure_ascii=False), str(outcome.get("error") or ""), now_iso(), task_id),
    )
    conn.execute(
        "INSERT INTO task_attempts(task_id,agent_id,status,detail,created_at) VALUES (?,?,?,?,?)",
        (task_id, agent_id, status, json.dumps(outcome, ensure_ascii=False), now_iso()),
    )
    incident_id = str(row["incident_id"] or "")
    for item in outcome.get("evidence") or []:
        if not isinstance(item, dict):
            continue
        try:
            stored = persist_agent_evidence(incident_id or str(item.get("incident_id") or "unassigned"), item)
            insert_evidence_record(conn, incident_id or stored["incident_id"], stored)
        except ValueError:
            pass
    audit(conn, "task.finished", task_id, {"status": status, "ok": ok}, actor=agent_id)
    return public_task(conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone())


def push_queued_tasks() -> None:
    conn = db()
    try:
        agents = conn.execute("SELECT * FROM agents WHERE mode IN ('push','both')").fetchall()
        secret = agent_secret_path().read_text(encoding="utf-8").strip() if agent_secret_path().is_file() else ""
        for agent in agents:
            if str(agent["status"]) == "disabled":
                continue
            public = public_agent(agent)
            if not public.get("online") or not secret:
                continue
            task = claim_task(conn, agent["id"])
            if not task:
                continue
            conn.commit()
            url = f"http://{agent['address']}:{int(agent['push_port'] or 4176)}/task"
            request = urllib.request.Request(
                url,
                data=json.dumps(task).encode("utf-8"),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {secret}"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(request, timeout=8) as response:
                    outcome = json.loads(response.read().decode("utf-8"))
            except Exception as exc:  # noqa: BLE001
                outcome = {"ok": False, "status": "failed", "error": type(exc).__name__, "executed": False}
            finish_task(conn, task["id"], agent["id"], outcome if isinstance(outcome, dict) else {"ok": False, "error": "invalid_result"})
            conn.commit()
    finally:
        conn.close()


def queue_worker() -> None:
    while True:
        try:
            conn = db()
            cutoff = (datetime.now(timezone.utc) - timedelta(seconds=20)).isoformat(timespec="seconds")
            conn.execute("UPDATE agents SET status='offline' WHERE status!='disabled' AND last_heartbeat!='' AND last_heartbeat<?", (cutoff,))
            conn.commit()
            conn.close()
            push_queued_tasks()
        except Exception:
            pass
        time.sleep(2)


def execute_action(action: str, incident_id: str, dry_run: bool, conn: sqlite3.Connection | None = None) -> dict[str, Any]:
    if dry_run:
        return {"status": "simulated", "action": action, "incident_id": incident_id, "dry_run": True, "message": "已生成可审计动作计划，未修改操作系统状态", "generated_at": now_iso()}
    # Only read-only evidence collection is executable. Network isolation and process termination stay explicit plans.
    if action == "collect_snapshot":
        import safe_executor
        evidence_items: list[dict[str, Any]] = []
        collectors = (
            safe_executor.collect_system_info,
            safe_executor.collect_process_snapshot,
            safe_executor.collect_network_snapshot,
            safe_executor.collect_persistence_snapshot,
            safe_executor.collect_account_snapshot,
        )
        for collector in collectors:
            meta = collector(incident_id)
            if conn is not None:
                evidence_items.append(insert_evidence_record(conn, incident_id, meta))
            else:
                evidence_items.append(meta)
        for path_value in safe_executor.default_list_paths():
            try:
                meta = safe_executor.collect_directory_listing(incident_id, path_value)
            except (OSError, ValueError):
                continue
            if conn is not None:
                evidence_items.append(insert_evidence_record(conn, incident_id, meta))
            else:
                evidence_items.append(meta)
        return {
            "status": "completed",
            "action": action,
            "incident_id": incident_id,
            "dry_run": False,
            "evidence": evidence_items,
            "generated_at": now_iso(),
        }
    return {"status": "approval_required", "action": action, "incident_id": incident_id, "dry_run": False, "message": "该动作需要接入组织批准的终端执行器", "generated_at": now_iso()}


if __name__ == "__main__":
    init_db()
    worker = threading.Thread(target=queue_worker, daemon=True)
    worker.start()
    host = current_host()
    port = current_port()
    print(f"LocalRA listening on http://{host}:{port}")
    ThreadingHTTPServer((host, port), Handler).serve_forever()
