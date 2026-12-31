"""LocalRA controlled response agent.

The agent registers with the platform, pulls or receives allow-listed tasks,
re-checks policy locally, and returns evidence. It never deletes customer files
or executes arbitrary commands.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import policy
import safe_executor


def env(name: str, default: str = "") -> str:
    return str(os.getenv(name, default) or default).strip()


PLATFORM = env("LOCALRA_PLATFORM", "http://127.0.0.1:4175").rstrip("/")
AGENT_ID = env("LOCALRA_AGENT_ID", "agent-local-vm")
AGENT_SECRET = env("LOCALRA_AGENT_SECRET", "")
AGENT_MODE = env("LOCALRA_AGENT_MODE", "both")
PUSH_HOST = env("LOCALRA_AGENT_HOST", "127.0.0.1")
PUSH_PORT = int(env("LOCALRA_AGENT_PORT", "4176") or "4176")
DATA_DIR = Path(env("LOCALRA_AGENT_DATA", str(Path(__file__).resolve().parent / "agent-data")))
POLL_SECONDS = float(env("LOCALRA_AGENT_POLL", "2") or "2")


def agent_headers() -> dict[str, str]:
    return {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {AGENT_SECRET}",
        "X-Agent-Id": AGENT_ID,
    }


def call_platform(path: str, payload: dict[str, Any] | None = None, method: str = "POST") -> dict[str, Any]:
    body = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(PLATFORM + path, data=body, headers=agent_headers(), method=method)
    with urllib.request.urlopen(request, timeout=15) as response:
        raw = response.read().decode("utf-8")
        return json.loads(raw) if raw else {}


def collect_logs(incident_id: str, path_value: str) -> dict[str, Any]:
    decision = policy.evaluate_task("collect_logs", {"path": path_value})
    if not decision.get("ok"):
        raise ValueError(decision.get("reason") or "log path rejected")
    path = Path(str(decision["params"]["path"]))
    content = path.read_text(encoding="utf-8", errors="replace")[-200000:] if path.is_file() else ""
    os.environ["LOCALRA_DATA_DIR"] = str(DATA_DIR)
    return safe_executor.save_evidence(incident_id, path.name.replace(".", "-") + ".log", content, source="collect_logs")


def attach_evidence_content(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    packed = []
    for item in items:
        meta = dict(item)
        path = Path(str(meta.get("path") or ""))
        if path.is_file():
            raw = path.read_bytes()[:200000]
            meta["content"] = raw.decode("utf-8", errors="replace")
        packed.append(meta)
    return packed


def execute_task(task: dict[str, Any]) -> dict[str, Any]:
    action = str(task.get("action") or "")
    params = task.get("params") if isinstance(task.get("params"), dict) else {}
    decision = policy.evaluate_task(action, params)
    if not decision.get("ok"):
        return {"ok": False, "status": "rejected", "error": decision.get("reason"), "executed": False}
    if policy.is_containment(action) and int(task.get("approval_count") or 0) < 2:
        return {"ok": False, "status": "pending_approval", "error": "containment_requires_dual_confirm", "executed": False}

    incident_id = str(task.get("incident_id") or "unassigned")
    os.environ["LOCALRA_DATA_DIR"] = str(DATA_DIR)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    normalized = policy.normalize_action(action)

    if normalized in {"collect_system_info", "collect_snapshot"}:
        evidence = [safe_executor.collect_system_info(incident_id)]
        if normalized == "collect_snapshot":
            evidence.append(safe_executor.collect_process_snapshot(incident_id))
            evidence.append(safe_executor.collect_network_snapshot(incident_id))
            evidence.append(safe_executor.collect_persistence_snapshot(incident_id))
            evidence.append(safe_executor.collect_account_snapshot(incident_id))
            for path_value in safe_executor.default_list_paths():
                try:
                    evidence.append(safe_executor.collect_directory_listing(incident_id, path_value))
                except (OSError, ValueError):
                    continue
        return {"ok": True, "status": "succeeded", "executed": True, "evidence": attach_evidence_content(evidence)}
    if normalized == "collect_process_snapshot":
        return {"ok": True, "status": "succeeded", "executed": True, "evidence": attach_evidence_content([safe_executor.collect_process_snapshot(incident_id)])}
    if normalized == "collect_network_snapshot":
        return {"ok": True, "status": "succeeded", "executed": True, "evidence": attach_evidence_content([safe_executor.collect_network_snapshot(incident_id)])}
    if normalized == "collect_logs":
        return {"ok": True, "status": "succeeded", "executed": True, "evidence": attach_evidence_content([collect_logs(incident_id, str(params.get("path") or ""))])}
    if normalized == "list_directory":
        listing = safe_executor.collect_directory_listing(incident_id, str(params.get("path") or ""))
        return {"ok": True, "status": "succeeded", "executed": True, "evidence": attach_evidence_content([listing])}
    if normalized == "collect_persistence":
        return {"ok": True, "status": "succeeded", "executed": True, "evidence": attach_evidence_content([safe_executor.collect_persistence_snapshot(incident_id)])}
    if normalized == "collect_accounts":
        return {"ok": True, "status": "succeeded", "executed": True, "evidence": attach_evidence_content([safe_executor.collect_account_snapshot(incident_id)])}
    if normalized == "isolate_host":
        return {"ok": True, "status": "succeeded", "executed": True, "result": isolate_host()}
    if normalized == "lift_isolation":
        return {"ok": True, "status": "succeeded", "executed": True, "result": restore_isolation()}
    if normalized == "kill_process":
        return {"ok": True, "status": "succeeded", "executed": True, "result": kill_process(int(params["pid"]))}
    if normalized == "disable_account":
        return {"ok": True, "status": "succeeded", "executed": True, "result": disable_account(str(params["account"]))}
    return {"ok": False, "status": "rejected", "error": "unsupported_action", "executed": False}


def isolate_host() -> dict[str, Any]:
    platform_host = PLATFORM.split("://", 1)[-1].split("/", 1)[0].split(":")[0]
    if platform.system() == "Windows":
        host_port = PLATFORM.split("://", 1)[-1].split("/", 1)[0]
        platform_port = host_port.split(":")[1] if ":" in host_port else "4175"
        applied = []
        for rule in (
            [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=LocalRA-Allow-Platform",
                "dir=out",
                "action=allow",
                f"remoteip={platform_host}",
                "protocol=TCP",
                f"remoteport={platform_port}",
            ],
            [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=LocalRA-Isolate-Out",
                "dir=out",
                "action=block",
            ],
        ):
            applied.append(safe_executor._run_readonly(rule))
        return {
            "action": "isolate_host",
            "platform": "windows",
            "platform_host": platform_host,
            "applied": applied,
            "note": "outbound restricted; platform port preserved; RDP and other management channels are NOT preserved on Windows",
        }
    commands = [
        ["iptables", "-C", "OUTPUT", "-p", "tcp", "-d", platform_host, "--dport", "4175", "-j", "ACCEPT"],
    ]
    # Keep management channels, then drop other new outbound traffic.
    applied = []
    for rule in (
        ["iptables", "-I", "OUTPUT", "1", "-p", "tcp", "-d", platform_host, "--dport", "4175", "-j", "ACCEPT"],
        ["iptables", "-I", "OUTPUT", "1", "-p", "tcp", "--dport", "22", "-j", "ACCEPT"],
        ["iptables", "-I", "OUTPUT", "1", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
        ["iptables", "-A", "OUTPUT", "-j", "DROP"],
    ):
        result = safe_executor._run_readonly(rule)
        applied.append(result)
        if result.get("returncode") not in {0, None} and "already" not in str(result.get("stderr", "")).lower():
            # iptables -I returns 0 on success; continue collecting evidence even if a duplicate rule exists.
            pass
    return {"action": "isolate_host", "platform_host": platform_host, "applied": applied, "note": "outbound restricted; ssh and platform ports preserved"}


def restore_isolation() -> dict[str, Any]:
    platform_host = PLATFORM.split("://", 1)[-1].split("/", 1)[0].split(":")[0]
    if platform.system() == "Windows":
        removed = []
        for rule in (
            ["netsh", "advfirewall", "firewall", "delete", "rule", "name=LocalRA-Isolate-Out"],
            ["netsh", "advfirewall", "firewall", "delete", "rule", "name=LocalRA-Allow-Platform"],
        ):
            removed.append(safe_executor._run_readonly(rule))
        return {
            "action": "lift_isolation",
            "platform": "windows",
            "platform_host": platform_host,
            "removed": removed,
            "note": "outbound restrictions removed",
        }
    removed = []
    for rule in (
        ["iptables", "-D", "OUTPUT", "-j", "DROP"],
        ["iptables", "-D", "OUTPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
        ["iptables", "-D", "OUTPUT", "-p", "tcp", "--dport", "22", "-j", "ACCEPT"],
        ["iptables", "-D", "OUTPUT", "-p", "tcp", "-d", platform_host, "--dport", "4175", "-j", "ACCEPT"],
    ):
        result = safe_executor._run_readonly(rule)
        removed.append(result)
    return {"action": "lift_isolation", "platform_host": platform_host, "removed": removed, "note": "outbound restrictions removed"}


def kill_process(pid: int) -> dict[str, Any]:
    if pid <= 1 or pid == os.getpid():
        raise ValueError("protected_pid")
    if platform.system() == "Windows":
        result = safe_executor._run_readonly(["taskkill", "/PID", str(pid), "/F"])
    else:
        result = safe_executor._run_readonly(["kill", "-TERM", str(pid)])
    return {"action": "kill_process", "pid": pid, "result": result}


def disable_account(account: str) -> dict[str, Any]:
    if account in policy.PROTECTED_ACCOUNTS:
        raise ValueError("protected_account")
    if platform.system() == "Windows":
        current_user = os.environ.get("USERNAME")
        if current_user and account == current_user:
            raise ValueError("protected_account")
        result = safe_executor._run_readonly(["net", "user", account, "/active:no"])
    else:
        result = safe_executor._run_readonly(["usermod", "-L", account])
    return {"action": "disable_account", "account": account, "result": result}


def report_result(task: dict[str, Any], outcome: dict[str, Any]) -> None:
    call_platform("/api/agent/result", {"task_id": task.get("id"), "agent_id": AGENT_ID, "outcome": outcome})


def handle_task(task: dict[str, Any]) -> dict[str, Any]:
    try:
        outcome = execute_task(task)
    except Exception as exc:  # noqa: BLE001 - agent must report failures
        outcome = {"ok": False, "status": "failed", "error": str(exc), "executed": False}
    try:
        report_result(task, outcome)
    except Exception:
        pass
    return outcome


def current_host_facts() -> dict[str, Any]:
    facts = safe_executor.collect_host_facts(PLATFORM)
    facts["push_host"] = PUSH_HOST
    facts["push_port"] = PUSH_PORT
    return facts


def register_and_heartbeat() -> None:
    facts = current_host_facts()
    payload = {
        "agent_id": AGENT_ID,
        "hostname": facts.get("hostname") or socket.gethostname(),
        "address": facts.get("primary_ip") or PUSH_HOST,
        "push_port": PUSH_PORT,
        "mode": AGENT_MODE,
        "facts": facts,
        "capabilities": sorted(policy.READONLY_ACTIONS | {"isolate_host", "kill_process", "disable_account"}),
    }
    call_platform("/api/agent/register", payload)
    call_platform("/api/agent/heartbeat", {
        "agent_id": AGENT_ID,
        "mode": AGENT_MODE,
        "hostname": payload["hostname"],
        "address": payload["address"],
        "facts": facts,
    })


class PushHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _read_json(self) -> dict[str, Any]:
        size = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(size) if size else b"{}"
        payload = json.loads(raw.decode("utf-8"))
        return payload if isinstance(payload, dict) else {}

    def _send(self, payload: dict[str, Any], status: int = 200) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/task":
            self._send({"error": "not found"}, 404)
            return
        auth = str(self.headers.get("Authorization") or "")
        if auth != f"Bearer {AGENT_SECRET}":
            self._send({"error": "authentication_required"}, 401)
            return
        task = self._read_json()
        try:
            outcome = execute_task(task)
        except Exception as exc:  # noqa: BLE001
            outcome = {"ok": False, "status": "failed", "error": str(exc), "executed": False}
        self._send(outcome, 200 if outcome.get("ok") else 400)


def push_server() -> None:
    server = ThreadingHTTPServer((PUSH_HOST, PUSH_PORT), PushHandler)
    server.serve_forever()


def pull_loop() -> None:
    while True:
        try:
            register_and_heartbeat()
            if AGENT_MODE in {"pull", "both"}:
                pulled = call_platform("/api/agent/pull", {"agent_id": AGENT_ID})
                task = pulled.get("task")
                if isinstance(task, dict) and task.get("id"):
                    handle_task(task)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            pass
        time.sleep(POLL_SECONDS)


def main() -> None:
    parser = argparse.ArgumentParser(description="LocalRA controlled agent")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    if not AGENT_SECRET:
        raise SystemExit("LOCALRA_AGENT_SECRET is required")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if AGENT_MODE in {"push", "both"}:
        thread = threading.Thread(target=push_server, daemon=True)
        thread.start()
    if args.once:
        register_and_heartbeat()
        return
    pull_loop()


if __name__ == "__main__":
    main()
