"""Offline-first incident response execution primitives.

The module deliberately separates *planning* from execution.  Every action is
allow-listed, defaults to a dry-run, and writes an append-only audit record.
Collectors only read local state and save evidence with SHA-256 checksums.
It uses the Python standard library so it can be bundled for an air-gapped host.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional


BASE_DIR = Path(__file__).resolve().parent


def data_dir() -> Path:
    return Path(os.environ.get("LOCALRA_DATA_DIR", BASE_DIR / "data"))


def evidence_dir() -> Path:
    return data_dir() / "evidence"


def audit_file() -> Path:
    return data_dir() / "audit.jsonl"


# Backward-compatible aliases resolved at import time; helpers above stay current.
DATA_DIR = data_dir()
EVIDENCE_DIR = evidence_dir()
AUDIT_FILE = audit_file()


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def _json_default(value: Any) -> str:
    if isinstance(value, Path):
        return str(value)
    return str(value)


def append_audit(action: str, result: str, *, incident_id: str = "", details: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Append a structured event to the local audit log and return it."""
    current_data = data_dir()
    current_data.mkdir(parents=True, exist_ok=True)
    event = {
        "id": f"AUD-{uuid.uuid4().hex[:12]}",
        "timestamp": utc_now(),
        "action": action,
        "result": result,
        "incident_id": incident_id,
        "details": dict(details or {}),
    }
    with audit_file().open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, ensure_ascii=False, default=_json_default) + "\n")
    return event


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def save_evidence(incident_id: str, name: str, content: bytes | str, *, source: str = "local-collector") -> Dict[str, Any]:
    """Persist evidence and return metadata suitable for the incident API."""
    safe_incident = "".join(ch for ch in incident_id if ch.isalnum() or ch in "-_" ) or "unassigned"
    safe_name = "".join(ch for ch in name if ch.isalnum() or ch in "-_." ) or "evidence.txt"
    target_dir = evidence_dir() / safe_incident
    target_dir.mkdir(parents=True, exist_ok=True)
    path = target_dir / safe_name
    if isinstance(content, str):
        content = content.encode("utf-8")
    path.write_bytes(content)
    meta = {
        "id": f"EVD-{uuid.uuid4().hex[:12]}",
        "incident_id": incident_id,
        "name": safe_name,
        "path": str(path),
        "size": path.stat().st_size,
        "sha256": _sha256(path),
        "source": source,
        "collected_at": utc_now(),
    }
    append_audit("evidence.save", "success", incident_id=incident_id, details=meta)
    return meta


def _run_readonly(command: List[str], timeout: int = 8) -> Dict[str, Any]:
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
        return {"command": command, "returncode": proc.returncode, "stdout": proc.stdout[-20000:], "stderr": proc.stderr[-5000:]}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"command": command, "returncode": -1, "stdout": "", "stderr": str(exc)}


def _usable_ip(value: str) -> bool:
    text = str(value or "").strip()
    if not text or text.startswith("127.") or text in {"::1", "0.0.0.0"}:
        return False
    return True


def collect_host_addresses(platform_url: str = "") -> Dict[str, Any]:
    ips: List[str] = []

    def _append(value: str) -> None:
        item = str(value or "").strip()
        if _usable_ip(item) and item not in ips:
            ips.append(item)

    hostname = socket.gethostname()
    try:
        for info in socket.getaddrinfo(hostname, None):
            _append(str(info[4][0]))
    except OSError:
        pass

    targets: List[str] = []
    host = str(platform_url or "").split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].strip()
    if host and host not in {"127.0.0.1", "localhost"}:
        targets.append(host)
    targets.append("1.1.1.1")
    primary = ""
    for target in targets:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(1)
            sock.connect((target, 80))
            candidate = str(sock.getsockname()[0] or "")
            sock.close()
            if _usable_ip(candidate):
                primary = candidate
                _append(candidate)
                break
        except OSError:
            continue

    if platform.system() == "Windows":
        result = _run_readonly(["ipconfig"])
        for line in str(result.get("stdout") or "").splitlines():
            if "IPv4" in line or "IP Address" in line:
                _append(line.split(":")[-1].strip())
    else:
        result = _run_readonly(["hostname", "-I"])
        for item in str(result.get("stdout") or "").split():
            _append(item)

    if not primary and ips:
        primary = ips[0]
    return {"hostname": hostname, "primary_ip": primary, "ips": ips}


def collect_host_facts(platform_url: str = "") -> Dict[str, Any]:
    addresses = collect_host_addresses(platform_url)
    return {
        "hostname": addresses.get("hostname") or socket.gethostname(),
        "primary_ip": addresses.get("primary_ip") or "",
        "ips": addresses.get("ips") or [],
        "platform": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "user": os.environ.get("USERNAME") or os.environ.get("USER") or "unknown",
        "collected_at": utc_now(),
    }


def default_list_paths() -> List[str]:
    if platform.system() == "Windows":
        windir = os.environ.get("SystemRoot") or r"C:\Windows"
        temp = os.environ.get("TEMP") or os.environ.get("TMP") or str(Path(windir) / "Temp")
        users = str(Path(os.environ.get("SystemDrive") or "C:") / "Users")
        return [temp, users]
    return ["/tmp", "/var/tmp", "/home"]


def list_directory_entries(path_value: str, limit: int = 300) -> Dict[str, Any]:
    raw = str(path_value or "").strip()
    path = Path(raw)
    windows_absolute = len(raw) >= 3 and raw[1] == ":" and raw[2] in {"\\", "/"}
    if not (path.is_absolute() or raw.startswith("/") or windows_absolute or raw.startswith("\\\\")):
        raise ValueError("directory path must be absolute")
    resolved = path.resolve()
    if not resolved.exists():
        raise ValueError("directory not found")
    if not resolved.is_dir():
        raise ValueError("path is not a directory")
    entries: List[Dict[str, Any]] = []
    truncated = False
    try:
        children = sorted(resolved.iterdir(), key=lambda item: item.name.lower())
    except OSError as exc:
        raise ValueError(str(exc)) from exc
    for child in children:
        if len(entries) >= max(1, min(limit, 500)):
            truncated = True
            break
        item = {"name": child.name, "kind": "unknown", "size": 0, "mtime": ""}
        try:
            stat = child.lstat()
            item["size"] = int(stat.st_size)
            item["mtime"] = _dt.datetime.fromtimestamp(stat.st_mtime, _dt.timezone.utc).isoformat(timespec="seconds")
            if child.is_symlink():
                item["kind"] = "link"
            elif child.is_dir():
                item["kind"] = "dir"
            else:
                item["kind"] = "file"
        except OSError:
            pass
        entries.append(item)
    return {
        "path": str(resolved),
        "count": len(entries),
        "truncated": truncated,
        "entries": entries,
        "collected_at": utc_now(),
    }


def collect_system_info(incident_id: str) -> Dict[str, Any]:
    info = collect_host_facts()
    info["python"] = sys.version
    info["cwd"] = os.getcwd()
    return save_evidence(incident_id, "system-info.json", json.dumps(info, ensure_ascii=False, indent=2), source="system_info")


def collect_directory_listing(incident_id: str, path_value: str) -> Dict[str, Any]:
    listing = list_directory_entries(path_value)
    safe_name = "".join(ch if ch.isalnum() else "-" for ch in str(listing.get("path") or "dir")).strip("-") or "dir"
    return save_evidence(
        incident_id,
        f"file-list-{safe_name[:80]}.json",
        json.dumps(listing, ensure_ascii=False, indent=2),
        source="list_directory",
    )


def _read_text_if_file(path_value: str, limit: int = 20000) -> str:
    path = Path(path_value)
    try:
        if path.is_file():
            return path.read_text(encoding="utf-8", errors="replace")[:limit]
    except OSError:
        return ""
    return ""


def collect_persistence_snapshot(incident_id: str) -> Dict[str, Any]:
    payload: Dict[str, Any] = {"system": platform.system(), "items": [], "collected_at": utc_now()}
    if platform.system() == "Windows":
        payload["scheduled_tasks"] = _run_readonly(["schtasks", "/Query", "/FO", "LIST"])
        payload["run_hkLM"] = _run_readonly(["reg", "query", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run"])
        payload["run_hkCU"] = _run_readonly(["reg", "query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"])
    else:
        payload["crontab"] = _read_text_if_file("/etc/crontab")
        payload["rc_local"] = _read_text_if_file("/etc/rc.local")
        cron_dir = Path("/etc/cron.d")
        cron_files = []
        if cron_dir.is_dir():
            for child in sorted(cron_dir.iterdir(), key=lambda item: item.name.lower())[:80]:
                cron_files.append({"name": child.name, "content": _read_text_if_file(str(child), 8000)})
        payload["cron_d"] = cron_files
        payload["user_crontab"] = _run_readonly(["crontab", "-l"])
        payload["timers"] = _run_readonly(["systemctl", "list-timers", "--all", "--no-pager"])
        payload["enabled_services"] = _run_readonly(["systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-pager"])
    return save_evidence(incident_id, "persistence-snapshot.json", json.dumps(payload, ensure_ascii=False, indent=2), source="persistence")


def collect_account_snapshot(incident_id: str) -> Dict[str, Any]:
    payload: Dict[str, Any] = {"system": platform.system(), "collected_at": utc_now()}
    if platform.system() == "Windows":
        payload["users"] = _run_readonly(["net", "user"])
        payload["sessions"] = _run_readonly(["query", "user"])
    else:
        payload["passwd"] = _run_readonly(["getent", "passwd"])
        payload["sessions"] = _run_readonly(["who", "-a"])
        payload["last_logins"] = _run_readonly(["last", "-n", "40"])
    return save_evidence(incident_id, "account-snapshot.json", json.dumps(payload, ensure_ascii=False, indent=2), source="accounts")


def collect_process_snapshot(incident_id: str) -> Dict[str, Any]:
    if platform.system() == "Windows":
        result = _run_readonly(["tasklist", "/FO", "CSV", "/NH"])
    else:
        result = _run_readonly(["ps", "-eo", "pid,ppid,user,etime,comm,args", "--sort=-%cpu"])
    return save_evidence(incident_id, "process-snapshot.json", json.dumps(result, ensure_ascii=False, indent=2), source="process_snapshot")


def collect_network_snapshot(incident_id: str) -> Dict[str, Any]:
    if platform.system() == "Windows":
        result = _run_readonly(["netstat", "-ano"])
    else:
        result = _run_readonly(["ss", "-tunap"])
    return save_evidence(incident_id, "network-snapshot.json", json.dumps(result, ensure_ascii=False, indent=2), source="network_snapshot")


COLLECTORS: Dict[str, Callable[[str], Dict[str, Any]]] = {
    "system_info": collect_system_info,
    "process_snapshot": collect_process_snapshot,
    "network_snapshot": collect_network_snapshot,
}


@dataclass(frozen=True)
class ActionDefinition:
    key: str
    title: str
    description: str
    risk: str
    destructive: bool = False
    collector: Optional[str] = None


ACTION_DEFINITIONS: Dict[str, ActionDefinition] = {
    "collect_system_info": ActionDefinition("collect_system_info", "采集系统信息", "读取主机版本、主机名和当前用户", "low", collector="system_info"),
    "collect_process_snapshot": ActionDefinition("collect_process_snapshot", "采集进程快照", "读取当前进程列表，不修改系统", "low", collector="process_snapshot"),
    "collect_network_snapshot": ActionDefinition("collect_network_snapshot", "采集网络连接", "读取当前网络连接，不修改系统", "low", collector="network_snapshot"),
    "isolate_host": ActionDefinition("isolate_host", "隔离主机", "生成主机隔离动作计划，由人工或受控执行器确认", "high"),
    "kill_process": ActionDefinition("kill_process", "终止恶意进程", "需要明确进程 PID 和二次确认", "critical", destructive=True),
    "disable_account": ActionDefinition("disable_account", "禁用账号", "需要身份系统适配器和二次确认", "critical", destructive=True),
}


@dataclass
class ActionPlan:
    incident_id: str
    action_key: str
    mode: str = "dry_run"
    requested_by: str = "local-user"
    parameters: Dict[str, Any] = field(default_factory=dict)
    id: str = field(default_factory=lambda: f"PLAN-{uuid.uuid4().hex[:12]}")
    created_at: str = field(default_factory=utc_now)
    status: str = "pending_confirmation"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def create_action_plan(incident_id: str, action_key: str, *, parameters: Optional[Mapping[str, Any]] = None, requested_by: str = "local-user") -> ActionPlan:
    definition = ACTION_DEFINITIONS.get(action_key)
    if definition is None:
        raise ValueError(f"unsupported action: {action_key}")
    plan = ActionPlan(incident_id=incident_id, action_key=action_key, parameters=dict(parameters or {}), requested_by=requested_by)
    append_audit("action.plan", "pending_confirmation", incident_id=incident_id, details={"plan": plan.to_dict(), "risk": definition.risk})
    return plan


def execute_action_plan(plan: ActionPlan, *, confirm: bool = False) -> Dict[str, Any]:
    """Execute a safe collector or return a dry-run plan for sensitive actions."""
    definition = ACTION_DEFINITIONS.get(plan.action_key)
    if definition is None:
        raise ValueError(f"unsupported action: {plan.action_key}")
    if definition.destructive:
        # Destructive operations are intentionally represented as a plan only.
        # A deployment-specific adapter can consume this event after its own
        # authentication and approval flow.
        plan.status = "blocked_requires_controlled_adapter"
        result = {"plan": plan.to_dict(), "executed": False, "reason": "destructive_action_requires_controlled_adapter"}
        append_audit("action.execute", "blocked", incident_id=plan.incident_id, details=result)
        return result
    if not confirm:
        plan.status = "dry_run"
        result = {"plan": plan.to_dict(), "executed": False, "reason": "confirmation_required"}
        append_audit("action.execute", "dry_run", incident_id=plan.incident_id, details=result)
        return result
    if definition.collector:
        evidence = COLLECTORS[definition.collector](plan.incident_id)
        plan.status = "completed"
        result = {"plan": plan.to_dict(), "executed": True, "evidence": evidence}
        append_audit("action.execute", "success", incident_id=plan.incident_id, details=result)
        return result
    plan.status = "queued_for_adapter"
    result = {"plan": plan.to_dict(), "executed": False, "reason": "adapter_not_configured"}
    append_audit("action.execute", "queued", incident_id=plan.incident_id, details=result)
    return result


def read_audit(limit: int = 100) -> List[Dict[str, Any]]:
    current_audit = audit_file()
    if not current_audit.exists():
        return []
    lines = current_audit.read_text(encoding="utf-8").splitlines()[-max(1, min(limit, 1000)):]
    records: List[Dict[str, Any]] = []
    for line in lines:
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return list(reversed(records))


def available_actions() -> List[Dict[str, Any]]:
    return [asdict(item) for item in ACTION_DEFINITIONS.values()]


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="LocalRA safe local collectors")
    parser.add_argument("--incident", default="CLI-LOCAL")
    parser.add_argument("--collector", choices=sorted(COLLECTORS), default="system_info")
    args = parser.parse_args()
    plan = create_action_plan(args.incident, f"collect_{args.collector}")
    print(json.dumps(execute_action_plan(plan, confirm=True), ensure_ascii=False, indent=2))
