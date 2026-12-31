# VMware-only deployment and verification

The supported runtime target is the Ubuntu VM at `<平台地址>`. The host machine is used only to transfer the source bundle over SSH.

## Deploy or update

From PowerShell in this directory, run the deployment script. `scp` and `ssh` will use the configured SSH key or request the VM password interactively.

```powershell
.vm_deploy.ps1
```

The script installs `/root/localra.service`, enables it at boot, restarts the service, and checks `/api/health` before returning.

## VM service

The service listens only on the VM address and keeps its SQLite data under `/root/localra/data`.

```bash
systemctl status localra.service
curl http://<平台地址>:4175/api/health
curl http://<平台地址>:4175/api/ai/status
```

Open the frontend from a browser that can reach the VM:

```text
http://<平台地址>:4175/
```

## Smoke test

```bash
python3 - <<'PY'
import json, urllib.request

base = "http://<平台地址>:4175"

def call(path, method="GET", payload=None):
    body = None if payload is None else json.dumps(payload).encode()
    request = urllib.request.Request(
        base + path,
        data=body,
        headers={"Content-Type": "application/json"},
        method=method,
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.status, json.loads(response.read())

_, incident = call("/api/incidents", "POST", {
    "title": "VM smoke event",
    "severity": "low",
    "host": "ubuntu-vm",
    "description": "deployment verification",
})
print("created", incident["id"])
print("analysis", call("/api/analyze", "POST", {"incident_id": incident["id"]})[0])

try:
    call("/api/actions", "POST", {
        "incident_id": incident["id"],
        "action": "isolate",
        "confirmed": False,
        "dry_run": True,
    })
except urllib.error.HTTPError as error:
    print("unconfirmed action", error.code)
PY
```

The service defaults to the local rule engine when no AI environment variables are present. Configure `LOCALRA_AI_BASE_URL`, `LOCALRA_AI_API_KEY`, and `LOCALRA_AI_MODEL` in the systemd unit only when the VM is allowed to reach the model endpoint.
