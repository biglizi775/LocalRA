# LocalRA 项目交接与迁移手册

更新时间：2026-12-30  
交接范围：LocalRA 第一期应急响应平台（账号密码登录、策略内核、任务队列、受控子端）。  
权威文档：本文件与 `PROJECT_SUMMARY.md`。`BACKEND.md`、`VM_VERIFY.md` 为历史记录。

## 1. 接收方需要确认的第一批信息

接收项目后，先确认以下内容：

| 事项 | 当前基线 |
| --- | --- |
| 源码位置 | `项目根目录` |
| 运行环境 | VMware Ubuntu `<平台地址>` |
| 平台部署目录 | `/root/localra` |
| 子端部署目录 | `/root/localra-agent` |
| 平台服务地址 | `http://<平台地址>:4175` |
| 子端下发监听 | `127.0.0.1:4176` |
| 平台 systemd | `localra.service` |
| 子端 systemd | `localra-agent.service` |
| 数据库 | `/root/localra/data/localra.db` |
| 数据库结构 | `schema_version` 为 `3` |
| 运行依赖 | Python 3 标准库 HTTP、SQLite |
| Python 版本 | 旧 VM 实测 3.14 |
| 登录方式 | 用户名 / 密码；默认账号 `operator` |
| 初始密码文件 | `/root/localra/data/operator.password`（权限 `0600`，首次启动自动生成） |
| 子端机器凭证 | `/root/localra/data/agent.secret` |
| 子端环境文件 | `/root/localra-agent/agent.env`（由部署脚本写入） |
| 当前 AI 模式 | 支持本地规则引擎、Anthropic 兼容与 OpenAI 兼容；远端失败时自动降级为本地规则引擎 |
| API Key 存储 | `/root/localra/data/ai_secret`；接口响应不返回明文 Key |

登录后可通过 `POST /api/auth/password` 修改密码。修改成功后旧会话全部失效，需要重新登录。

## 2. 迁移物料

必须迁移的源码与配置：

```text
server.py
safe_executor.py
policy.py
agent.py
index.html
localra.service
localra-agent.service
BACKEND.md
PROJECT_SUMMARY.md
HANDOVER.md
vm_deploy.ps1
tests/test_api_regression.py
```

必须迁移的数据：

```text
/root/localra/data/localra.db
/root/localra/data/evidence/
/root/localra/data/operator.password
/root/localra/data/agent.secret
/root/localra/data/ai_secret
/root/localra-agent/data/
/root/localra-agent/agent.env
```

如果存在以下文件，也应一并归档：

```text
/root/localra/data/audit.jsonl
/root/localra/server.log
/root/localra/data/localra.db-wal
/root/localra/data/localra.db-shm
```

不要把 API Key、SSH 密码、平台账号密码、机器凭证或 `agent.env` 中的密钥写入源码包或交接文档。`operator.password`、`agent.secret`、`ai_secret` 与 `agent.env` 必须按敏感文件单独保管，权限保持 `0600`。

## 3. 旧 VM 数据一致性导出

优先使用 SQLite backup API，避免在服务运行时直接复制主库文件。

在旧 VM 上执行：

```bash
sudo systemctl stop localra-agent.service
sudo systemctl stop localra.service
sudo mkdir -p /tmp/localra-migration/evidence /tmp/localra-migration/agent-data
sudo python3 - <<'PY'
import sqlite3
source = "/root/localra/data/localra.db"
target = "/tmp/localra-migration/localra.db"
src = sqlite3.connect(source)
dst = sqlite3.connect(target)
src.backup(dst)
dst.close()
src.close()
PY
sudo cp -a /root/localra/data/evidence/. /tmp/localra-migration/evidence/
if [ -f /root/localra/data/audit.jsonl ]; then
  sudo cp -a /root/localra/data/audit.jsonl /tmp/localra-migration/audit.jsonl
fi
if [ -f /root/localra/data/operator.password ]; then
  sudo cp -a /root/localra/data/operator.password /tmp/localra-migration/operator.password
fi
if [ -f /root/localra/data/agent.secret ]; then
  sudo cp -a /root/localra/data/agent.secret /tmp/localra-migration/agent.secret
fi
if [ -f /root/localra/data/ai_secret ]; then
  sudo cp -a /root/localra/data/ai_secret /tmp/localra-migration/ai_secret
fi
if [ -d /root/localra-agent/data ]; then
  sudo cp -a /root/localra-agent/data/. /tmp/localra-migration/agent-data/
fi
if [ -f /root/localra-agent/agent.env ]; then
  sudo cp -a /root/localra-agent/agent.env /tmp/localra-migration/agent.env
fi
sudo chmod 600 /tmp/localra-migration/operator.password /tmp/localra-migration/agent.secret /tmp/localra-migration/ai_secret /tmp/localra-migration/agent.env 2>/dev/null || true
sudo tar -czf /tmp/localra-data.tar.gz -C /tmp/localra-migration .
```

如果必须保持服务在线，可以先停止平台与子端完成一致性快照，再启动服务；迁移窗口内不要继续写入。导出完成后应重新启动旧服务，直到新环境验收通过。

## 4. 新环境部署

假设新目标为：

```text
NEW_VM_IP=<新平台地址>
NEW_PORT=4175
NEW_DIR=/opt/localra
NEW_AGENT_DIR=/opt/localra-agent
```

将源码目录和数据包上传到新 VM 后执行：

```bash
sudo mkdir -p /opt/localra/data/evidence /opt/localra-agent/data
sudo tar -xzf /tmp/localra-source.tar.gz -C /opt/localra
sudo tar -xzf /tmp/localra-data.tar.gz -C /opt/localra/data
if [ -d /opt/localra/data/agent-data ]; then
  sudo cp -a /opt/localra/data/agent-data/. /opt/localra-agent/data/
fi
sudo cp -f /opt/localra/agent.py /opt/localra/policy.py /opt/localra/safe_executor.py /opt/localra-agent/
sudo chown -R root:root /opt/localra /opt/localra-agent
sudo chmod 600 /opt/localra/data/operator.password /opt/localra/data/agent.secret /opt/localra/data/ai_secret
cd /opt/localra
sudo python3 -m py_compile server.py safe_executor.py policy.py agent.py
```

若迁移包中没有 `operator.password`，平台首次启动会创建默认账号 `operator`，并把初始密码写入数据目录下的 `operator.password`。若没有 `agent.secret`，平台会生成新的机器凭证。迁移后必须同步更新子端 `agent.env` 中的平台地址与机器凭证。

修改 `/opt/localra/localra.service`：

```ini
[Unit]
Description=LocalRA offline incident response platform
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/localra
Environment=LOCALRA_HOST=<新平台地址>
Environment=LOCALRA_PORT=4175
Environment=LOCALRA_DATA_DIR=/opt/localra/data
ExecStart=/usr/bin/python3 /opt/localra/server.py
Restart=always
RestartSec=3
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

写入子端环境文件 `/opt/localra-agent/agent.env`（权限 `0600`）。机器凭证从 `/opt/localra/data/agent.secret` 读取，不要把真实密钥写入文档：

```ini
LOCALRA_PLATFORM=http://<新平台地址>:4175
LOCALRA_AGENT_ID=agent-local-vm
LOCALRA_AGENT_SECRET=REPLACE_WITH_AGENT_SECRET
LOCALRA_AGENT_MODE=both
LOCALRA_AGENT_HOST=127.0.0.1
LOCALRA_AGENT_PORT=4176
LOCALRA_AGENT_DATA=/opt/localra-agent/data
```

修改 `/opt/localra/localra-agent.service`：

```ini
[Unit]
Description=LocalRA controlled response agent
After=localra.service
Wants=localra.service

[Service]
Type=simple
User=root
WorkingDirectory=/opt/localra-agent
EnvironmentFile=/opt/localra-agent/agent.env
ExecStart=/usr/bin/python3 /opt/localra-agent/agent.py
Restart=always
RestartSec=3
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

启用服务：

```bash
sudo install -m 0644 /opt/localra/localra.service /etc/systemd/system/localra.service
sudo install -m 0644 /opt/localra/localra-agent.service /etc/systemd/system/localra-agent.service
sudo chmod 600 /opt/localra-agent/agent.env
sudo systemctl daemon-reload
sudo systemctl enable --now localra.service
sudo systemctl enable --now localra-agent.service
sudo systemctl status localra.service
sudo systemctl status localra-agent.service
curl -fsS http://<新平台地址>:4175/api/health
```

从 Windows 宿主机向当前测试 VM 部署时，可使用 `vm_deploy.ps1`。该脚本会安装平台与子端、写入 `agent.env`、重启两个服务并做健康检查。部署前会把现有环境备份到 `/root/localra-backup-<timestamp>`。

## 5. 迁移后验证清单

在新 VM 内逐项执行。`/api/health` 与登录页可匿名访问；其余业务接口需要先登录。

```bash
systemctl is-active localra.service
systemctl is-enabled localra.service
systemctl is-active localra-agent.service
systemctl is-enabled localra-agent.service
curl -fsS http://NEW_VM_IP:4175/api/health
```

健康检查应返回 `ok=true`，且 `schema_version` 为 `3`。

登录与鉴权：

```bash
# 错误密码应返回 401
curl -sS -o /tmp/localra-bad-login.json -w "%{http_code}\n" \
  -H "Content-Type: application/json" \
  -d '{"username":"operator","password":"wrong-password"}' \
  http://NEW_VM_IP:4175/api/auth/login

# 未登录访问受保护接口应返回 401
curl -sS -o /tmp/localra-unauth.json -w "%{http_code}\n" \
  http://NEW_VM_IP:4175/api/incidents

# 使用数据目录中的初始或当前密码登录，Cookie 保存在本地文件
curl -sS -c /tmp/localra.cookie -H "Content-Type: application/json" \
  -d "{\"username\":\"operator\",\"password\":\"$(tr -d '\r\n' < /opt/localra/data/operator.password)\"}" \
  http://NEW_VM_IP:4175/api/auth/login

curl -fsS -b /tmp/localra.cookie http://NEW_VM_IP:4175/api/ai/status
curl -fsS -b /tmp/localra.cookie http://NEW_VM_IP:4175/api/ai/config
curl -fsS -b /tmp/localra.cookie http://NEW_VM_IP:4175/api/metrics
curl -fsS -b /tmp/localra.cookie http://NEW_VM_IP:4175/api/incidents
curl -fsS -b /tmp/localra.cookie http://NEW_VM_IP:4175/api/assets
curl -fsS -b /tmp/localra.cookie http://NEW_VM_IP:4175/api/playbooks
curl -fsS -b /tmp/localra.cookie http://NEW_VM_IP:4175/api/audit
curl -fsS -b /tmp/localra.cookie http://NEW_VM_IP:4175/api/evidence
curl -fsS -b /tmp/localra.cookie http://NEW_VM_IP:4175/api/agents
curl -fsS -b /tmp/localra.cookie http://NEW_VM_IP:4175/api/tasks
curl -fsS -b /tmp/localra.cookie http://NEW_VM_IP:4175/api/tools
```

浏览器打开：

```text
http://NEW_VM_IP:4175/
```

必须确认：

- 平台与子端均为 `active` 且 `enabled`。
- 健康检查返回 `ok=true`，`schema_version` 为 `3`。
- 错误密码登录返回 `401`；未登录访问受保护接口返回 `401`。
- 使用 `operator` 与密码文件中的当前密码可以登录。
- 事件数量与迁移前一致。
- 资产、剧本、审计、证据记录可见。
- 子端列表可见，心跳正常。
- AI 配置仍为预期 provider、model 和 system prompt。
- API Key 显示为掩码或明确为未设置；响应中没有明文 Key。
- 前端能加载应急任务列表，任务详情页签可打开。
- systemd 日志没有重复绑定端口错误。
- 子端仅监听 `127.0.0.1:4176`。

2026-12-30 在当前测试 VM 上已完成的验收包括：只读任务由子端执行并回传证据；`collect_logs` 读取 `/var/log/syslog` 成功；读取 `/etc/passwd` 被拒绝；遏制动作需要两次操作员确认；`delete_file` 被拒绝。宿主机在执行 `ufw allow from <允许访问的网段>` 后可以访问 `http://<平台地址>:4175`。

## 6. AI 服务配置迁移

平台支持三种工作方式：本地规则引擎、Anthropic 兼容接口、OpenAI 兼容接口。Anthropic 兼容示例地址为 `https://open.bigmodel.cn/api/anthropic`，实际请求会发到 `/v1/messages`。API Key 保存在数据目录的 `ai_secret` 文件中，不写入 SQLite 明文列，也不在 API 响应中返回。

方式 A：使用前端重新输入 API Key。

1. 使用操作员账号登录新服务前端。
2. 打开「设置」。
3. 选择 `OpenAI compatible` 或 `Anthropic messages`。
4. 填写 Base URL、Model、System Prompt。
5. 输入新环境允许使用的 API Key。
6. 设置 Temperature、Max Tokens、Timeout。
7. 保存后执行连接测试。
8. 如需修改登录密码，在同一设置页提交当前密码与新密码。

方式 B：从旧环境迁移 `ai_secret`。

只有确认新环境与旧环境同级可信、且允许继续使用旧 Key 时才执行。`ai_secret` 必须按敏感文件处理，权限保持 `0600`。迁移后确认 `GET /api/ai/config` 只返回掩码。

方式 C：使用环境变量兜底。

如果 `ai_secret` 为空，服务会读取：

```ini
Environment=LOCALRA_AI_BASE_URL=https://model.example.internal/v1
Environment=LOCALRA_AI_API_KEY=REPLACE_WITH_SECRET
Environment=LOCALRA_AI_MODEL=glm-4.5-air
```

推荐使用 systemd drop-in，而不是直接改主单元：

```bash
sudo systemctl edit localra.service
```

写入：

```ini
[Service]
Environment=LOCALRA_AI_BASE_URL=https://model.example.internal/v1
Environment=LOCALRA_AI_API_KEY=REPLACE_WITH_SECRET
Environment=LOCALRA_AI_MODEL=glm-4.5-air
```

然后：

```bash
sudo systemctl daemon-reload
sudo systemctl restart localra.service
```

`base_url` 为空时使用本地规则引擎。远端调用失败（含配额耗尽）时，平台自动降级为本地规则引擎，响应中的 `fallback_reason` 只包含异常类型。

## 7. 网络与安全要求

当前平台已启用账号密码登录与服务器端会话。除 `/api/health`、`/api/auth/status`、登录页和登录/退出接口外，业务 API 需要有效会话。错误凭据与未登录访问返回 `401`。子端使用独立机器凭证，不复用操作员密码。CORS 仅回显同源 Origin，并允许携带 Cookie。

迁移后仍必须满足：

1. 只绑定内部隔离网段地址。
2. 使用防火墙或安全组限制来源 IP。
3. 不暴露公网。
4. 不在不受信终端浏览器中开放管理入口。
5. SQLite、证据目录、`operator.password`、`agent.secret`、`ai_secret` 与 `agent.env` 按敏感数据权限保护。
6. 首次登录后立即修改默认操作员密码，并确认旧会话已失效。
7. 子端下发端口只绑定 `127.0.0.1`。
8. 遏制动作必须由操作员连续确认两次；策略内核永久拒绝删除/覆盖/移动文件、任意 shell、下载执行、chmod、清理日志、横向移动，以及受保护 PID 与账号。

最低防护示例：

```bash
sudo ufw allow from <允许访问的网段> to any port 4175 proto tcp
sudo ufw deny 4175/tcp
```

具体规则以目标环境网络策略为准。当前测试环境中，宿主机在放行 `<允许访问的网段>` 后可以访问平台 `4175` 端口。

## 8. 运维命令

### 状态与日志

```bash
systemctl status localra.service
systemctl status localra-agent.service
journalctl -u localra.service -f
journalctl -u localra-agent.service -f
journalctl -u localra.service -n 200 --no-pager
journalctl -u localra-agent.service -n 200 --no-pager
```

### 重启与停止

```bash
sudo systemctl restart localra.service
sudo systemctl restart localra-agent.service
sudo systemctl stop localra-agent.service
sudo systemctl stop localra.service
```

### 端口与进程确认

```bash
ss -ltnp | grep 4175
ss -ltnp | grep 4176
pgrep -af server.py
pgrep -af agent.py
```

### 编译检查

```bash
cd /opt/localra
python3 -m py_compile server.py safe_executor.py policy.py agent.py
```

### 数据库备份

```bash
sudo systemctl stop localra-agent.service
sudo systemctl stop localra.service
sudo python3 - <<'PY'
import sqlite3
source = "/opt/localra/data/localra.db"
target = "/backup/localra.db"
src = sqlite3.connect(source)
dst = sqlite3.connect(target)
src.backup(dst)
dst.close()
src.close()
PY
sudo systemctl start localra.service
sudo systemctl start localra-agent.service
```

备份时应同时归档 `operator.password`、`agent.secret`、`ai_secret`、证据目录和子端数据目录。

## 9. 常见故障

### 服务反复重启，日志显示 address already in use

旧的手动启动进程仍占用端口。执行：

```bash
pgrep -af server.py
pgrep -af agent.py
sudo kill OLD_PID
sudo systemctl reset-failed localra.service
sudo systemctl reset-failed localra-agent.service
sudo systemctl restart localra.service
sudo systemctl restart localra-agent.service
```

### 前端能打开但接口失败

检查：

```bash
journalctl -u localra.service -n 100 --no-pager
ls -l /opt/localra/data/localra.db
```

确认 `LOCALRA_DATA_DIR` 指向包含迁移数据库的目录。若接口返回 `401`，先确认已登录且会话未因改密失效。

### 无法登录

检查：

```bash
ls -l /opt/localra/data/operator.password
curl -sS http://127.0.0.1:4175/api/auth/status
```

确认使用账号 `operator` 和密码文件中的当前值。修改密码后必须重新登录。不要把密码写入工单或交接文档。

### 子端离线或任务一直 queued

检查：

```bash
systemctl status localra-agent.service
ls -l /opt/localra-agent/agent.env /opt/localra/data/agent.secret
journalctl -u localra-agent.service -n 100 --no-pager
```

确认 `agent.env` 中的平台地址、机器凭证与数据目录正确，且子端能访问平台。拉取模式由子端轮询平台；下发模式由平台访问 `127.0.0.1:4176`。

### AI 一直返回 local-fallback

检查：

```bash
curl -fsS -b /tmp/localra.cookie http://127.0.0.1:4175/api/ai/config
journalctl -u localra.service -n 100 --no-pager
ls -l /opt/localra/data/ai_secret
```

常见原因：

1. `base_url` 为空。
2. API Key 未设置。
3. 目标模型地址不可达。
4. 协议选择错误。
5. 超时时间过短。
6. 云端模型配额耗尽。2026-12-30 验收时，已配置的云端 Key 触发约 5 小时配额限制；配额恢复前平台会自动降级为本地规则引擎。

### 远端模型调用失败但需要继续应急分析

平台会自动降级为本地规则引擎。响应中的 `fallback_reason` 会包含异常类型，不包含 Key。可先继续使用本地模式，再排查网络、配置或配额。

## 10. 回滚方案

在新环境保留旧服务原样运行的情况下并行部署新环境；确认新服务通过验证后，再切换 DNS、端口发布或客户端配置。

如果新 VM 迁移失败：

1. 停止新环境的 `localra-agent.service` 与 `localra.service`。
2. 在旧 VM 启动原服务：

```bash
sudo systemctl start localra.service
sudo systemctl start localra-agent.service
```

3. 使用迁移前的 `/backup/localra.db` 以及对应的密码文件、机器凭证、`ai_secret` 和证据目录恢复旧数据。
4. 如本次部署由 `vm_deploy.ps1` 执行，可对照 `/root/localra-backup-<timestamp>` 回退文件。
5. 保留 `/tmp/localra-data.tar.gz` 与新 VM 日志，用于定位失败原因。

## 11. 遗留工作建议

按优先级排序：

1. 云端模型配额恢复后，复测 Anthropic 兼容与 OpenAI 兼容的真实远端调用。
2. 为 `ai_secret`、`agent.secret` 与备份包增加更严格的保管与轮换流程。
3. 将受控子端从同机部署扩展到更多客户主机，并复核下发通道只在受信网络内可达。
4. 继续补充多操作员、更细角色与会话审计。
5. 保持本地回归测试与 VM 验收清单同步，覆盖登录、策略拒绝、双人确认和证据回传。
