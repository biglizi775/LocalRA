# LocalRA 开发阶段总结

更新时间：2026-12-30  
项目定位：面向内网失陷后体系化应急响应的控制台、策略内核、任务队列与受控子端。  
当前阶段：第一期已完成，已部署到 VMware Ubuntu，平台与子端同机运行，可作为迁移基线。

## 1. 当前目标收敛

第一期在原有事件、资产、剧本、证据、审计与可配置 AI 能力之上，收敛为可验收的应急闭环：

- 控制台使用用户名 / 密码登录，默认操作员账号为 `operator`。
- 平台通过策略内核校验任务，只允许白名单只读取证；遏制动作需要两次操作员确认。
- 任务进入队列后，由受控子端拉取或接收平台下发并回传证据。
- AI 支持本地规则引擎、Anthropic 兼容与 OpenAI 兼容；只能建议，不能绕过审批直接遏制。
- 禁止删除、覆盖或移动客户文件，禁止任意命令执行与其他高风险动作。

`BACKEND.md` 和 `VM_VERIFY.md` 是较早阶段记录，可作为历史参考；本文件与 `HANDOVER.md` 是当前迁移基线。

## 2. 当前部署形态

| 项目 | 当前状态 |
| --- | --- |
| 运行目标 | VMware Ubuntu，`<平台地址>` |
| 平台服务地址 | `http://<平台地址>:4175` |
| 子端下发监听 | `127.0.0.1:4176` |
| 平台部署目录 | `/root/localra` |
| 平台数据目录 | `/root/localra/data` |
| 子端部署目录 | `/root/localra-agent` |
| 子端数据目录 | `/root/localra-agent/data` |
| 平台 systemd | `localra.service` |
| 子端 systemd | `localra-agent.service` |
| 开机自启 | 平台与子端均已启用 |
| 当前服务状态 | active |
| 数据库结构 | `schema_version` 为 `3` |
| 登录方式 | 用户名 / 密码 |
| 默认账号 | `operator` |
| 初始密码 | 首次启动自动生成，写入 `/root/localra/data/operator.password`（`0600`） |
| 子端凭证 | `/root/localra/data/agent.secret`；`agent.env` 由部署脚本写入 |
| AI 能力 | 本地规则引擎，以及 Anthropic 兼容、OpenAI 兼容远端模型 |
| API Key 存储 | `/root/localra/data/ai_secret`，接口不返回明文 |

2026-12-30 验证结果：

- 本地回归测试 `27/27` 通过。
- `/api/health`：HTTP 200，`ok=true`，`schema_version` 为 `3`。
- 错误密码登录返回 `401`。
- 未登录访问受保护接口返回 `401`。
- 只读任务由子端执行，证据回传到平台。
- `collect_logs` 读取 `/var/log/syslog` 成功。
- 读取 `/etc/passwd` 被策略拒绝。
- 遏制动作需要两次操作员确认后才会进入执行队列。
- `delete_file` 被永久拒绝。
- 宿主机在 `ufw` 放行 `<允许访问的网段>` 后，可以访问 `http://<平台地址>:4175`。
- 本地源码与文档未写入真实密码或 API Key。

已知限制：验收期间云端模型 Key 触发约 5 小时配额限制。配额恢复前，平台会自动降级为本地规则引擎。

## 3. 代码结构

| 文件 | 作用 |
| --- | --- |
| `server.py` | HTTP 服务、SQLite 持久化、登录会话、AI 配置、任务队列、子端注册与应急分析 API |
| `policy.py` | 策略内核：只读白名单、遏制双确认、永久拒绝清单、日志路径与受保护对象校验 |
| `agent.py` | 受控子端：注册心跳、拉取任务、本机下发监听、本地二次策略校验与结果回传 |
| `safe_executor.py` | 只读采集、证据落盘、SHA-256、动作计划与 JSONL 审计 |
| `index.html` | 深色侧栏单文件控制台 |
| `localra.service` | 平台 systemd 服务单元 |
| `localra-agent.service` | 子端 systemd 服务单元 |
| `vm_deploy.ps1` | Windows 宿主机到 VMware 的打包、上传、安装平台与子端、写 `agent.env`、重启与健康检查 |
| `tests/test_api_regression.py` | 本地 API 回归测试 |
| `data/localra.db` | SQLite 数据库，包含事件、资产、剧本、证据、审计、AI 配置、用户、会话、子端、任务、审批与消息 |

服务只依赖 Python 标准库和本地 SQLite，无第三方 Python 运行时依赖。当前 VM 验证环境为 Python 3.14。平台监听 `<平台地址>:4175`。

任务相关数据表为 `tasks`、`task_attempts`、`approvals`。任务状态包括 `proposed`、`pending_approval`、`queued`、`running`、`succeeded`、`failed`、`rejected`、`cancelled`。失败重试上限为 3 次。

策略内核允许的只读采集包括系统信息、进程快照、网络快照，以及 `/var/log` 白名单内的日志。遏制动作 `isolate_host`、`kill_process`、`disable_account` 需要两次操作员确认。永久拒绝项包括删除/覆盖/移动文件、任意 shell、下载执行、chmod、清理日志、横向移动，以及受保护 PID 与账号。

受控子端与平台运行在同一台 VM，以 `localra-agent.service` 启动。它支持拉取模式（轮询平台）和下发模式（监听 `127.0.0.1:4176`）。

## 4. AI 配置能力

AI 配置持久化在 SQLite 表 `ai_config` 中；API Key 单独保存在 `/root/localra/data/ai_secret`。可配置项包括：

| 字段 | 说明 |
| --- | --- |
| `provider` | `openai-compatible`、`anthropic` 或本地规则引擎 |
| `base_url` | 模型 API 地址 |
| `api_key` | 写入 `ai_secret`；API 响应只返回掩码或是否已设置 |
| `model` | 模型名称 |
| `system_prompt` | 应急响应系统提示词 |
| `temperature` | 温度参数 |
| `max_tokens` | 最大输出长度 |
| `timeout_seconds` | 请求超时时间 |

配置优先级：

1. SQLite `ai_config` 中已保存的非密钥字段优先；Key 优先读取 `ai_secret`。
2. 数据库或密钥文件为空时，回退到 `LOCALRA_AI_BASE_URL`、`LOCALRA_AI_API_KEY`、`LOCALRA_AI_MODEL` 等环境变量。
3. `base_url` 为空时使用本地规则引擎。

协议行为：

- OpenAI 兼容请求发送到 `<base_url>/chat/completions`。
- Anthropic 兼容请求在 Base URL 以 `/anthropic` 结尾时发送到 `<base_url>/v1/messages`，例如 `https://open.bigmodel.cn/api/anthropic`。
- 远端调用失败时自动返回本地规则引擎结果，响应包含失败类型，不返回凭据。

## 5. API 清单

除健康检查、登录状态和登录/退出外，下列业务接口需要操作员会话。子端接口使用机器凭证。

### 认证

```text
GET  /api/health
GET  /api/auth/status
POST /api/auth/login
POST /api/auth/logout
POST /api/auth/password
```

`POST /api/auth/password` 在校验当前密码后更新密码，并使该用户的旧会话失效。

### AI 与分析

```text
GET  /api/ai/status
GET  /api/ai/config
PUT  /api/ai/config
POST /api/ai/test
POST /api/analyze
POST /api/ai/chat
```

### 第一期控制台接口

```text
GET  /api/agents
GET  /api/agents/rules
GET  /api/tasks
POST /api/tasks
GET  /api/tasks/{id}
POST /api/tasks/{id}/approve
GET  /api/messages
POST /api/messages
GET  /api/timeline
GET  /api/reports
GET  /api/tools
POST /api/tools
```

### 子端接口

```text
POST /api/agent/register
POST /api/agent/heartbeat
POST /api/agent/pull
POST /api/agent/result
```

### 事件

```text
GET  /api/incidents
POST /api/incidents
GET  /api/incidents/{id}
PUT  /api/incidents/{id}
```

### 资产

```text
GET  /api/assets
POST /api/assets
PUT  /api/assets/{id}
```

### 剧本、动作、证据、审计与指标

```text
GET  /api/playbooks
POST /api/playbooks/run
POST /api/actions
GET  /api/evidence
GET  /api/evidence/{id}
POST /api/evidence/register
GET  /api/audit?limit=100
GET  /api/metrics
```

## 6. 前端功能

当前 `index.html` 为深色侧栏布局的单文件控制台。未登录时只显示登录页。登录后页面包括：

- 应急任务：创建与搜索事件。
- 任务详情页签：分析会话、主机与接入、手工信息、应急响应时间线、证据中心、任务队列、报告。
- 智能体管理。
- 证据与文件。
- 应急工具。
- 设置：AI 配置与密码修改。

设置页可选择本地规则引擎、OpenAI 兼容或 Anthropic 兼容协议，配置模型、Base URL、API Key、系统提示词、Temperature、Max Tokens、Timeout，并执行连接测试。Key 以掩码显示，可清除。任务队列中，遏制动作需要连续确认两次。

前端没有构建步骤，由 `server.py` 直接作为静态文件返回。

## 7. 安全设计现状

已实现：

- 控制台使用用户名 / 密码登录；密码以 PBKDF2 哈希存储。
- 默认账号 `operator` 的初始密码在首次启动时自动生成，写入 `/root/localra/data/operator.password`，权限 `0600`。
- 登录成功后建立服务器端会话，浏览器使用 Cookie。
- 修改密码后旧会话失效。
- 错误凭据与未登录访问返回 `401`。
- 子端使用独立机器凭证 `/root/localra/data/agent.secret`。
- API Key 保存在 `/root/localra/data/ai_secret`，不写入源码、前端或 systemd 单元。
- `GET /api/ai/config` 和 `/api/ai/status` 只返回掩码或 `has_api_key`，不返回明文 Key。
- 策略内核在入队前校验任务；子端执行前再次校验。
- 遏制动作需要两次操作员确认。
- 永久拒绝删除/覆盖/移动文件、任意 shell、下载执行、chmod、清理日志、横向移动，以及受保护 PID 与账号。
- 日志采集仅允许 `/var/log` 白名单路径。
- CORS 仅允许同源 Origin，并携带凭证。
- AI 与动作调用写入审计。
- 本地源码与文档未检出真实密码或 API Key。

当前仍需遵守的运行约束：

- 服务必须限制在可信隔离网段，不能直接暴露公网。
- 密码文件、机器凭证、`ai_secret`、`agent.env` 与数据库备份按敏感数据保管。
- 当前角色模型以操作员为主，尚未提供完整多角色 RBAC。

## 8. 已知边界

1. 2026-12-30 验收时，云端模型 Key 触发约 5 小时配额限制；配额恢复前平台自动降级为本地规则引擎。配额恢复后需要复测真实远端调用。
2. 平台与受控子端当前部署在同一台测试 VM。子端下发监听绑定 `127.0.0.1:4176`。
3. `POST /api/playbooks/run` 仍用于生成计划；真正执行走任务队列、策略校验与子端回传。
4. 遏制动作必须两次确认。只确认一次时任务保持 `pending_approval`。
5. 证据与日志采集受路径白名单约束；`/etc/passwd` 这类非白名单路径会被拒绝。
6. 失败任务最多重试 3 次，超过上限后保持 `failed`。
7. 本地回归测试已覆盖登录、鉴权、策略拒绝、双确认、日志白名单和密钥不回传等路径；VM 验收结果见第 2 节。

## 9. 可迁移性判断

项目适合迁移：

- 运行时只依赖 Python 3 和 SQLite。
- 前端为静态 HTML。
- 平台配置和数据集中在 `/root/localra/data`，子端数据集中在 `/root/localra-agent/data`。
- systemd 同时管理 `localra.service` 与 `localra-agent.service`。
- `vm_deploy.ps1` 可安装平台与子端、写入 `agent.env`、重启两个服务并做健康检查；部署前备份到 `/root/localra-backup-<timestamp>`。

迁移前必须完成 `HANDOVER.md` 中的迁移步骤，特别是 SQLite 一致性备份、操作员密码文件、机器凭证、`ai_secret`、子端数据，以及 `localra.service` / `agent.env` 中地址与目录的调整。迁移后使用账号密码登录验收，健康检查确认 `schema_version` 为 `3`。
