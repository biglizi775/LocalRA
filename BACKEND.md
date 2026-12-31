# LocalRA 本地后端

```powershell
$env:LOCALRA_AI_BASE_URL = "https://open.bigmodel.cn/api/anthropic"
$env:LOCALRA_AI_API_KEY = "你的 Key"
$env:LOCALRA_AI_MODEL = "glm-4.5-air"
python server.py
```

默认不设置模型环境变量时，平台使用本地规则引擎，可在无网络环境工作。`/api/actions` 默认只生成 dry-run 计划，所有动作都需要 `confirmed: true`。

## API

事件接口支持 `GET/POST /api/incidents`，单事件详情支持 `GET/PUT /api/incidents/{id}`。`PUT` 可更新标题、主机、等级、状态、描述和进度。

资产接口支持 `GET/POST /api/assets` 和 `PUT /api/assets/{id}`。

处置剧本接口为 `GET /api/playbooks`，`POST /api/playbooks/run` 只生成带审计的待确认步骤计划。

AI 接口包括 `GET /api/ai/status`、`POST /api/analyze` 和 `POST /api/ai/chat`。没有模型服务时自动使用本地规则引擎。

动作接口为 `POST /api/actions`。隔离、终止进程、关闭事件等动作必须显式传入 `confirmed: true`，否则返回 `409 confirmation_required`。默认使用 `dry_run: true`。

证据接口包括 `GET /api/evidence`、`GET /api/evidence/{id}` 和 `POST /api/evidence/register`。证据注册记录路径、大小、来源和 SHA-256。`GET /api/evidence/{id}` 只返回受限大小的文本内容。

指标接口为 `GET /api/metrics`。审计接口为 `GET /api/audit?limit=100`。
