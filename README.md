# LocalRA

LocalRA 是面向内网失陷场景的智能应急响应平台。平台负责登录鉴权、任务编排、证据归档和 AI 研判；受控子端部署在目标主机上，只执行白名单只读取证。隔离主机、终止进程、禁用账号等遏制动作必须由操作员连续确认两次。

平台禁止删除、覆盖或移动客户文件，也禁止任意命令执行。

完整操作说明见 [USAGE.md](USAGE.md)。

## 运行

需要 Python 3，无第三方运行时依赖。

```bash
python server.py
```

默认监听 `127.0.0.1:4175`。首次启动会创建操作员账号 `operator`，初始密码写入数据目录下的 `operator.password`。

控制台登录后可配置本地规则引擎或兼容模型接口。API Key 只保存在本地密钥文件中，接口不会返回明文。

## 部署

将平台文件放到目标目录后，按环境设置：

- `LOCALRA_HOST`：监听地址
- `LOCALRA_PORT`：监听端口，默认 `4175`
- `LOCALRA_DATA_DIR`：数据目录

子端通过 `LOCALRA_PLATFORM`、`LOCALRA_AGENT_ID`、`LOCALRA_AGENT_SECRET` 连接平台。接入步骤见 `DEPLOY_AGENTS.md`。

从 Windows 部署到 Linux 主机时，可使用：

```powershell
.\vm_deploy.ps1 -VmHost <平台地址> -VmUser root
```

## 测试

```bash
python -m unittest tests.test_api_regression
```

## 安全说明

- 不要把 `operator.password`、`agent.secret`、`ai_secret`、`agent.env` 或数据库文件提交到仓库。
- 子端只执行策略允许的只读采集和已审批遏制动作。
- 文档中的地址、令牌和密钥均应使用占位符。
