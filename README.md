# Dia2API

把 Dia 浏览器的私有 AI 协议复刻成本机 Anthropic 兼容 API。服务只监听 `127.0.0.1`，所有账号凭据与会话密钥只保存在本地 `.state/`，不会上传到任何地方。

> 这是一个协议逆向与学习性质的个人项目，与 Dia / Atlassian 无任何官方关联。请遵守对应服务条款，自行承担使用风险。

[![首发于 LINUX DO](https://img.shields.io/badge/首发于-LINUX%20DO-blue?style=flat-square)](https://linux.do)

## 功能

- **Anthropic Messages 兼容**：`POST /v1/messages`，支持流式与非流式，`model` 必填。
- **模型发现与检测**：`GET /v1/models`、`GET /v1/models/check`，逐个测试可用模型并解密失败原因。
- **账号管理**：网页添加 / 刷新 / 测试 / 移除账号，失败自动换号，429 限流自动禁用并可手动恢复。
- **工具调用桥接**：Dia 只认白名单内的工具名，其余工具通过系统提示中的 `<client_tools>` 清单桥接成 `tool_use` 返回，兼容 MCP 工具。
- **上下文摘要**：调用 `/aiproxy`（supertabs）生成标题与摘要标签。
- **本地管理页**：账号 / 设置 / 对话 / 日志四栏，支持移动端。
- **自动注册（可选）**：基于 ScriptCat 用户脚本，需自行配置邮箱与收件 API，见 [registrar/README.md](registrar/README.md)。

## 安装与运行

需要 Python 3.10+。

```bash
pip install -r src/requirements.txt
python -m src          # 或 python src/main.py --port 3000
```

服务启动在 `http://127.0.0.1:28190`，手动在浏览器打开。

```bash
python -m src --help   # 查看全部参数
```

## 代理

默认跟随系统代理设置（Windows Internet Settings）。网页「代理」卡片可切换固定地址或直连，支持一键同步系统代理，保存后立即生效。使用代理时不校验证书链（本地代理会重签 TLS），直连时正常校验。

## 协议要点

- 聊天端点：`POST https://ai-service.diabrowser.engineering/claude/messages`，Anthropic 原生负载。
- 密钥交换：`POST /key-exchange`，P-256 ECDH，会话密钥为 `SHA256(shared secret)`。
- 请求体加密：`nonce(12) || ChaCha20-Poly1305(plaintext, sessionKey, nonce, AAD)`，nonce 前缀；`x-server-data-encrypted` 为 KMS blob，原样透传。
- `/aiproxy` 是后台辅助任务端点，不是聊天端点。

## 本地 API

- `GET /` 管理页；`GET /health` 状态
- 账号：`POST /auth/method`、`/auth/complete`、`/auth/remove`、`/auth/refresh`、`/auth/restore`、`/auth/test`、`/auth/logout`；`GET /auth/accounts`、`/auth/status`
- `POST /v1/messages` — Anthropic Messages 兼容
- `GET /v1/models` — 模型发现
- `GET /v1/models/check[?model=ID]` — 模型检测
- `POST /v1/messages/count_tokens` — token 计数
- `POST /v1/context-labels` — 上下文摘要

## 工具调用

- 白名单内工具（`config.DIA_ALLOWED_TOOLS`）走原生 `tools`，`tool_use` 原样回传。
- 其余工具由 `toolbridge` 写进系统提示的 `<client_tools>` 清单，模型回 `<client_tool_call>...</client_tool_call>` 文本，再解析回 Anthropic `tool_use` 块。
- MCP：`mcp__dia-tools__*` 走白名单；客户端自己的 `mcp__<server>__<tool>` 走桥接。

网页「工具桥接」可关闭；关闭后白名单外工具直接丢弃。

## 测试

```bash
python -m pytest src/tests -q
```

## 免责声明

本项目仅供协议学习与个人本地使用。使用者需自行确保遵守 Dia / Atlassian 的服务条款及相关法律法规。作者不对任何滥用、账号封禁或数据丢失负责。

## 友情链接

- [LINUX DO](https://linux.do) — 本项目首发社区，感谢佬友们的反馈与支持

## License

[MIT](LICENSE)
