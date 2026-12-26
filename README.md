# jms-mcp

让 AI（Claude Code、Codex）经 **JumpServer** 在已纳管的服务器上执行命令的 MCP 服务。

- **默认使用 `keychain-totp` 登录，适配桌面与手机端**。密码托管在本机系统凭据库后，日常重登只需输入 6 位动态码：支持 MCP 原生表单（Elicitation）的客户端直接弹出填空卡片，其余客户端（手机端 / Antigravity / Codex）自动退回聊天回复 `jms_verify_otp`；也可设 `auth.otpChannel: "prompt"` 保持纯桌面弹窗。broker 成功保存令牌后，同一入口和用户可在原有效期内重启或增删资产而免于重新登录。
- **密码与种子永不进聊天**。JumpServer 登录密码只在本机弹窗或 `auth save` 录入并加密存放在当前系统用户的凭据库中；聊天或原生表单仅用于 30 秒过期的 6 位一次性动态码。
- **每条命令都经过 JumpServer**，各自是一次独立的 KoKo 会话，进入审计。

```mermaid
sequenceDiagram
  participant AI as AI 会话
  participant M as jms-mcp
  participant B as broker（本机常驻）
  participant U as 本机弹窗
  participant J as JumpServer API
  participant K as KoKo :2222
  participant H as 目标服务器
  AI->>M: jms_exec(asset, command)
  M->>B: 本机 IPC
  B->>U: 没有登录态时输入动态码，首次还需输入密码
  U-->>B: 人输入（不经 AI）
  B->>J: 登录，得到登录态（最长 24 小时）
  loop 每条命令
    B->>J: 申请一次性连接令牌（不再要 MFA）
    B->>K: 用令牌连接并执行
    K->>H: 代理执行并审计
    H-->>AI: stdout / stderr / 退出码
  end
```

## 文档目录

| 你要做什么 | 看哪篇 |
|---|---|
| 自己装好并换成自己的 JumpServer 用户 | [01-快速上手](docs/01-quickstart.md) |
| 让 AI 知道怎么用这个工具、该遵守什么规矩 | [02-AI 对接指南](docs/02-ai-integration.md) |
| 了解进程模型、有效期、安全边界 | [03-架构与安全](docs/03-architecture.md) |
| 弹窗没出现、登录失败、命令超时等问题 | [04-排障](docs/04-troubleshooting.md) |

## 目录结构

```
jms-mcp/
├── README.md            本文件（索引）
├── docs/                使用文档
├── config.example.json  配置模板（复制到 ~/.jms-mcp/config.json 后修改）
├── src/                 源码（cli / auth-login / index / broker / ipc / session / secret-store / jumpserver / service / config / prompt）
├── test/                单元与 broker 测试
└── package.json
```

## 使用前提

| 条件 | 说明 |
|---|---|
| Node.js ≥ 20 | `node -v` 检查 |
| macOS | 使用系统 Keychain。新增凭据库路径已通过模拟测试，仍待真机验证 |
| Windows | 需要 Git for Windows 提供的 `pinentry-w32`。桌面弹窗与 broker 常驻行为仍待端到端验证 |
| Linux 与 SSH 远程会话 | 不支持，没有桌面弹窗，会直接报错而不是卡住 |
| 网络 | 本机能访问自己的 JumpServer HTTPS 入口和 KoKo SSH 端口 |
| JumpServer 账号 | 已绑定 MFA（动态码方式），目标资产与账号已授权给你。**不再需要 SSH 私钥** |

## 常用命令

可用 [`auth login --otp 012345`](docs/01-quickstart.md#直接传入动态码) 直接传入当次六位数字（示例为虚构值），命令历史、进程参数和系统审计可能暴露动态码。也可用 `auth login --otp-stdin` 从管道一次提交六位动态码，不回显、不重试。见[Git Bash 与 PowerShell 一行示例及安全前提](docs/01-quickstart.md#管道登录)。

安装后可通过 `node src/cli.js`（或通过 `package.json` 的 `bin` 注册的 `jms-mcp` 命令）管理认证与后台 broker：

```bash
node src/cli.js auth save             # 弹窗保存 JumpServer 登录密码到本机系统凭据库（之后仅需输 TOTP）
node src/cli.js auth login [--force]  # 纯命令行交互输入 6 位 MFA 动态码登录并持久化（不触发弹窗；交互终端明文回显数字，重定向输出零回显；已有有效登录态时直接跳过，--force 强制重登）
node src/cli.js auth status           # 查看认证模式与系统凭据库状态（不输出任何机密）
node src/cli.js auth clear            # 清除系统凭据库中的保存密码与登录态，并注销当前 broker
node src/cli.js status                # 查看 broker 与登录态剩余有效期
node src/cli.js stop                  # 结束登录态（含持久化令牌）并停止 broker
```

## 测试

```bash
npm ci
npm test
```

测试全部使用假的 API 和假的 KoKo 客户端，不会连接真实的 JumpServer。
