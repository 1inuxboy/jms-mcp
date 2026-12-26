# 01 快速上手

目标：在自己的电脑上装好 jms-mcp，用**自己的 JumpServer 用户**登录，并接入 Claude Code 或 Codex。

## 1. 先确认 JumpServer 侧已就绪

这几项在 JumpServer 里完成，jms-mcp 无法代办：

| 项 | 怎么确认 |
|---|---|
| 账号已绑定 MFA | 登录 JumpServer 网页，个人信息里能看到 MFA 已启用，方式是动态码（OTP） |
| 资产与账号已授权给你 | 「我的资产」里能看到目标服务器，且列出了要用的账号 |
| 网络可达 | `nc -vz jumpserver.example.com 443` 与 `nc -vz jumpserver.example.com 2222` 都能连通 |

**不需要 SSH 私钥，也不需要绑定公钥**：连接靠登录后申请的一次性令牌。

示例域名 `jumpserver.example.com` 仅用于说明。请使用管理员提供的实际地址和端口。

## 2. 安装

```bash
cd /path/to/jms-mcp
npm ci
mkdir -p ~/.jms-mcp
cp -n config.example.json ~/.jms-mcp/config.json   # -n：已有配置时不覆盖
```

## 3. 改成自己的配置

编辑 `~/.jms-mcp/config.json`，**换用户就改这几项**：

| 字段 | 填什么 |
|---|---|
| `user` | 你自己的 JumpServer 用户名 |
| `assets.<名>` | 资产名，必须和 JumpServer 里的资产名一致，工具会按名称在你的授权列表里查找 |
| `assets.<名>.accounts` | 只写**已授权给你**的账号 |
| `assets.<名>.defaultAccount` | 默认账号，必须是**非特权**账号 |
| `assets.<名>.privilegedAccounts` | 特权账号（如 `admin`），AI 默认不会用，要显式指定 |
| `assets.<名>.expectHostname` | 填服务器真实主机名，每个账号首次使用前会核对，防止资产配错 |

把下表中的 KoKo 地址、端口和主机指纹设为本次部署的值。

| 字段 | 示例或默认值 | 说明 |
|---|---|---|
| `koko.host` / `koko.port` | `jumpserver.example.com` / `2222` | 填写管理员提供的 KoKo 主机名和 SSH 端口 |
| `koko.hostKeySha256` | 必填 | 通过受信渠道向管理员核实 KoKo 的 SSH 主机公钥 SHA256 指纹，再替换示例占位符。指纹不一致时会拒绝连接 |
| `ttlHours` | 24 | 登录态的本地上限，最大 24。实际有效期取它和 JumpServer 返回的过期时间中较早的 |
| `auth.mode` | `"keychain-totp"` | `keychain-totp` 将密码托管在本机凭据库，日常重登需输入 TOTP。`interactive` 每次登录都手输密码 |
| `auth.persistSession` | 随 `mode`（`keychain-totp` 默认 `true`，`interactive` 默认 `false`） | broker 是否加密保存登录态。保存成功后，同一用户和入口可在原有效期内重启或增删资产而免于重新登录 |
| `auth.otpChannel` | 随 `mode`（`keychain-totp` 默认 `"auto"`，`interactive` 默认 `"prompt"`） | 动态码输入通道：`auto`（客户端支持 MCP Elicitation 时弹出原生填空卡片，不支持或自动拒绝时退回聊天回复 `jms_verify_otp`，适配手机端 / Codex / Antigravity）、`chat`（始终走聊天两阶段验证，无密码时速败不弹桌面窗）、`prompt`（仅电脑桌面弹窗） |
| `jumpserver.baseUrl` | `https://<koko.host>` | JumpServer 网页地址，API 走这里；只有地址不同时才写 |
| `assets.<名>.id` | 省略 | 资产 UUID。省略时按名称查；写了会直接使用，主机名核对能发现写错 |
| `assets.<名>.remoteTimeout` | `true` | 目标不是 Linux，或没有 `timeout`、`bash` 时才关 |

配置里**不能放**密码、动态码、令牌。旧版配置里的 `keyPath`、`keepaliveSec` 已不再使用，留着不影响。

### 添加资产

在 `assets` 下再加一项，只需要账号信息：

```json
"my-server": {
  "accounts": ["ops"],
  "defaultAccount": "ops",
  "expectHostname": "my-server",
  "description": "说明"
}
```

## 4. 接入客户端

路径写成你本机上的绝对路径。

**Claude Code**，在 `~/.claude.json` 的顶层 `mcpServers` 里加：

```json
"jms": {
  "type": "stdio",
  "command": "node",
  "args": ["/绝对路径/jms-mcp/src/cli.js"]
}
```

**Codex**，在 `~/.codex/config.toml` 里加：

```toml
[mcp_servers.jms]
command = "node"
args = ["/绝对路径/jms-mcp/src/cli.js"]
startup_timeout_sec = 20.0
tool_timeout_sec = 1500
```

**Codex 必须设置 `tool_timeout_sec`**：它默认只给每次工具调用 60 秒，而首次执行要等你在弹窗里输入密码和动态码，最长可能等好几分钟，超过 60 秒会被 Codex 直接取消。`1500`（25 分钟）刚好覆盖密码和动态码各输错重输 3 次的最长等待。Claude Code 的 MCP 工具超时默认很长，一般不用改。

改完**重启客户端**，MCP 才会加载。Windows 可使用正斜杠，例如 `C:/projects/jms-mcp/src/cli.js`。

## 5. 验证

1. 让 AI 调用 `jms_list` 查看配置的资产和账号。`activeSessions` 为空表示尚需登录，有有效登录态时可直接执行命令。
2. 让 AI 在某个资产上执行一条只读命令，例如 `hostname`：
   - 默认模式下，首次登录依次输入密码和动态码。如果已经托管了可用密码，只需输入动态码。
   - 输入前核对窗口中的用户名、资产、账号和有效期。密码窗口会说明登录成功后是否将密码保存到本机凭据库。
   - 密码或动态码输错时，窗口里会直接用「⚠️」提示原因和剩余次数，可以当场重输；剩余次数不多时会停下并弹出提示框，不会替你继续试，避免账号被锁。
   - 密码支持引号、反斜杠、中文和空格。动态码应为验证器显示的 6 至 8 位数字。macOS 会在登录成功后通知有效期。
3. 返回的 `stdout` 是目标主机名，`sessionExpiresAt` 约在 24 小时之后，说明登录成功。
4. 再换一个资产或账号执行命令，**不应再弹窗**。

## 直接传入动态码

Git Bash 和 PowerShell 均可使用以下命令。`012345` 是虚构示例，使用时替换为自己的当次六位数字，保留前导零。预览版把 `jms-mcp` 换成 `jms-mcp-preview`。

```text
jms-mcp auth login --otp 012345
```

**命令历史、进程参数和系统审计可能暴露动态码。** 仅在接受该风险时使用。下方的凭据库和会话前提同样适用。有效会话直接复用，追加 `--force` 可强制重登。仅尝试一次，不弹窗、不追问，不能与 `--otp-stdin` 混用。

## 管道登录

在仓库目录运行，使用与 MCP 相同的系统用户、配置及运行目录。冷登录需启用 `auth.mode="keychain-totp"` 和 `auth.persistSession=true`，并已通过 `node src/cli.js auth save` 保存密码。首次保存会弹窗，以下登录命令不调用弹窗或交互提示。

`$otp` 代表可信本地来源已提供的当次六位**字符串**，保留前导零。使用未导出的临时变量，关闭命令跟踪和录屏记录。不要把实际值写入命令历史、参数、环境变量、脚本、配置或聊天，使用后清除变量。无需提供验证器种子。

Git Bash

```bash
printf '%s\n' "$otp" | node src/cli.js auth login --otp-stdin
```

PowerShell

```powershell
$otp | node src/cli.js auth login --otp-stdin
```

已有有效 broker 或持久化会话时，CLI 不读 stdin、不提交动态码，但 shell 仍会运行管道左侧。追加 `--force` 可强制重登。需要登录时只取第一行，接受 LF、CRLF 或直接 EOF，等待输入最多 25 秒。空输入、格式错误、认证或保存失败均非零退出，不重试。成功后 MCP 可直接复用加密会话。实际用时包括进程启动、系统凭据库操作和必要的网络往返。

## 常用命令

```bash
node src/cli.js status                # 查看 broker、认证模式与登录态剩余有效期
node src/cli.js stop                  # 结束登录态（含持久化令牌）并停止 broker（收回授权）
node src/cli.js auth save             # 弹窗保存 JumpServer 登录密码到本机系统凭据库（之后仅需输 TOTP）
node src/cli.js auth login [--force]  # 纯命令行交互输入 6 位 MFA 动态码登录并持久化（不触发弹窗；交互终端明文回显数字，重定向输出零回显；已有有效登录态时直接跳过）
node src/cli.js auth status           # 查看认证模式与系统凭据库状态（不输出任何机密）
node src/cli.js auth clear            # 清除系统凭据库中的保存密码与登录态，并注销当前 broker
```

遇到问题看 [04-排障](04-troubleshooting.md)。

---

[← 返回目录](../README.md)
