#!/usr/bin/env node
// 用法：
//   jms-mcp                      以 stdio 方式运行 MCP 服务（供 Claude Code / Codex 启动）
//   jms-mcp broker               运行常驻 broker（一般由 MCP 自动拉起，无需手动执行）
//   jms-mcp status               查看 broker 与当前已授权连接
//   jms-mcp stop                 断开全部连接并停止 broker（同时清除持久化登录态）
//   jms-mcp auth login [--force] [--otp <六位数字> | --otp-stdin] 纯命令行输入 6 位 MFA 动态码完成登录并持久化（不触发弹窗）
//   jms-mcp auth save            弹窗输入 JumpServer 登录密码并加密保存到本机系统凭据库（之后仅需输 TOTP）
//   jms-mcp auth status          查看认证模式与系统凭据库状态（不输出任何机密）
//   jms-mcp auth clear           清除系统凭据库中的保存密码与登录态，并注销当前 broker 登录态
const cmd = process.argv[2];
const sub = process.argv[3];
const rest = process.argv.slice(4);

const USAGE = [
  '用法:',
  '  jms-mcp                      以 stdio 方式运行 MCP 服务',
  '  jms-mcp broker               运行常驻 broker',
  '  jms-mcp status               查看 broker 与当前已授权连接',
  '  jms-mcp stop                 断开全部连接并停止 broker（同时清除持久化登录态）',
  '  jms-mcp auth login [--force] [--otp <六位数字> | --otp-stdin] 纯命令行输入 6 位 MFA 动态码登录并持久化（不触发弹窗）',
  '  jms-mcp auth save            弹窗保存 JumpServer 登录密码到系统凭据库',
  '  jms-mcp auth status          查看认证模式与系统凭据库状态',
  '  jms-mcp auth clear           清除系统凭据库中的保存密码与登录态，并注销 broker',
  '',
].join('\n');

const AUTH_LOGIN_USAGE = [
  '用法: jms-mcp auth login [--force] [--otp <六位数字> | --otp-stdin]',
  '',
  '选项:',
  '  --otp <码>    直接提交 6 位 ASCII 数字，保留前导零，不回显、不重试',
  '                注意：命令历史、进程参数和系统审计可能暴露动态码。',
  '  --otp-stdin   仅从管道读取一行 6 位数字（保留前导零），不回显、不弹窗、不重试',
  '                两种方式均使用已保存密码，有效会话跳过认证。',
  '  --force, -f   忽略当前未过期的登录态，强制重新发起 MFA 动态码验证',
  '  --help, -h    显示本帮助信息',
  '',
].join('\n');

async function runAuth(action, args = []) {
  if (action === '--help' || action === '-h' || action === 'help') {
    process.stdout.write(USAGE);
    return;
  }
  let force = false;
  let otpStdin = false;
  let otp;
  if (action === 'login') {
    let help = false;
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      if (arg === '--force' || arg === '-f') {
        if (force) throw new Error('--force 不可重复');
        force = true;
      } else if (arg === '--otp' || arg === '--otp-stdin') {
        if (otpStdin || otp !== undefined) throw new Error('--otp 与 --otp-stdin 不可重复或同时使用');
        if (arg === '--otp-stdin') otpStdin = true;
        else {
          otp = args[++i];
          if (!/^[0-9]{6}$/.test(otp)) throw new Error('--otp 需要 6 位 ASCII 数字');
        }
      } else if (arg === '--help' || arg === '-h') {
        help = true;
      } else {
        throw new Error('未知选项，请执行 auth login --help 查看用法');
      }
    }
    if (help) {
      process.stdout.write(AUTH_LOGIN_USAGE);
      return;
    }
  } else if (!['save', 'status', 'clear'].includes(action)) {
    throw new Error(`未知 auth 子命令 ${action ?? '(空)'}，可用: login、save、status、clear`);
  }
  const { authIdentityOf, loadConfig } = await import('./config.js');
  const { clearStoredCredentials, createSecretStore, readValidPersistedSession } = await import('./secret-store.js');
  const config = loadConfig();
  const store = createSecretStore();
  const pwKey = { baseUrl: config.jumpserver.baseUrl, user: config.user, kind: 'password' };
  const sessKey = { baseUrl: config.jumpserver.baseUrl, user: config.user, kind: 'session' };
  const attemptKey = { ...pwKey, kind: 'password-attempt' };

  if (action === 'save') {
    if (!store.available) throw new Error('当前平台不支持系统凭据库，无法保存密码');
    const { askPassword, composeDescription } = await import('./prompt.js');
    const host = new URL(config.jumpserver.baseUrl).host;
    const headline = '保存 JumpServer 登录密码到系统凭据库';
    const detail = [
      `用户：${config.user}（${host}）`,
      `凭据库：${store.backend}（仅当前系统用户可读，不写入 config.json 和日志，也不会交给 AI）`,
      '保存后，登录态过期时仅需输入 6 位 MFA 动态码；随时可用 jms-mcp auth clear 清除。',
    ].join('\n');
    const password = await askPassword({
      title: `JumpServer 凭据管理 - ${config.user}`,
      headline,
      detail,
      description: composeDescription({ headline, detail, error: null }),
      okLabel: '保存',
      timeoutSec: 300,
      pinentryPath: config.pinentryPath,
    });
    if (!password) {
      process.stdout.write('已取消，未保存密码\n');
      return;
    }
    await store.set(pwKey, password);
    await store.del(attemptKey);
    process.stdout.write(`已将 ${config.user}（${host}）的登录密码加密保存到 ${store.backend}\n`);
    return;
  }

  if (action === 'status') {
    const savedPassword = store.available ? await store.has(pwKey) : false;
    const savedPasswordBlocked = savedPassword && await store.has(attemptKey);
    let savedSession = null;
    if (store.available) {
      const valid = await readValidPersistedSession(store, sessKey, { readOnly: true });
      if (valid?.parsed) {
        const rem = Math.max(0, Math.round((valid.parsed.expiresAt - Date.now()) / 60_000));
        savedSession = {
          expiresAt: new Date(valid.parsed.expiresAt).toISOString(),
          remainingMinutes: rem,
          expired: Date.now() >= valid.parsed.expiresAt,
        };
      }
    }
    process.stdout.write(JSON.stringify({
      user: config.user,
      baseUrl: config.jumpserver.baseUrl,
      auth: config.auth,
      secretStore: { backend: store.backend, available: store.available },
      savedPassword,
      savedPasswordBlocked,
      savedSession,
    }, null, 2) + '\n');
    return;
  }

  if (action === 'clear') {
    const { request } = await import('./ipc.js');
    let hello;
    try {
      hello = await request('hello');
    } catch (e) {
      if (!['ENOENT', 'ECONNREFUSED'].includes(e.code)) throw e;
    }
    if (hello && !hello.authIdentity) throw new Error('旧版 broker 无法确认当前用户。请先执行 jms-mcp stop，再清除凭据。');
    let brokerLoggedOut = false;
    let result;
    const authIdentity = authIdentityOf(config);
    if (hello?.authIdentity === authIdentity) {
      result = await request('logout', { clearPassword: true, authIdentity }, { expectedBuildId: hello.buildId });
      brokerLoggedOut = true;
    }
    // 旧版 broker 只返回 closed。它注销后仍需清除本身份的凭据。
    if (typeof result?.deletedPassword !== 'boolean') result = await clearStoredCredentials(store, pwKey);
    const { deletedPassword, deletedSession } = result;
    process.stdout.write(JSON.stringify({ deletedPassword, deletedSession, brokerLoggedOut }, null, 2) + '\n');
    return;
  }

  if (action === 'login') {
    const { authLogin } = await import('./auth-login.js');
    const result = await authLogin({ config, secretStore: store, force, otpStdin, otp });
    if ((otpStdin || otp !== undefined) && result.status === 'cancelled') process.exitCode = 1;
    return;
  }
}

async function run() {
  if (!cmd) {
    const { main } = await import('./index.js');
    return main();
  }
  if (cmd === '--help' || cmd === '-h' || cmd === 'help') {
    process.stdout.write(USAGE);
    return;
  }
  if (cmd === 'broker') {
    const { runBroker } = await import('./broker.js');
    return runBroker();
  }
  if (cmd === 'status' || cmd === 'stop') {
    const { request } = await import('./ipc.js');
    try {
      const r = await request(cmd === 'status' ? 'list' : 'shutdown');
      process.stdout.write(JSON.stringify(r, null, 2) + '\n');
    } catch (e) {
      if (['ENOENT', 'ECONNREFUSED'].includes(e.code)) {
        if (cmd === 'stop') {
          try {
            const { loadConfig } = await import('./config.js');
            const { createSecretStore, revokePersistedSession } = await import('./secret-store.js');
            const cfg = loadConfig();
            const store = createSecretStore();
            if (store.available) {
              await revokePersistedSession(store, { baseUrl: cfg.jumpserver.baseUrl, user: cfg.user });
            }
          } catch (err) {
            if (err.cause?.code !== 'ENOENT') throw err;
          }
        }
        process.stdout.write('broker 未运行\n');
      } else {
        throw e;
      }
    }
    return;
  }
  if (cmd === 'auth') {
    return runAuth(sub, rest);
  }
  throw new Error(`未知子命令 ${cmd}，可用: broker、status、stop、auth (login|save|status|clear)`);
}

run().catch((e) => {
  process.stderr.write(`[jms-mcp] ${e.message}\n`);
  if (cmd === 'auth' && sub === 'login') process.exitCode = 1;
  else process.exit(1);
});
