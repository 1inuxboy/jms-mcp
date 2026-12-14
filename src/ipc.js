// 本机 IPC：MCP 进程（每个 AI 会话一个）↔ 常驻 broker（全机一个，持有 SSH 连接）。
// 通道仅限当前用户：macOS 用 0700 目录下的 unix socket，Windows 用带用户名的命名管道；
// 另外每个请求都要带 broker 启动时生成、只写在用户目录里的随机令牌。
import { createHash, randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { StringDecoder } from 'node:string_decoder';
import { chmodSync, closeSync, mkdirSync, openSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { homedir, userInfo } from 'node:os';
import { connect } from 'node:net';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { authIdentityOf, configPath as defaultConfigPath, loadConfigSnapshot } from './config.js';

const SRC_DIR = dirname(fileURLToPath(import.meta.url));
const CLI_PATH = join(SRC_DIR, 'cli.js');

export function runtimeDir(env = process.env) {
  return env.JMS_MCP_RUNTIME_DIR || join(homedir(), '.jms-mcp');
}

export function ensureRuntimeDir(dir = runtimeDir()) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (process.platform !== 'win32') chmodSync(dir, 0o700);
  return dir;
}

export function endpoint(dir = runtimeDir(), platform = process.platform) {
  if (platform === 'win32') {
    const tag = createHash('sha256').update(dir.toLowerCase()).digest('hex').slice(0, 8);
    return `\\\\.\\pipe\\jms-mcp-${userInfo().username}-${tag}`;
  }
  const sock = join(dir, 'broker.sock');
  if (Buffer.byteLength(sock) <= 100) return sock;
  // unix socket 路径上限约 104 字节：过长时改放 /tmp 下仅本人可访问的子目录
  const tag = createHash('sha256').update(dir).digest('hex').slice(0, 12);
  const short = `/tmp/jms-mcp-${process.getuid?.() ?? userInfo().username}`;
  mkdirSync(short, { recursive: true, mode: 0o700 });
  chmodSync(short, 0o700);
  return join(short, `${tag}.sock`);
}

export const tokenPath = (dir = runtimeDir()) => join(dir, 'broker.token');
export const logPath = (dir = runtimeDir()) => join(dir, 'broker.log');

export function newToken() {
  return randomBytes(32).toString('hex');
}

export function writeToken(token, dir = runtimeDir()) {
  writeFileSync(tokenPath(dir), token, { mode: 0o600 });
}

function readToken(dir) {
  try { return readFileSync(tokenPath(dir), 'utf8').trim(); } catch { return ''; }
}

/**
 * 代码与配置的指纹：MCP 进程发现 broker 指纹不同（升级了代码或改了配置）时，
 * 若 broker 上没有活动连接就让它退出并换新的。
 */
export function buildId(configPath, configSource) {
  const h = createHash('sha256');
  for (const f of readdirSync(SRC_DIR).filter((n) => n.endsWith('.js')).sort()) h.update(f).update(readFileSync(join(SRC_DIR, f)));
  try { h.update(configSource ?? readFileSync(configPath)); } catch { h.update('no-config'); }
  return h.digest('hex').slice(0, 16);
}

/** 逐行 JSON 解析器 */
export function lineReader(onMessage) {
  let buf = '';
  const decoder = new StringDecoder('utf8'); // 多字节字符可能被切在两个数据块之间，必须流式解码
  return (chunk) => {
    buf += typeof chunk === 'string' ? chunk : decoder.write(chunk);
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      if (line.trim()) onMessage(line);
    }
  };
}

export const UNCERTAIN_EXEC_MSG = '命令可能已下发，执行结果未知，请先核实再重试（切勿盲目重试非幂等操作）';

export function formatUncertainExecMessage(baseMsg) {
  const base = String(baseMsg || '远程命令执行异常');
  if (base.includes(UNCERTAIN_EXEC_MSG)) return base;
  return `${base}（${UNCERTAIN_EXEC_MSG}）`;
}

/** 发一个请求，等一个响应。连接失败时 error.code 为 ENOENT/ECONNREFUSED 等。 */
export function request(op, args = {}, { dir = runtimeDir(), timeoutMs = 30_000, deadlineAt, expectedBuildId, options, now = Date.now } = {}) {
  return new Promise((resolve, reject) => {
    const isExec = op === 'exec';
    const effectiveDeadlineAt = Number.isFinite(deadlineAt) ? deadlineAt : now() + timeoutMs;
    const waitMs = Number.isFinite(deadlineAt) ? Math.max(1, Math.min(timeoutMs, deadlineAt - now())) : timeoutMs;
    const ipcSlackMs = isExec ? Math.min(200, Math.max(25, Math.round(waitMs * 0.4))) : 0;
    const sock = connect(endpoint(dir));
    let settled = false;
    let requestSent = false;
    let sawDispatched = false;
    const isUncertainNow = () => isExec && (requestSent || sawDispatched);
    const done = (fn, v) => { if (!settled) { settled = true; clearTimeout(timer); sock.destroy(); fn(v); } };
    const timer = setTimeout(() => {
      const base = `broker 响应超时（${Math.round(waitMs / 1000)}s）`;
      const uncertain = isUncertainNow();
      const msg = uncertain ? `${base}：${UNCERTAIN_EXEC_MSG}` : base;
      done(reject, Object.assign(new Error(msg), {
        code: 'ETIMEDOUT',
        ...(isExec ? { dispatched: uncertain } : { dispatched: false }),
        ...(uncertain ? { uncertain: true } : {}),
      }));
    }, waitMs + ipcSlackMs);
    sock.on('error', (e) => {
      if (isUncertainNow()) {
        return done(reject, Object.assign(
          new Error(`broker 连接异常（${e.message || e.code || 'unknown'}）：${UNCERTAIN_EXEC_MSG}`),
          { code: e.code || 'EBROKER', cause: e, dispatched: true, uncertain: true },
        ));
      }
      return done(reject, isExec ? Object.assign(e, { dispatched: false }) : e);
    });
    sock.on('close', () => {
      const uncertain = isUncertainNow();
      const msg = uncertain ? `broker 意外断开：${UNCERTAIN_EXEC_MSG}` : 'broker 意外断开';
      done(reject, Object.assign(new Error(msg), {
        code: 'EBROKERCLOSED',
        dispatched: uncertain,
        ...(uncertain ? { uncertain: true } : {}),
      }));
    });
    sock.on('data', lineReader((line) => {
      let msg;
      try { msg = JSON.parse(line); } catch {
        const uncertain = isUncertainNow();
        const errMsg = uncertain ? `broker 返回了无法解析的数据：${UNCERTAIN_EXEC_MSG}` : 'broker 返回了无法解析的数据';
        return done(reject, Object.assign(new Error(errMsg), {
          code: 'EBROKER',
          ...(isExec ? { dispatched: uncertain } : {}),
          ...(uncertain ? { uncertain: true } : {}),
        }));
      }
      if (msg?.event === 'dispatched') {
        sawDispatched = true;
        return;
      }
      if (msg.ok) done(resolve, msg.result);
      else {
        const confirmedNotDispatched = isExec && msg.dispatched === false && !sawDispatched;
        const uncertain = isExec ? !confirmedNotDispatched : Boolean(msg.dispatched || sawDispatched);
        const errMsg = uncertain ? formatUncertainExecMessage(msg.error) : msg.error;
        done(reject, Object.assign(new Error(errMsg), {
          code: msg.code || 'EBROKER',
          dispatched: isExec ? !confirmedNotDispatched : Boolean(msg.dispatched || sawDispatched),
          ...(uncertain ? { uncertain: true } : {}),
        }));
      }
    }));
    sock.on('connect', () => {
      const payload = JSON.stringify({
        token: readToken(dir),
        op,
        args,
        expectedBuildId,
        deadlineAt: effectiveDeadlineAt,
        ...(options ? { options } : {}),
      }) + '\n';
      requestSent = true;
      sock.write(payload);
    });
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const isDown = (e) => ['ENOENT', 'ECONNREFUSED', 'EBROKERCLOSED'].includes(e.code);

export function spawnBroker(dir, env, { spawnImpl = spawn } = {}) {
  const log = openSync(logPath(dir), 'a', 0o600);
  try {
    const child = spawnImpl(process.execPath, [CLI_PATH, 'broker'], {
      detached: true,
      stdio: ['ignore', log, log],
      windowsHide: true,
      env,
    });
    child.unref();
  } finally {
    closeSync(log);
  }
}

/**
 * 确保 broker 在跑且与当前代码/配置一致；返回 broker 的 hello 信息。
 * broker 指纹不一致且无活动连接时会被替换；
 * 若开启了 persistSession 且 JumpServer 入口与用户未变，无在途请求时也会保留持久化登录态并平滑换新；
 * 其余有活动连接的情况继续用旧的（hello.stale=true）。
 */
export async function ensureBroker({ dir = runtimeDir(), configPath = defaultConfigPath(), env = process.env, startTimeoutMs = 10_000, start = spawnBroker } = {}) {
  ensureRuntimeDir(dir);
  const { config, source } = loadConfigSnapshot(configPath);
  const want = buildId(configPath, source);
  const identity = authIdentityOf(config);
  const verifySnapshot = () => {
    if (want !== buildId(configPath)) {
      throw Object.assign(new Error('等待 broker 期间代码或配置已变化，请重新调用'), { code: 'ESTALE' });
    }
  };
  let spawned = false;
  let replacing = false;
  const deadline = Date.now() + startTimeoutMs;
  for (;;) {
    if (Date.now() > deadline) throw new Error(`无法启动或替换 jms broker，详见 ${logPath(dir)}`);
    try {
      const hello = await request('hello', {}, { dir, timeoutMs: 3_000 });
      verifySnapshot();
      if (hello.buildId === want) return hello;
      if (replacing && hello.authIdentity !== identity) return { ...hello, stale: true };
      const active = hello.activeSessions > 0;
      if (active && !(config.auth.persistSession && hello.canResumeSession && hello.authIdentity === identity)) {
        return { ...hello, stale: true };
      }
      const guard = active ? { ifNotBusy: true } : { ifIdle: true };
      try {
        await request('shutdown', { ...guard, preserveSession: true }, { dir, timeoutMs: 3_000, expectedBuildId: hello.buildId });
      } catch (e) {
        if (e.code === 'EBUSY') return { ...hello, stale: true };
        if (!isDown(e) && e.code !== 'ESTALE') throw e;
      }
      replacing = true;
      spawned = false;
      await sleep(300);
      continue;
    } catch (e) {
      // EAUTH：broker 刚启动、令牌尚未落盘，稍等重试即可
      if (e.code === 'EAUTH') { await sleep(200); continue; }
      if (!isDown(e) && e.code !== 'ETIMEDOUT') throw e;
    }
    if (!spawned) {
      verifySnapshot();
      await start(dir, { ...env, JMS_MCP_RUNTIME_DIR: dir, JMS_MCP_CONFIG: configPath });
      spawned = true;
    }
    await sleep(200);
  }
}
