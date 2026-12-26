// 常驻 broker：全机一个，持有经过 MFA 的 SSH 连接，供所有 AI 会话的 MCP 进程复用。
// 没有活动连接且空闲一段时间后自动退出；由 MCP 进程按需拉起。
import { timingSafeEqual } from 'node:crypto';
import { createServer, connect } from 'node:net';
import { rmSync } from 'node:fs';
import { authIdentityOf, configPath as defaultConfigPath, loadConfigSnapshot } from './config.js';
import { buildId, endpoint, ensureRuntimeDir, formatUncertainExecMessage, lineReader, newToken, runtimeDir, tokenPath, writeToken } from './ipc.js';
import { createSecretStore } from './secret-store.js';
import { JmsService } from './service.js';
import { SessionPool } from './session.js';

const IDLE_EXIT_MS = 10 * 60_000;

export const PUBLIC_ERROR_CODES = new Set([
  'unauthorized',
  'no_saved_password',
  'timeout',
  'aborted',
  'prompt_timeout',
  'password_failed',
  'mfa_failed',
  'mfa_unsupported',
  'network',
  'perm_account_invalid',
  'bad_response',
  'EAUTH',
  'ESTALE',
  'EBUSY',
  'ETIMEDOUT',
]);

export function publicErrorCode(err) {
  const raw = err?.code === 'ABORT_ERR' ? 'aborted' : err?.code;
  return typeof raw === 'string' && PUBLIC_ERROR_CODES.has(raw) ? raw : 'EBROKER';
}

function sameToken(a, b) {
  const x = Buffer.from(String(a ?? ''));
  const y = Buffer.from(String(b ?? ''));
  return x.length === y.length && x.length > 0 && timingSafeEqual(x, y);
}

/** unix socket 文件残留时判断是否还有 broker 在监听 */
function probe(path) {
  return new Promise((resolve) => {
    const s = connect(path);
    s.on('connect', () => { s.destroy(); resolve(true); });
    s.on('error', () => resolve(false));
  });
}

function listen(server, path) {
  return new Promise((resolve, reject) => {
    const onErr = (e) => { server.off('listening', onOk); reject(e); };
    const onOk = () => { server.off('error', onErr); resolve(); };
    server.once('error', onErr);
    server.once('listening', onOk);
    server.listen(path);
  });
}

/**
 * @param {{dir?: string, cfgPath?: string, service?: JmsService, idleExitMs?: number, exit?: (code: number) => void, log?: (m: string) => void}} [opts]
 */
export async function startBroker(opts = {}) {
  const dir = ensureRuntimeDir(opts.dir ?? runtimeDir());
  const cfgPath = opts.cfgPath ?? defaultConfigPath();
  const log = opts.log ?? ((m) => process.stderr.write(`${new Date().toISOString()} [broker] ${m}\n`));
  let service = opts.service;
  let configSource;
  if (!service) {
    const { config, source } = loadConfigSnapshot(cfgPath);
    configSource = source;
    const secretStore = opts.secretStore === undefined ? createSecretStore({ dir, log }) : opts.secretStore;
    service = new JmsService(config, new SessionPool(config, { log, secretStore }));
  }
  const id = buildId(cfgPath, configSource);
  await service.pool.init();
  const idleExitMs = opts.idleExitMs ?? IDLE_EXIT_MS;
  const exit = opts.exit ?? ((code) => process.exit(code));
  const authIdentity = authIdentityOf(service.config);
  const persistSession = Boolean(service.config.auth?.persistSession);
  const otpChannel = service.config.auth?.otpChannel ?? 'auto';
  const token = newToken();
  const path = endpoint(dir);
  let lastActivity = Date.now();
  let busy = 0;
  let stopping = false;

  const handle = async (msg, reqCtx = {}) => {
    const execFlag = msg?.op === 'exec' ? { dispatched: false } : {};
    if (!sameToken(msg.token, token)) return { ok: false, code: 'EAUTH', error: '令牌不匹配', ...execFlag };
    if (msg.expectedBuildId !== undefined && msg.expectedBuildId !== id) {
      return { ok: false, code: 'ESTALE', error: 'broker 配置或代码已变化，请重新调用', ...execFlag };
    }
    if (stopping) return { ok: false, code: 'EBUSY', error: 'broker 正在退出', ...execFlag };
    lastActivity = Date.now();
    switch (msg.op) {
      case 'hello':
        return {
          ok: true,
          result: {
            pid: process.pid,
            buildId: id,
            activeSessions: service.pool.sessions.size,
            sessionExpiresAt: service.pool.status()[0]?.expiresAt,
            authIdentity,
            persistSession,
            otpChannel,
            canResumeSession: service.pool.canResumeSession,
          },
        };
      case 'list':
        await service.pool.syncAuthStatus();
        if (!service.pool.hasValidSession()) await service.pool.restoreSession();
        return { ok: true, result: { ...service.list(), broker: { pid: process.pid, buildId: id } } };
      case 'exec':
        return {
          ok: true,
          result: await service.exec(msg.args ?? {}, {
            ...(msg.options ?? {}),
            signal: reqCtx.signal,
            deadlineAt: reqCtx.deadlineAt,
            onDispatched: reqCtx.onDispatched,
          }),
        };
      case 'verify_otp':
        return { ok: true, result: await service.verifyOtp(msg.args ?? {}) };
      case 'cancel_otp':
        return { ok: true, result: service.cancelOtp(msg.args ?? {}) };
      case 'logout': {
        if (msg.args?.authIdentity !== undefined && msg.args.authIdentity !== authIdentity) {
          return { ok: false, code: 'ESTALE', error: '当前配置与 broker 的 JumpServer 入口或用户不同，已保留此 broker 的登录态' };
        }
        return { ok: true, result: await service.logout(msg.args ?? {}) };
      }
      case 'shutdown': {
        if (msg.args?.ifIdle && (service.pool.sessions.size > 0 || service.pool.challenges.size > 0 || busy > 1)) {
          return { ok: false, code: 'EBUSY', error: '仍有活动连接，未退出' };
        }
        if (msg.args?.ifNotBusy && (busy > 1 || !service.pool.canResumeSession)) {
          return { ok: false, code: 'EBUSY', error: '仍有执行中的请求或当前登录态无法恢复，未退出' };
        }
        await prepareStop(msg.args?.preserveSession !== true);
        setImmediate(() => finishStop('收到 shutdown'));
        return { ok: true, result: { stopping: true } };
      }
      default:
        return { ok: false, error: `未知操作 ${msg.op}` };
    }
  };

  const server = createServer((sock) => {
    let disconnected = false;
    const markDisconnected = () => { disconnected = true; };
    sock.on('close', markDisconnected);
    sock.on('error', markDisconnected);
    sock.on('data', lineReader(async (line) => {
      busy++;
      const reqAc = new AbortController();
      const onSockClose = () => {
        if (!reqAc.signal.aborted) {
          reqAc.abort(Object.assign(new Error('客户端 IPC 连接已断开'), { code: 'aborted' }));
        }
      };
      if (disconnected || sock.destroyed) onSockClose();
      else {
        sock.once('close', onSockClose);
        sock.once('error', onSockClose);
      }

      let reply;
      let parsedOp = null;
      let brokerDispatched = false;
      try {
        const msg = JSON.parse(line);
        parsedOp = msg?.op ?? null;
        const deadlineAt = Number.isFinite(msg?.deadlineAt) ? msg.deadlineAt : undefined;
        const onDispatched = () => {
          brokerDispatched = true;
          if (!sock.destroyed && !disconnected) {
            try { sock.write(JSON.stringify({ event: 'dispatched' }) + '\n'); } catch { /* ignore */ }
          }
        };
        reply = await handle(msg, { signal: reqAc.signal, deadlineAt, onDispatched });
      } catch (e) {
        const isExec = parsedOp === 'exec';
        const isDispatched = Boolean(brokerDispatched || e?.dispatched === true || e?.uncertain === true);
        const rawErr = String(e?.message || 'broker 内部错误');
        reply = {
          ok: false,
          code: publicErrorCode(e),
          error: isExec && isDispatched ? formatUncertainExecMessage(rawErr) : rawErr,
          ...(isExec
            ? { dispatched: isDispatched, ...(isDispatched ? { uncertain: true } : {}) }
            : (isDispatched ? { dispatched: true, uncertain: true } : {})),
        };
      } finally {
        sock.off('close', onSockClose);
        sock.off('error', onSockClose);
        busy--;
        lastActivity = Date.now();
      }
      if (!sock.destroyed && !disconnected) {
        try { sock.write(JSON.stringify(reply) + '\n'); } catch { /* ignore */ }
      }
    }));
  });

  try {
    await listen(server, path);
  } catch (e) {
    if (e.code !== 'EADDRINUSE') throw e;
    if (process.platform === 'win32' || await probe(path)) {
      log('已有 broker 在运行，本进程退出');
      exit(0);
      return null;
    }
    rmSync(path, { force: true }); // 上次异常退出残留的 socket 文件
    await listen(server, path);
  }
  writeToken(token, dir);
  log(`已启动 pid=${process.pid} build=${id} endpoint=${path}`);

  const idleTimer = setInterval(() => {
    if (service.pool.sessions.size === 0 && service.pool.pending.size === 0 && service.pool.challenges.size === 0 && busy === 0 && Date.now() - lastActivity > idleExitMs) {
      stop('无活动连接且空闲超时', { clearPersisted: false });
    }
  }, Math.min(60_000, idleExitMs));

  async function prepareStop(clearPersisted) {
    stopping = true;
    try {
      if (clearPersisted) await service.logout();
    } catch (e) {
      stopping = false;
      throw e;
    }
  }

  function finishStop(reason) {
    log(`退出: ${reason}`);
    clearInterval(idleTimer);
    service.pool.closeAll(`broker 退出: ${reason}`, { clearPersisted: false });
    server.close();
    rmSync(tokenPath(dir), { force: true });
    if (process.platform !== 'win32') rmSync(path, { force: true });
    exit(0);
  }

  async function stop(reason, { clearPersisted = true } = {}) {
    if (stopping) return;
    await prepareStop(clearPersisted);
    finishStop(reason);
  }

  return { stop, server, path, token, service };
}

export async function runBroker() {
  const handle = await startBroker();
  if (!handle) return;
  process.on('SIGINT', () => handle.stop('SIGINT', { clearPersisted: false }));
  process.on('SIGTERM', () => handle.stop('SIGTERM', { clearPersisted: false }));
  process.on('uncaughtException', (e) => process.stderr.write(`${new Date().toISOString()} [broker] 未捕获异常: ${e.stack}\n`));
}
