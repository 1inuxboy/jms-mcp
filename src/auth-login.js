// 纯命令行交互登录（auth login）：单进程闭环完成 challenge 发起、无回显录入 6 位 MFA 动态码并持久化登录态，
// 绝不触发 GUI 弹窗（pinentry-w32 / osascript），并在已有未过期登录态时直接短路返回。
import { StringDecoder } from 'node:string_decoder';
import { authIdentityOf } from './config.js';
import { request } from './ipc.js';
import { SessionPool } from './session.js';

export const STEP_TIMEOUT_MS = 25_000;
export const CANCEL_TIMEOUT_MS = 10_000;

const OTP_CODE_RE = /^[0-9]{6,8}$/;
const NO_POPUP = (what) => async () => {
  throw new Error(`auth login 禁止触发 GUI 弹窗（${what}）`);
};

function withTimeout(promise, ms, label) {
  const p = Promise.resolve(promise);
  p.catch(() => {}); // 超时后若原异步操作晚些时候拒绝，避免触发未捕获异常
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(Object.assign(new Error(`${label}超时（${Math.max(1, Math.round(ms / 1000))}s）`), { code: 'ETIMEDOUT' }));
    }, ms);
    if (typeof timer.unref === 'function') timer.unref();
  });
  return Promise.race([p, timeout]).finally(() => clearTimeout(timer));
}

function formatExpiry(expiresAt) {
  const d = expiresAt instanceof Date ? expiresAt : new Date(expiresAt);
  const iso = d.toISOString();
  const local = d.toLocaleString('zh-CN', { hour12: false });
  return `${local} (${iso})`;
}

function createPrompter(input, output, { onInterrupt } = {}) {
  const canSetRaw = typeof input?.setRawMode === 'function';
  const interactive = Boolean(input?.isTTY) || canSetRaw;
  const decoder = new StringDecoder('utf8');
  const lineQueue = [];
  let lineBuf = [];
  let lastWasCr = false;
  let escapeState = 0; // 0: normal, 1: saw ESC, 2: inside CSI/SS3 sequence
  let rawActive = false;
  let interrupted = false;
  let closed = Boolean(input?.readableEnded && !(input?.readableLength > 0));
  let pending = null;

  const setRaw = (enable) => {
    if (!canSetRaw || rawActive === enable) return;
    try {
      input.setRawMode(enable);
      rawActive = enable;
    } catch { /* ignore closed or non-tty failure */ }
  };

  const flush = (val) => {
    if (pending) {
      const p = pending;
      pending = null;
      p.cleanup();
      p.resolve(val);
      return;
    }
    lineQueue.push(val);
  };

  const processText = (str) => {
    for (const ch of str) {
      if (interrupted) return;
      if (escapeState === 1) {
        if (ch === '[' || ch === 'O') { escapeState = 2; continue; }
        escapeState = 0;
        continue;
      }
      if (escapeState === 2) {
        if (ch >= '@' && ch <= '~') escapeState = 0;
        continue;
      }
      if (lastWasCr) {
        lastWasCr = false;
        if (ch === '\n') continue;
      }
      if (ch === '\x1b') {
        escapeState = 1;
        continue;
      }
      if (ch === '\x03') {
        interrupted = true;
        closed = true;
        lineBuf = [];
        const hadPending = Boolean(pending);
        setRaw(false);
        if (interactive && hadPending) output.write('\n');
        onInterrupt?.();
        flush(null);
        return;
      }
      if (ch === '\x04' && lineBuf.length === 0) {
        closed = true;
        const hadPending = Boolean(pending);
        setRaw(false);
        if (interactive && hadPending) output.write('\n');
        flush(null);
        return;
      }
      if (ch === '\r' || ch === '\n') {
        if (ch === '\r') lastWasCr = true;
        const completed = lineBuf.join('');
        lineBuf = [];
        if (pending) {
          setRaw(false);
          if (interactive) output.write('\n');
        }
        flush(completed);
        continue;
      }
      if (ch === '\x7f' || ch === '\b') {
        if (lineBuf.length > 0) lineBuf.pop();
        continue;
      }
      if (ch >= ' ') {
        lineBuf.push(ch);
      }
    }
  };

  const onData = (chunk) => {
    const str = typeof chunk === 'string' ? chunk : decoder.write(chunk);
    if (str) processText(str);
  };

  const onSigint = () => {
    if (interrupted) return;
    interrupted = true;
    closed = true;
    lineBuf = [];
    const hadPending = Boolean(pending);
    setRaw(false);
    if (interactive && hadPending) output.write('\n');
    onInterrupt?.();
    flush(null);
  };

  const onEnd = () => {
    const tail = decoder.end();
    if (tail) processText(tail);
    if (lineBuf.length > 0 && !interrupted) {
      const completed = lineBuf.join('');
      lineBuf = [];
      flush(completed);
    }
    closed = true;
    setRaw(false);
    flush(null);
  };

  const onClose = () => {
    closed = true;
    setRaw(false);
    flush(null);
  };

  input?.on?.('data', onData);
  input?.on?.('SIGINT', onSigint);
  input?.on?.('end', onEnd);
  input?.on?.('close', onClose);

  return {
    ask(question, { signal } = {}) {
      if (interrupted) return Promise.resolve(null);
      if (lineQueue.length > 0) {
        output.write(question);
        if (interactive) output.write('\n');
        return Promise.resolve(lineQueue.shift());
      }
      if (closed) return Promise.resolve(null);
      if (signal?.aborted) {
        return Promise.reject(Object.assign(new Error('等待输入已中止'), { name: 'AbortError', code: 'ABORT_ERR' }));
      }
      output.write(question);
      setRaw(true);
      if (typeof input?.resume === 'function') input.resume();
      return new Promise((resolve, reject) => {
        const onAbort = () => {
          if (!pending) return;
          const p = pending;
          pending = null;
          p.cleanup();
          setRaw(false);
          if (interactive) output.write('\n');
          reject(Object.assign(new Error('等待输入已中止'), { name: 'AbortError', code: 'ABORT_ERR' }));
        };
        const cleanup = () => {
          signal?.removeEventListener('abort', onAbort);
        };
        pending = { resolve, reject, cleanup };
        signal?.addEventListener('abort', onAbort, { once: true });
      });
    },
    close() {
      closed = true;
      setRaw(false);
      if (pending) {
        const p = pending;
        pending = null;
        p.cleanup();
        p.resolve(null);
      }
      input?.off?.('data', onData);
      input?.off?.('SIGINT', onSigint);
      input?.off?.('end', onEnd);
      input?.off?.('close', onClose);
      if (typeof input?.pause === 'function') input.pause();
    },
  };
}

/** 仅只读探测当前已存活的同身份 broker 是否持有有效登录态；绝不拉起新 broker。 */
async function defaultProbeBroker({ config, timeoutMs = 5_000 }) {
  let hello;
  try {
    hello = await request('hello', {}, { timeoutMs: Math.min(timeoutMs, 3_000) });
  } catch {
    return null;
  }
  if (hello?.authIdentity !== authIdentityOf(config) || !(hello.activeSessions > 0)) return null;
  try {
    const listed = await request('list', {}, { expectedBuildId: hello.buildId, timeoutMs });
    return listed?.activeSessions?.[0] ?? null;
  } catch {
    return null;
  }
}

function writeAlreadyAuthenticated(output, { user, host, sourceLabel, expiresAt, remainingMinutes }) {
  output.write([
    `当前已有有效登录态（来源：${sourceLabel}），无需重新登录。`,
    `用户：${user}（${host}）`,
    `有效期至：${formatExpiry(expiresAt)}（剩余约 ${remainingMinutes ?? 0} 分钟）`,
    '如需强制重新登录，请执行：node src/cli.js auth login --force',
    '',
  ].join('\n'));
}

function missingPasswordError(user, host, blocked) {
  if (blocked) {
    return Object.assign(
      new Error(`检测到 ${user}（${host}）的托管密码存在防重放锁定（password-attempt，可能因上次登录异常中断残留），已中止且未触发弹窗。请先执行：node src/cli.js auth save 重新保存密码以解除锁定。`),
      { code: 'no_saved_password' },
    );
  }
  return Object.assign(
    new Error(`未找到 ${user}（${host}）的已保存登录密码（已中止，未触发弹窗）。请先执行：node src/cli.js auth save`),
    { code: 'no_saved_password' },
  );
}

/**
 * 在纯命令行终端完成 MFA 动态码登录并加密写入系统凭据库。
 * @param {{
 *   config: ReturnType<import('./config.js').normalizeConfig>,
 *   secretStore: any,
 *   pool?: SessionPool,
 *   api?: any,
 *   probeBroker?: (opts: {config: any, timeoutMs: number}) => Promise<any>,
 *   input?: NodeJS.ReadableStream,
 *   output?: NodeJS.WritableStream,
 *   errOutput?: NodeJS.WritableStream,
 *   force?: boolean,
 *   stepTimeoutMs?: number,
 *   cancelTimeoutMs?: number,
 *   signal?: AbortSignal,
 *   now?: () => number,
 * }} opts
 */
export async function authLogin({
  config,
  secretStore,
  pool,
  api,
  probeBroker = defaultProbeBroker,
  input = process.stdin,
  output = process.stdout,
  errOutput = process.stderr,
  force = false,
  stepTimeoutMs = STEP_TIMEOUT_MS,
  cancelTimeoutMs = CANCEL_TIMEOUT_MS,
  signal,
  now = Date.now,
} = {}) {
  const host = new URL(config.jumpserver.baseUrl).host;
  const pwKey = { baseUrl: config.jumpserver.baseUrl, user: config.user, kind: 'password' };
  const attemptKey = { ...pwKey, kind: 'password-attempt' };
  const cancelAc = new AbortController();
  const triggerCancel = () => {
    if (!cancelAc.signal.aborted) {
      cancelAc.abort(Object.assign(new Error('用户已取消本次登录'), { code: 'aborted' }));
    }
  };
  const onProcessSigint = () => triggerCancel();
  process.on('SIGINT', onProcessSigint);
  if (signal) {
    if (signal.aborted) triggerCancel();
    else signal.addEventListener('abort', triggerCancel, { once: true });
  }

  const sessionPool = pool ?? new SessionPool(config, {
    ...(api ? { api } : {}),
    secretStore,
    now,
    log: () => {},
    passwordPrompt: NO_POPUP('password'),
    otpPrompt: NO_POPUP('otp'),
    showError: async () => {},
    notify: async () => {},
  });

  try {
    if (!force) {
      if (secretStore?.available && config.auth?.persistSession) {
        await withTimeout(sessionPool.init(), stepTimeoutMs, '读取系统凭据库登录态');
        if (!sessionPool.hasValidSession()) {
          await withTimeout(sessionPool.restoreSession(), stepTimeoutMs, '读取系统凭据库登录态');
        }
        if (sessionPool.hasValidSession()) {
          const s = sessionPool.status()[0];
          writeAlreadyAuthenticated(output, {
            user: config.user,
            host,
            sourceLabel: `系统凭据库 (${secretStore.backend})`,
            expiresAt: s.expiresAt,
            remainingMinutes: s.remainingMinutes,
          });
          return {
            status: 'already_authenticated',
            source: 'secret_store',
            user: config.user,
            host,
            sessionExpiresAt: s.expiresAt,
            remainingMinutes: s.remainingMinutes,
          };
        }
      }

      const brokerSession = await probeBroker({ config, timeoutMs: Math.min(stepTimeoutMs, 5_000) });
      if (brokerSession?.expiresAt) {
        const rem = brokerSession.remainingMinutes ?? Math.max(0, Math.round((Date.parse(brokerSession.expiresAt) - now()) / 60_000));
        writeAlreadyAuthenticated(output, {
          user: config.user,
          host,
          sourceLabel: '运行中的 broker',
          expiresAt: brokerSession.expiresAt,
          remainingMinutes: rem,
        });
        return {
          status: 'already_authenticated',
          source: 'broker',
          user: config.user,
          host,
          sessionExpiresAt: brokerSession.expiresAt,
          remainingMinutes: rem,
        };
      }
    }

    if (!secretStore?.available) {
      throw new Error('当前平台不支持系统凭据库，无法复用已保存密码进行纯命令行登录（未触发弹窗）。');
    }
    if (config.auth?.mode !== 'keychain-totp') {
      throw new Error(`当前配置 auth.mode="${config.auth?.mode}" 未启用系统凭据库托管密码，无法使用纯命令行 auth login（未触发弹窗）。请将 auth.mode 设为 "keychain-totp" 并先执行：node src/cli.js auth save`);
    }
    if (!config.auth?.persistSession) {
      throw new Error('当前配置 auth.persistSession=false，auth login 登录后无法持久化保存供其他会话复用。请在配置中开启 auth.persistSession=true（默认开启）后重试。');
    }

    const hasPw = await withTimeout(secretStore.has(pwKey), stepTimeoutMs, '检查系统凭据库密码');
    if (!hasPw) throw missingPasswordError(config.user, host, false);

    const blocked = await withTimeout(secretStore.has(attemptKey), stepTimeoutMs, '检查托管密码防重放锁');
    if (blocked) throw missingPasswordError(config.user, host, true);

    const ch = await withTimeout(
      sessionPool.beginOtpChallenge({ source: 'cli' }, { force }),
      stepTimeoutMs,
      '发起 OTP 挑战',
    );
    if (ch?.alreadyAuthenticated) {
      const iso = new Date(ch.sessionExpiresAt).toISOString();
      const rem = Math.max(0, Math.round((ch.sessionExpiresAt - now()) / 60_000));
      writeAlreadyAuthenticated(output, {
        user: config.user,
        host,
        sourceLabel: `系统凭据库 (${secretStore.backend})`,
        expiresAt: iso,
        remainingMinutes: rem,
      });
      return {
        status: 'already_authenticated',
        source: 'secret_store',
        user: config.user,
        host,
        sessionExpiresAt: iso,
        remainingMinutes: rem,
      };
    }
    if (ch?.status === 'no_saved_password') {
      throw missingPasswordError(config.user, host, Boolean(ch.blocked));
    }
    if (ch?.status !== 'otp_required') {
      throw new Error('发起 OTP 挑战失败：未收到预期的动态码挑战响应');
    }

    output.write([
      `已发起 OTP 挑战（${ch.challengeId}）`,
      `用户：${ch.user}（${ch.host}）`,
      `挑战有效期：${ch.expiresInSec} 秒 · 剩余可尝试次数：${ch.remainingAttempts}`,
      '',
    ].join('\n'));

    const prompter = createPrompter(input, output, { onInterrupt: triggerCancel });
    let challengeActive = true;
    const cancelActive = async () => {
      if (!challengeActive) return;
      challengeActive = false;
      await withTimeout(
        Promise.resolve(sessionPool.cancelOtpChallenge(ch.challengeId)),
        cancelTimeoutMs,
        '取消 OTP 挑战',
      ).catch(() => {});
    };

    try {
      for (;;) {
        if (cancelAc.signal.aborted) {
          await cancelActive();
          output.write('已取消本次登录\n');
          return { status: 'cancelled', challengeId: ch.challengeId };
        }
        const remainingMs = ch.expiresAt - now();
        if (remainingMs <= 0) {
          await cancelActive();
          throw new Error('动态码挑战已过期，请重新执行：node src/cli.js auth login');
        }
        const ac = new AbortController();
        const expiryTimer = setTimeout(() => ac.abort(), remainingMs);
        if (typeof expiryTimer.unref === 'function') expiryTimer.unref();
        let raw;
        try {
          raw = await prompter.ask('请输入 6 位 MFA 动态码（直接回车取消）: ', { signal: ac.signal });
        } catch (e) {
          if (e?.name === 'AbortError' || e?.code === 'ABORT_ERR') {
            await cancelActive();
            throw new Error('等待输入动态码超时（挑战已过期），已取消本次登录');
          }
          throw e;
        } finally {
          clearTimeout(expiryTimer);
        }

        if (cancelAc.signal.aborted || raw === null || raw.trim() === '') {
          await cancelActive();
          output.write('已取消本次登录\n');
          return { status: 'cancelled', challengeId: ch.challengeId };
        }

        const code = raw.trim();
        if (!OTP_CODE_RE.test(code)) {
          errOutput.write('动态码格式无效，请输入 6-8 位纯数字（直接回车取消）。\n');
          continue;
        }

        const submitAc = new AbortController();
        const onCancelSubmit = () => submitAc.abort(cancelAc.signal.reason);
        if (cancelAc.signal.aborted) onCancelSubmit();
        else cancelAc.signal.addEventListener('abort', onCancelSubmit, { once: true });

        let res;
        let completed = false;
        try {
          res = await withTimeout(
            sessionPool.completeOtpChallenge({ challengeId: ch.challengeId, code, signal: submitAc.signal }),
            stepTimeoutMs,
            '提交 MFA 动态码',
          );
          completed = true;
        } catch (e) {
          if (cancelAc.signal.aborted) {
            await cancelActive();
            output.write('已取消本次登录\n');
            return { status: 'cancelled', challengeId: ch.challengeId };
          }
          challengeActive = sessionPool.challenges.has(ch.challengeId);
          throw e;
        } finally {
          cancelAc.signal.removeEventListener('abort', onCancelSubmit);
          if (!completed && !submitAc.signal.aborted) {
            submitAc.abort(Object.assign(new Error('提交超时或已中止'), { code: 'aborted' }));
          }
        }

        if (cancelAc.signal.aborted) {
          await cancelActive();
          output.write('已取消本次登录\n');
          return { status: 'cancelled', challengeId: ch.challengeId };
        }

        if (res?.authenticated) {
          challengeActive = false;
          if (!sessionPool.canResumeSession) {
            throw new Error(`MFA 验证已通过，但写入系统凭据库（${secretStore.backend}）失败，登录态未能持久化`);
          }
          output.write([
            `登录成功，已加密持久化到系统凭据库（${secretStore.backend}）。`,
            `用户：${res.user}（${host}）`,
            `有效期至：${formatExpiry(res.sessionExpiresAt)}（剩余约 ${res.remainingMinutes} 分钟）`,
            '',
          ].join('\n'));
          return {
            status: 'authenticated',
            user: res.user,
            host,
            sessionExpiresAt: res.sessionExpiresAt,
            remainingMinutes: res.remainingMinutes,
            backend: secretStore.backend,
          };
        }

        if (res?.retryable) {
          errOutput.write(`${res.message || '动态码不正确，请重试。'}\n`);
          continue;
        }

        await cancelActive();
        throw new Error(res?.message || 'MFA 验证失败，已达重试上限');
      }
    } finally {
      prompter.close();
      if (challengeActive) await cancelActive();
    }
  } finally {
    process.off('SIGINT', onProcessSigint);
    signal?.removeEventListener('abort', triggerCancel);
    if (!pool) sessionPool.closeAll('cli-exit', { clearPersisted: false });
  }
}
