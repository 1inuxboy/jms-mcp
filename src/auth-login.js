// 纯命令行交互登录（auth login）：单进程闭环完成 challenge 发起、readline 录入 6 位 MFA 动态码并持久化登录态，
// 绝不触发 GUI 弹窗（pinentry-w32 / osascript），并在已有未过期登录态时直接短路返回。
import { createInterface } from 'node:readline';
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

function createPrompter(input, output) {
  const rl = createInterface({
    input,
    output,
    terminal: Boolean(input?.isTTY),
  });
  const queue = [];
  let closed = false;
  let pending = null;

  const flush = (val) => {
    if (pending) {
      const p = pending;
      pending = null;
      p.cleanup();
      p.resolve(val);
      return;
    }
    queue.push(val);
  };

  const onLine = (line) => flush(line);
  const onSigint = () => { closed = true; flush(null); };
  const onClose = () => { closed = true; flush(null); };

  rl.on('line', onLine);
  rl.on('SIGINT', onSigint);
  rl.on('close', onClose);

  return {
    ask(question, { signal } = {}) {
      if (queue.length > 0) {
        output.write(question);
        return Promise.resolve(queue.shift());
      }
      if (closed) return Promise.resolve(null);
      if (signal?.aborted) {
        return Promise.reject(Object.assign(new Error('等待输入已中止'), { name: 'AbortError', code: 'ABORT_ERR' }));
      }
      output.write(question);
      return new Promise((resolve, reject) => {
        const onAbort = () => {
          if (!pending) return;
          const p = pending;
          pending = null;
          p.cleanup();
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
      if (pending) {
        const p = pending;
        pending = null;
        p.cleanup();
        p.resolve(null);
      }
      rl.off('line', onLine);
      rl.off('SIGINT', onSigint);
      rl.off('close', onClose);
      rl.close();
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
    return new Error(`检测到 ${user}（${host}）的托管密码存在防重放锁定（password-attempt，可能因上次登录异常中断残留），已中止且未触发弹窗。请先执行：node src/cli.js auth save 重新保存密码以解除锁定。`);
  }
  return new Error(`未找到 ${user}（${host}）的已保存登录密码（已中止，未触发弹窗）。请先执行：node src/cli.js auth save`);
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
  now = Date.now,
} = {}) {
  const host = new URL(config.jumpserver.baseUrl).host;
  const pwKey = { baseUrl: config.jumpserver.baseUrl, user: config.user, kind: 'password' };
  const attemptKey = { ...pwKey, kind: 'password-attempt' };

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

    const prompter = createPrompter(input, output);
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

        if (raw === null || raw.trim() === '') {
          await cancelActive();
          output.write('已取消本次登录\n');
          return { status: 'cancelled', challengeId: ch.challengeId };
        }

        const code = raw.trim();
        if (!OTP_CODE_RE.test(code)) {
          errOutput.write('动态码格式无效，请输入 6-8 位纯数字（直接回车取消）。\n');
          continue;
        }

        let res;
        try {
          res = await withTimeout(
            sessionPool.completeOtpChallenge({ challengeId: ch.challengeId, code }),
            stepTimeoutMs,
            '提交 MFA 动态码',
          );
        } catch (e) {
          challengeActive = sessionPool.challenges.has(ch.challengeId);
          throw e;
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
    if (!pool) sessionPool.closeAll('cli-exit', { clearPersisted: false });
  }
}
