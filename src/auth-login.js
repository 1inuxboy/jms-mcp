// 纯命令行交互登录（auth login）：单进程闭环完成 challenge 发起、交互 TTY 明文回显（非 TTY 重定向零回显）录入 6 位 MFA 动态码并持久化登录态，
// 绝不触发 GUI 弹窗（pinentry-w32 / osascript），并在已有未过期登录态时直接短路返回。
import { StringDecoder } from 'node:string_decoder';
import { authIdentityOf } from './config.js';
import { request } from './ipc.js';
import { JumpServerApi, JmsApiError } from './jumpserver.js';
import { SessionPool } from './session.js';

export const STEP_TIMEOUT_MS = 25_000;
export const CANCEL_TIMEOUT_MS = 10_000;

const OTP_CODE_RE = /^[0-9]{6,8}$/;
const NO_POPUP = (what) => async () => {
  throw new Error(`auth login 禁止触发 GUI 弹窗（${what}）`);
};

class LoginTimeout extends Error {
  code = 'ETIMEDOUT';
}

// 只使用本地固定文案，服务端响应可能包含提交值。
function singleAttemptError(error, starting = false) {
  if (error instanceof LoginTimeout) return error;
  if (error instanceof JmsApiError) {
    const { code, status } = error;
    if (code === 'timeout') return new Error('JumpServer 请求超时，未重试');
    if (code === 'network') return new Error('JumpServer 网络连接失败，未重试');
    if (code === 'bad_response') return new Error('JumpServer 响应格式异常，未重试');
    if (!starting && code === 'mfa_http') {
      if (status === 429) return new Error('MFA 请求受限（HTTP 429），未重试');
      if ([400, 401, 403, 422].includes(status)) {
        return new Error(`MFA 验证失败，服务端拒绝动态码验证请求（HTTP ${status}），未重试`);
      }
      return new Error(`MFA 服务响应异常（HTTP ${status}），未重试`);
    }
    if (!starting && code === 'mfa_failed') return new Error('MFA 动态码验证被拒绝，未重试');
  }
  if (error.code === 'ELOCKTIMEOUT') return new Error('等待凭据库锁超时，未重试');
  if (starting) return new Error('发起 OTP 挑战失败，请检查网络及已保存密码，必要时重新执行 auth save');
  return new Error('未能完成登录或保存会话，未重试');
}

function withTimeout(promise, ms, label) {
  const p = Promise.resolve(promise);
  p.catch(() => {}); // 超时后若原异步操作晚些时候拒绝，避免触发未捕获异常
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(new LoginTimeout(`${label}超时（${Math.max(1, Math.round(ms / 1000))}s）`));
    }, ms);
  });
  return Promise.race([p, timeout]).finally(() => clearTimeout(timer));
}

function formatExpiry(expiresAt) {
  const d = expiresAt instanceof Date ? expiresAt : new Date(expiresAt);
  const iso = d.toISOString();
  const local = d.toLocaleString('zh-CN', { hour12: false });
  return `${local} (${iso})`;
}

// 只在确认需要 MFA 后读取。管道在此之前保持暂停，首行换行即提交，无需等写端关闭。
function readOtpLine(input, signal, timeoutMs) {
  if (input.isTTY || typeof input.setRawMode === 'function') {
    throw new Error('--otp-stdin 需要管道输入，拒绝从终端读取');
  }
  return new Promise((resolve, reject) => {
    let line = '';
    const timer = setTimeout(() => finish('等待管道动态码超时'), timeoutMs);
    const abort = () => finish('已取消本次登录');
    const fail = () => finish('无法读取管道动态码');
    const end = () => finish(line ? null : '管道中缺少动态码');
    const invalid = '管道动态码格式无效，需要 6 位数字';
    function finish(error) {
      clearTimeout(timer);
      signal.removeEventListener('abort', abort);
      input.off('data', data).off('end', end).off('close', fail).off('error', fail);
      input.pause();
      // Windows 管道 pause 后仍可能保持事件循环存活，不能等上游关闭写端。
      if (input === process.stdin) input.unref?.();
      if (error || !/^[0-9]{6}$/.test(line)) reject(new Error(error || invalid));
      else resolve(line);
    }
    function data(chunk) {
      for (const ch of chunk.toString('utf8')) {
        if (ch === '\n') {
          if (line.endsWith('\r')) line = line.slice(0, -1);
          return end();
        }
        line += ch;
        if (!/^(?:[0-9]{0,6}|[0-9]{6}\r)$/.test(line)) return finish(invalid);
      }
    }
    if (signal.aborted) return abort();
    if (input.readableEnded || input.destroyed) return end();
    signal.addEventListener('abort', abort, { once: true });
    input.once('end', end).once('close', fail).once('error', fail).on('data', data);
    input.resume();
  });
}

function createPrompter(input, output, { onInterrupt } = {}) {
  const canSetRaw = typeof input?.setRawMode === 'function';
  const isTty = Boolean(input?.isTTY);
  const interactive = isTty || canSetRaw;
  const echoToTty = Boolean(output?.isTTY);
  const decoder = new StringDecoder('utf8');
  const lineQueue = [];
  let lineBuf = [];
  let lastWasCr = false;
  let escapeState = 0; // 0: normal, 1: saw ESC, 2: inside CSI/SS3 sequence
  let rawActive = false;
  let listening = false;
  let interrupted = false;
  let closed = Boolean(input?.readableEnded && !(input?.readableLength > 0));
  let pending = null;

  const offInput = (event, fn) => {
    if (typeof input?.off === 'function') input.off(event, fn);
    else input?.removeListener?.(event, fn);
  };

  const enableRaw = () => {
    if (isTty && !canSetRaw) {
      throw new Error('TTY 终端不支持 setRawMode 无回显模式，为防止动态码明文泄露已中止读取');
    }
    if (!canSetRaw || rawActive) return;
    try {
      input.setRawMode(true);
      rawActive = true;
    } catch (err) {
      rawActive = false;
      throw Object.assign(
        new Error(`无法开启终端无回显模式（setRawMode 失败: ${err?.message || err}），为防止动态码明文泄露已中止读取`),
        { code: 'ERAWMODE', cause: err },
      );
    }
  };

  const disableRaw = () => {
    if (!canSetRaw || !rawActive) return;
    try {
      input.setRawMode(false);
    } catch { /* ignore teardown failure */ }
    rawActive = false;
  };

  const stopListening = () => {
    if (listening) {
      listening = false;
      offInput('data', onData);
      offInput('SIGINT', onSigint);
      offInput('end', onEnd);
      offInput('close', onClose);
    }
    if (typeof input?.pause === 'function') {
      try { input.pause(); } catch { /* ignore */ }
    }
  };

  const startListening = () => {
    if (listening || closed || interrupted) return;
    listening = true;
    input?.on?.('data', onData);
    input?.on?.('SIGINT', onSigint);
    input?.on?.('end', onEnd);
    input?.on?.('close', onClose);
    if (typeof input?.resume === 'function') input.resume();
  };

  // 每次提交或结束前必须先停止监听收键并暂停流，再恢复 setRawMode(false)。
  const finishPromptCleanup = () => {
    stopListening();
    disableRaw();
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
        finishPromptCleanup();
        if (interactive && hadPending) output.write('\n');
        onInterrupt?.();
        flush(null);
        return;
      }
      if (ch === '\x04' && lineBuf.length === 0) {
        closed = true;
        const hadPending = Boolean(pending);
        finishPromptCleanup();
        if (interactive && hadPending) output.write('\n');
        flush(null);
        return;
      }
      if (ch === '\r' || ch === '\n') {
        if (ch === '\r') lastWasCr = true;
        const completed = lineBuf.join('');
        lineBuf = [];
        if (pending) {
          finishPromptCleanup();
          if (interactive) output.write('\n');
          flush(completed);
          if (interactive) return;
        } else if (!interactive) {
          flush(completed);
        }
        continue;
      }
      if (ch === '\x7f' || ch === '\b') {
        if (lineBuf.length > 0) {
          lineBuf.pop();
          if (rawActive && echoToTty) output.write('\b \b');
        }
        continue;
      }
      if (ch >= ' ') {
        lineBuf.push(ch);
        if (rawActive && echoToTty) output.write(ch);
      }
    }
  };

  function onData(chunk) {
    const str = typeof chunk === 'string' ? chunk : decoder.write(chunk);
    if (str) processText(str);
  }

  function onSigint() {
    if (interrupted) return;
    interrupted = true;
    closed = true;
    lineBuf = [];
    const hadPending = Boolean(pending);
    finishPromptCleanup();
    if (interactive && hadPending) output.write('\n');
    onInterrupt?.();
    flush(null);
  }

  function onEnd() {
    const tail = decoder.end();
    if (tail && (!interactive || pending)) processText(tail);
    if (lineBuf.length > 0 && !interrupted && (!interactive || pending)) {
      const completed = lineBuf.join('');
      lineBuf = [];
      finishPromptCleanup();
      flush(completed);
    }
    closed = true;
    finishPromptCleanup();
    flush(null);
  }

  function onClose() {
    closed = true;
    finishPromptCleanup();
    flush(null);
  }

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
      try {
        enableRaw();
      } catch (err) {
        finishPromptCleanup();
        return Promise.reject(err);
      }
      output.write(question);
      return new Promise((resolve, reject) => {
        const onAbort = () => {
          if (!pending) return;
          const p = pending;
          pending = null;
          p.cleanup();
          finishPromptCleanup();
          if (interactive) output.write('\n');
          reject(Object.assign(new Error('等待输入已中止'), { name: 'AbortError', code: 'ABORT_ERR' }));
        };
        const cleanup = () => {
          signal?.removeEventListener('abort', onAbort);
        };
        pending = { resolve, reject, cleanup };
        signal?.addEventListener('abort', onAbort, { once: true });
        startListening();
      });
    },
    close() {
      closed = true;
      finishPromptCleanup();
      if (pending) {
        const p = pending;
        pending = null;
        p.cleanup();
        p.resolve(null);
      }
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
  if (hello.sessionExpiresAt) return { expiresAt: hello.sessionExpiresAt };
  // 旧版 broker 需要再请求一次 list 才能获取有效期。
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
 *   otpStdin?: boolean,
 *   otp?: string,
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
  otpStdin = false,
  otp,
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

  const singleAttempt = otpStdin || otp !== undefined;
  const sessionPool = pool ?? new SessionPool(config, {
    api: api ?? (singleAttempt ? new JumpServerApi({
      baseUrl: config.jumpserver.baseUrl, singleAttempt, signal: cancelAc.signal,
    }) : undefined),
    secretStore,
    now,
    log: () => {},
    passwordPrompt: NO_POPUP('password'),
    otpPrompt: NO_POPUP('otp'),
    showError: async () => {},
    notify: async () => {},
  });

  let progressTimer;
  function stage(label) {
    if (!singleAttempt) return;
    clearTimeout(progressTimer);
    progressTimer = setTimeout(() => errOutput.write(`正在${label}，请稍候…\n`), 1500);
    progressTimer.unref();
  }
  const isTtyOutput = !singleAttempt && Boolean(output?.isTTY);
  let checkedPersisted = false;

  async function checkBroker() {
    stage('检查本机 broker');
    const brokerSession = await probeBroker({ config, timeoutMs: Math.min(stepTimeoutMs, 5_000) });
    if (Date.parse(brokerSession?.expiresAt) > now()) {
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

  try {
    if (!force) {
      if (isTtyOutput) output.write('正在检查登录态并连接 JumpServer...\n');
      // 单次登录优先复用活跃 broker，省去本地解密和密码状态查询。
      if (singleAttempt) {
        const hit = await checkBroker();
        if (hit) return hit;
      }
      if (secretStore?.available && config.auth?.persistSession) {
        stage('读取已保存会话');
        checkedPersisted = true;
        if (singleAttempt) {
          await withTimeout(sessionPool.restoreSession(), stepTimeoutMs, '读取系统凭据库登录态');
        } else if (typeof sessionPool.ensureSessionLoaded === 'function') {
          await withTimeout(sessionPool.ensureSessionLoaded(), stepTimeoutMs, '读取系统凭据库登录态');
        } else {
          await withTimeout(sessionPool.init(), stepTimeoutMs, '读取系统凭据库登录态');
          if (!sessionPool.hasValidSession()) {
            await withTimeout(sessionPool.restoreSession(), stepTimeoutMs, '读取系统凭据库登录态');
          }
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

      if (!singleAttempt) {
        const hit = await checkBroker();
        if (hit) return hit;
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

    if (isTtyOutput && force) output.write('正在连接 JumpServer 并发起 MFA 验证...\n');

    stage('检查凭据库和防重放锁');
    const [hasPw, blocked] = await withTimeout(
      Promise.all([secretStore.has(pwKey), secretStore.has(attemptKey)]),
      stepTimeoutMs, '检查系统凭据库密码及防重放锁',
    );
    if (!hasPw || blocked) throw missingPasswordError(config.user, host, hasPw && blocked);

    if (otpStdin) stage('等待管道输入');
    const suppliedCode = otpStdin ? await readOtpLine(input, cancelAc.signal, stepTimeoutMs) : otp;
    stage('读取托管密码并发起 MFA 挑战');
    const starting = sessionPool.beginOtpChallenge(
      { source: 'cli' }, { force, skipRestore: checkedPersisted || singleAttempt },
    );
    let ch;
    try {
      ch = await withTimeout(starting, stepTimeoutMs, '发起 OTP 挑战');
    } catch (e) {
      // 注入的共享池可能在超时后才创建挑战。
      starting.then(late => {
        if (late?.challengeId) return sessionPool.cancelOtpChallenge(late.challengeId);
      }).catch(() => {});
      throw singleAttempt ? singleAttemptError(e, true) : e;
    }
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

    if (!singleAttempt) output.write([
      `已发起 OTP 挑战（${ch.challengeId}）`,
      `用户：${ch.user}（${ch.host}）`,
      `挑战有效期：${ch.expiresInSec} 秒 · 剩余可尝试次数：${ch.remainingAttempts}`,
      '',
    ].join('\n'));

    const prompter = singleAttempt ? null : createPrompter(input, output, { onInterrupt: triggerCancel });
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
        let code = suppliedCode;
        if (!singleAttempt) {
          const askAc = new AbortController();
          let timedOutWaiting = false;
          const onCancelAsk = () => askAc.abort(cancelAc.signal.reason);
          if (cancelAc.signal.aborted) onCancelAsk();
          else cancelAc.signal.addEventListener('abort', onCancelAsk, { once: true });
          const expiryTimer = setTimeout(() => {
            timedOutWaiting = true;
            askAc.abort(Object.assign(new Error('动态码挑战已过期'), { code: 'timeout' }));
          }, remainingMs);
          if (typeof expiryTimer.unref === 'function') expiryTimer.unref();
          let raw;
          try {
            raw = await prompter.ask('请输入 6 位 MFA 动态码（直接回车取消）: ', { signal: askAc.signal });
          } catch (e) {
            if (cancelAc.signal.aborted) {
              await cancelActive();
              output.write('已取消本次登录\n');
              return { status: 'cancelled', challengeId: ch.challengeId };
            }
            if (timedOutWaiting || e?.name === 'AbortError' || e?.code === 'ABORT_ERR') {
              await cancelActive();
              throw new Error('等待输入动态码超时（挑战已过期），已取消本次登录');
            }
            throw e;
          } finally {
            clearTimeout(expiryTimer);
            cancelAc.signal.removeEventListener('abort', onCancelAsk);
          }

          if (cancelAc.signal.aborted || raw === null || raw.trim() === '') {
            await cancelActive();
            output.write('已取消本次登录\n');
            return { status: 'cancelled', challengeId: ch.challengeId };
          }

          code = raw.trim();
          if (!OTP_CODE_RE.test(code)) {
            errOutput.write('动态码格式无效，请输入 6-8 位纯数字（直接回车取消）。\n');
            continue;
          }
        }

        const submitAc = new AbortController();
        const onCancelSubmit = () => submitAc.abort(cancelAc.signal.reason);
        if (cancelAc.signal.aborted) onCancelSubmit();
        else cancelAc.signal.addEventListener('abort', onCancelSubmit, { once: true });

        let res;
        let completed = false;
        let commitSnapshot = null;
        if (isTtyOutput) output.write('正在验证动态码并保存登录态...\n');
        stage('等待 MFA 验证及登录态保存');
        const submitPromise = sessionPool.completeOtpChallenge({
          challengeId: ch.challengeId,
          code,
          signal: submitAc.signal,
          onCommit: (snap) => { commitSnapshot = snap; },
        });
        try {
          res = await withTimeout(
            submitPromise,
            stepTimeoutMs,
            '提交 MFA 动态码',
          );
          completed = true;
        } catch (e) {
          if (cancelAc.signal.aborted) {
            if (!submitAc.signal.aborted) submitAc.abort(cancelAc.signal.reason);
            await withTimeout(submitPromise.catch(() => {}), cancelTimeoutMs, '等待取消回滚').catch(() => {});
            if (commitSnapshot && typeof sessionPool.rollbackCommittedSession === 'function') {
              await withTimeout(sessionPool.rollbackCommittedSession(commitSnapshot), cancelTimeoutMs, '回滚已提交会话').catch(() => {});
            }
            await cancelActive();
            output.write('已取消本次登录\n');
            return { status: 'cancelled', challengeId: ch.challengeId };
          }
          if (singleAttempt) throw singleAttemptError(e);
          challengeActive = sessionPool.challenges?.has(ch.challengeId) ?? true;
          throw e;
        } finally {
          cancelAc.signal.removeEventListener('abort', onCancelSubmit);
          if (!completed && !submitAc.signal.aborted) {
            submitAc.abort(Object.assign(new Error('提交超时或已中止'), { code: 'aborted' }));
          }
        }

        if (cancelAc.signal.aborted) {
          if (commitSnapshot && typeof sessionPool.rollbackCommittedSession === 'function') {
            await withTimeout(sessionPool.rollbackCommittedSession(commitSnapshot), cancelTimeoutMs, '回滚已提交会话').catch(() => {});
          }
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

        if (singleAttempt) throw new Error('MFA 验证失败，未重试');
        if (res?.retryable) {
          errOutput.write(`${res.message || '动态码不正确，请重试。'}\n`);
          continue;
        }

        await cancelActive();
        throw new Error(res?.message || 'MFA 验证失败，已达重试上限');
      }
    } finally {
      prompter?.close();
      if (challengeActive) await cancelActive();
    }
  } finally {
    clearTimeout(progressTimer);
    if (singleAttempt) cancelAc.abort();
    process.off('SIGINT', onProcessSigint);
    signal?.removeEventListener('abort', triggerCancel);
    if (!pool) sessionPool.closeAll('cli-exit', { clearPersisted: false });
  }
}
