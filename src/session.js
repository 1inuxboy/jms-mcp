// 登录态 + 一次性连接令牌：
//  - 登录态：经 JumpServer API 用「密码 + OTP」（或系统凭据库已保存密码 + 仅 OTP）登录一次，有效期内本机所有 AI 会话共享；
//  - 可选将登录态加密保存到系统凭据库，跨 broker 重启或资产配置变更免重登；
//  - 每条命令：用登录态申请一次性连接令牌（不再要 MFA），用令牌连 KoKo 执行，结束即断开。
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
import { JumpServerApi } from './jumpserver.js';
import { UNCERTAIN_EXEC_MSG } from './ipc.js';
import { askOtp, askPassword, composeDescription, notifyUser, showError } from './prompt.js';
import {
  acquireSessionFenceState,
  clearStoredCredentials,
  createSecretStore,
  getCurrentFenceStateUnlocked,
  parsePersistedSession,
  readStoreMeta,
  revokePersistedSession,
  withStoreLock,
  writeStoreMeta,
} from './secret-store.js';

/** 密码在弹窗里最多输几次；剩余次数低于下限时不再让用户当场重输，避免把账号锁了 */
const MAX_PASSWORD_ATTEMPTS = 3;
const MAX_OTP_ATTEMPTS = 3;
const MIN_REMAINING_FOR_RETRY = 3;
/** 弹窗等待时长：找密码可能要翻密码管理器，给 5 分钟；动态码 30 秒一换，输密码后马上输，给 2 分钟 */
export const PASSWORD_PROMPT_SEC = 300;
export const OTP_PROMPT_SEC = 120;
/** 聊天/表单 OTP 挑战在内存中的最长存活时间 */
export const CHALLENGE_TTL_MS = 90_000;
const OTP_CODE_RE = /^[0-9]{6,8}$/;
const OUTPUT_LIMIT = 256 * 1024;
const KOKO_READY_TIMEOUT_MS = 25_000;
/** 超时发出 KILL/close 后，再等多久仍无 close 事件就直接返回，避免调用永久挂起 */
const KILL_GRACE_MS = 5_000;
/** 等 KoKo 确认执行通道的上限（再长也不会成功） */
const OPEN_CHANNEL_TIMEOUT_MS = 30_000;
const LOGIN_KEY = 'login';

export function sha256Fingerprint(keyBuffer) {
  return createHash('sha256').update(keyBuffer).digest('base64').replace(/=+$/, '');
}

/** KoKo 令牌直连语法：JMS-<连接令牌 id>，令牌密钥当密码 */
export function tokenUsername(tokenId) {
  return `JMS-${tokenId}`;
}

const MAX_TIMEOUT_DELAY_MS = 0x7fffffff;

function clampDelay(ms) {
  return Math.min(MAX_TIMEOUT_DELAY_MS, Math.max(0, ms));
}

function deriveSessionId(parsed, raw) {
  if (typeof parsed?.sessionId === 'string' && parsed.sessionId) return parsed.sessionId;
  return `legacy:${sha256Fingerprint(Buffer.from(String(raw ?? ''), 'utf8'))}`;
}

function assertNotCancelled(signal) {
  if (!signal?.aborted) return;
  const reason = signal.reason;
  if (reason instanceof Error) throw reason;
  throw Object.assign(new Error(typeof reason === 'string' ? reason : '登录已取消，未保存登录态'), { code: 'aborted' });
}

function assertPreDispatch({ signal, deadlineAt, now = Date.now } = {}) {
  if (deadlineAt !== undefined && now() >= deadlineAt) {
    throw Object.assign(new Error('请求已超过截止时间，未向远端下发命令'), { code: 'timeout', dispatched: false });
  }
  if (signal?.aborted) {
    const reason = signal.reason;
    const msg = reason instanceof Error ? reason.message : (typeof reason === 'string' ? reason : '客户端已断开或取消请求，未向远端下发命令');
    throw Object.assign(new Error(msg), { code: 'aborted', dispatched: false });
  }
}

function racePreDispatch(promise, { signal, deadlineAt, now = Date.now } = {}) {
  const p = Promise.resolve(promise);
  try {
    assertPreDispatch({ signal, deadlineAt, now });
  } catch (e) {
    p.catch(() => {});
    return Promise.reject(e);
  }
  if (!signal && deadlineAt === undefined) return p;
  p.catch(() => {});
  let timer = null;
  let onAbort = null;
  const abortPromise = new Promise((_, reject) => {
    if (signal) {
      onAbort = () => {
        const reason = signal.reason;
        const msg = reason instanceof Error ? reason.message : (typeof reason === 'string' ? reason : '客户端已断开或取消请求，未向远端下发命令');
        reject(Object.assign(new Error(msg), { code: 'aborted', dispatched: false }));
      };
      signal.addEventListener('abort', onAbort, { once: true });
    }
    if (deadlineAt !== undefined) {
      timer = setTimeout(() => {
        reject(Object.assign(new Error('请求已超过截止时间，未向远端下发命令'), { code: 'timeout', dispatched: false }));
      }, clampDelay(deadlineAt - now()));
      if (typeof timer.unref === 'function') timer.unref();
    }
  });
  return Promise.race([p, abortPromise]).finally(() => {
    if (timer) clearTimeout(timer);
    if (onAbort && signal) signal.removeEventListener('abort', onAbort);
  });
}

const minutes = (sec) => `${Math.round(sec / 6) / 10} 分钟`.replace('.0 ', ' ');

/**
 * 登录弹窗内容：说明是谁在请求、为什么要输入、输入的内容会怎么处理、多久不输入会自动关闭。
 * 返回 { headline, detail }，输错时由弹窗把错误提示置顶。
 * @param {{user: string, host: string, ttlMs: number, step: 'password'|'otp'|'otp-only', context?: {asset: string, account: string, privileged?: boolean}|null, savePassword?: boolean}} o
 */
export function loginDialog({ user, host, ttlMs, step, context = null, savePassword = false }) {
  const hours = Math.round(ttlMs / 360_000) / 10;
  const who = context ? `AI 助手请求在 ${context.asset} 上以 ${context.account}${context.privileged ? '（特权账号）' : ''} 执行命令，` : '';
  if (step === 'otp-only') {
    return {
      headline: '输入 MFA 动态码',
      detail: [
        `${who}已自动使用系统凭据库中的登录密码，请输入验证器 App 里当前的动态码。`,
        '',
        `用户：${user}（${host}）`,
        '安全说明：动态码只用于本次登录，不会保存，也不会交给 AI。',
        `有效期：登录后最长 ${hours} 小时，期间连接各服务器都不再需要输入。`,
        '',
        `仅 1 步 · ${minutes(OTP_PROMPT_SEC)}内未输入，窗口将自动关闭`,
      ].join('\n'),
    };
  }
  if (step === 'otp') {
    return {
      headline: '输入 MFA 动态码',
      detail: [
        '密码已通过。请输入验证器 App 里当前的动态码。',
        '安全说明：动态码只用于本次登录，不会保存，也不会交给 AI。',
        '',
        `用户：${user} · 第 2 步 / 共 2 步 · ${minutes(OTP_PROMPT_SEC)}内未输入，窗口将自动关闭`,
      ].join('\n'),
    };
  }
  const securityLine = savePassword
    ? '安全说明：密码不写入日志、不交给 AI；登录成功后将加密保存到本机系统凭据库，下次到期仅需输入动态码。'
    : '安全说明：密码只用于这一次登录，不会保存、不写入日志，也不会交给 AI。';
  return {
    headline: '输入 JumpServer 登录密码',
    detail: [
      `${who}需要先登录 JumpServer。`,
      '',
      `用户：${user}（${host}）`,
      '为什么要输入密码：JumpServer 要先确认是你本人，才会授权 AI 连接服务器。',
      securityLine,
      `有效期：登录后最长 ${hours} 小时，期间连接各服务器都不再需要输入。`,
      '',
      `第 1 步 / 共 2 步 · ${minutes(PASSWORD_PROMPT_SEC)}内未输入，窗口将自动关闭`,
    ].join('\n'),
  };
}

/** 登录弹窗的整段文字（标题行 + 说明，输错时带错误提示），给 pinentry 与兜底样式使用。 */
export function loginDescription(o) {
  return composeDescription({ ...loginDialog(o), error: o.error ?? null });
}

/** 登录失败时展示给用户的原因与下一步；用户主动取消不算失败，不提示。 */
export function failureMessage(e) {
  if (e.code === 'password_failed') {
    const left = e.remaining != null ? `，还剩 ${e.remaining} 次机会` : '';
    return `密码不正确${left}。请确认密码后再让 AI 重试；连续输错会被 JumpServer 锁定账号 30 分钟。`;
  }
  if (/^MFA 验证失败/.test(e.message)) return '动态码验证失败。请等验证器刷新出新的动态码后，再让 AI 重试。';
  if (e.code === 'network') return '无法连接 JumpServer。请检查网络连接，并确认本机可以访问配置的 JumpServer 地址。';
  return `登录失败：${e.message}`;
}

/**
 * 在已建立的 SSH 连接上执行一条非交互命令。超时只关闭这条通道。
 * @returns {Promise<{exitCode: number|null, signal: string|null, stdout: string, stderr: string, timedOut: boolean, truncated: boolean}>}
 */
export function execOnce(client, command, timeoutMs, killGraceMs = KILL_GRACE_MS, execOpts = {}) {
  const { signal, deadlineAt, now = Date.now, onDispatched } = execOpts;
  try {
    assertPreDispatch({ signal, deadlineAt, now });
  } catch (e) {
    return Promise.reject(e);
  }
  return new Promise((resolve, reject) => {
    let abandoned = false;
    let done = false;
    let openTimer = null;
    let timer = null;
    let graceTimer = null;
    let deadlineTimer = null;
    let activeStream = null;
    let onAbort = null;

    const cleanupMonitors = () => {
      if (deadlineTimer) { clearTimeout(deadlineTimer); deadlineTimer = null; }
      if (onAbort && signal) { signal.removeEventListener('abort', onAbort); onAbort = null; }
    };

    const failPostDispatch = (isDeadline) => {
      if (done) return;
      abandoned = true;
      done = true;
      if (openTimer) clearTimeout(openTimer);
      if (timer) clearTimeout(timer);
      if (graceTimer) clearTimeout(graceTimer);
      cleanupMonitors();
      try { activeStream?.signal?.('KILL'); } catch { /* KoKo 可能不支持 */ }
      try { activeStream?.close?.(); } catch { /* 已关闭 */ }
      try { activeStream?.destroy?.(); } catch { /* 忽略 */ }
      try { client?.end?.(); } catch { /* 已关闭 */ }
      reject(Object.assign(
        new Error(`等待远端命令结果超时或连接已断开：${UNCERTAIN_EXEC_MSG}`),
        { code: isDeadline ? 'timeout' : 'aborted', dispatched: true, uncertain: true },
      ));
    };

    if (signal) {
      onAbort = () => failPostDispatch(false);
      signal.addEventListener('abort', onAbort, { once: true });
    }
    if (deadlineAt !== undefined) {
      deadlineTimer = setTimeout(() => failPostDispatch(true), clampDelay(deadlineAt - now()));
      if (typeof deadlineTimer.unref === 'function') deadlineTimer.unref();
    }

    // KoKo 已连接但迟迟不确认通道时，不能一直等
    openTimer = setTimeout(() => {
      if (done) return;
      abandoned = true;
      done = true;
      cleanupMonitors();
      reject(Object.assign(
        new Error(`打开执行通道超时（${Math.round(Math.min(timeoutMs, OPEN_CHANNEL_TIMEOUT_MS) / 1000)}s 内 KoKo 未确认）：${UNCERTAIN_EXEC_MSG}`),
        { code: 'timeout', dispatched: true, uncertain: true },
      ));
    }, Math.min(timeoutMs, OPEN_CHANNEL_TIMEOUT_MS));

    let syncFailed = false;
    try {
      client.exec(command, (err, stream) => {
        clearTimeout(openTimer);
        if (abandoned || done) {
          cleanupMonitors();
          try { stream?.signal?.('KILL'); } catch { /* 忽略 */ }
          try { stream?.close?.(); } catch { /* 已关闭 */ }
          return;
        }
        if (err) {
          done = true;
          syncFailed = true;
          cleanupMonitors();
          reject(Object.assign(new Error(`打开执行通道失败: ${err.message}`), { dispatched: false }));
          return;
        }
        activeStream = stream;
        // 按字节收集，结束时一次性解码，避免多字节字符被分块截断成乱码
        const out = { stdout: [], stderr: [], bytes: 0 };
        let truncated = false;
        let timedOut = false;
        const collect = (which) => (chunk) => {
          const room = OUTPUT_LIMIT - out.bytes;
          if (room <= 0) { truncated = true; return; }
          const part = chunk.length > room ? chunk.subarray(0, room) : chunk;
          if (part.length < chunk.length) truncated = true;
          out[which].push(part);
          out.bytes += part.length;
        };
        const finish = (code, signalName) => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          clearTimeout(graceTimer);
          cleanupMonitors();
          resolve({
            exitCode: code ?? null,
            signal: signalName ?? null,
            stdout: Buffer.concat(out.stdout).toString('utf8'),
            stderr: Buffer.concat(out.stderr).toString('utf8'),
            timedOut,
            truncated,
          });
        };
        timer = setTimeout(() => {
          timedOut = true;
          try { stream.signal?.('KILL'); } catch { /* KoKo 可能不支持 */ }
          try { stream.close(); } catch { /* 已关闭 */ }
          if (done) return;
          graceTimer = setTimeout(() => {
            try { stream.destroy?.(); } catch { /* 忽略 */ }
            finish(null, null);
          }, killGraceMs);
        }, timeoutMs);
        stream.on('data', collect('stdout'));
        stream.stderr.on('data', collect('stderr'));
        stream.on('close', (code, signalName) => finish(code, signalName));
      });
    } catch (err) {
      syncFailed = true;
      if (!done) {
        done = true;
        clearTimeout(openTimer);
        cleanupMonitors();
        reject(Object.assign(new Error(`打开执行通道失败: ${err?.message || err}`), { dispatched: false }));
      }
      return;
    }
    if (!syncFailed && !done) {
      try {
        onDispatched?.();
      } catch { /* ignore listener errors */ }
    }
  });
}

export class SessionPool {
  #initPromise = null;
  #initSettled = false;
  #restorePromise = null;
  #storeQueue = Promise.resolve();
  #pendingChallenge = null;
  #activeLogouts = 0;
  #revokeEpoch = 0;

  /**
   * @param {ReturnType<import('./config.js').normalizeConfig>} config
   * @param {{api?: any, clientFactory?: () => any, passwordPrompt?: typeof askPassword, otpPrompt?: typeof askOtp, showError?: typeof showError, notify?: typeof notifyUser, secretStore?: any, now?: () => number, log?: (msg: string) => void, killGraceMs?: number}} [deps]
   */
  constructor(config, deps = {}) {
    this.config = config;
    this.api = deps.api ?? new JumpServerApi({ baseUrl: config.jumpserver.baseUrl });
    // 登录和复用登录态都不需要加载 SSH 客户端。
    this.clientFactory = deps.clientFactory ?? (() => {
      const { Client } = createRequire(import.meta.url)('ssh2');
      return new Client();
    });
    this.passwordPrompt = deps.passwordPrompt ?? askPassword;
    this.otpPrompt = deps.otpPrompt ?? askOtp;
    this.showError = deps.showError ?? showError;
    this.notify = deps.notify ?? notifyUser;
    this.now = deps.now ?? Date.now;
    this.log = deps.log ?? ((msg) => process.stderr.write(`[jms-mcp] ${msg}\n`));
    this.killGraceMs = deps.killGraceMs ?? KILL_GRACE_MS;
    this.secretStore = deps.secretStore === undefined ? createSecretStore({ log: this.log }) : deps.secretStore;
    /** 只有一项：本机共享的登录态 { token, user, readyAt, expiresAt, timer } */
    this.sessions = new Map();
    /** 进行中的登录，并发调用共用一次 */
    this.pending = new Map();
    /** 进行中的两阶段 OTP 挑战（仅存内存，最长 90s，验完或注销立即清除） */
    this.challenges = new Map();
    /** 资产名 → { id, accounts: [{alias, name, username}] }，登录态失效时清空 */
    this.assetCache = new Map();
    /** 手动注销的代数：登录开始后发生过注销，该次登录的结果作废 */
    this.logoutEpoch = 0;
    /** 登录态或资产缓存每失效一次加一；依赖它的校验结果（如主机名核对）随之作废 */
    this.generation = 0;
    /** 供 jms_list 同步展示是否已保存密码（不读取密码内容） */
    this.hasSavedPasswordCached = false;
  }

  #secretKey(kind) {
    return { baseUrl: this.config.jumpserver.baseUrl, user: this.config.user, kind };
  }

  // 注销、到期和后续登录必须按发起顺序读写同一组凭据。
  #withStore(action) {
    const result = this.#storeQueue.then(action);
    this.#storeQueue = result.catch(() => {});
    return result;
  }

  // 会话持久化、恢复、条件删除、取消回滚与注销统一通过进程内队列 + 跨进程互斥锁串行化。
  #withSessionLock(action) {
    return this.#withStore(() => withStoreLock(
      this.secretStore,
      this.#secretKey('session-lock'),
      action,
    ));
  }

  #assertEpoch(epoch) {
    if (epoch !== this.logoutEpoch) throw new Error('登录期间已执行注销，本次登录已作废');
  }

  #useSavedPassword() {
    return this.config.auth?.mode === 'keychain-totp' && Boolean(this.secretStore?.available);
  }

  #usePersistSession() {
    return Boolean(this.config.auth?.persistSession) && Boolean(this.secretStore?.available);
  }

  get canResumeSession() {
    const entry = this.sessions.get(LOGIN_KEY);
    return Boolean(entry?.persisted && this.now() < entry.expiresAt);
  }

  hasValidSession() {
    const cur = this.sessions.get(LOGIN_KEY);
    if (cur && this.now() < cur.expiresAt) return true;
    if (cur) this.close(LOGIN_KEY, '已到有效期', { clearPersisted: false });
    return false;
  }

  #dropChallenge(id, reason) {
    const ch = this.challenges.get(id);
    if (!ch) return false;
    clearTimeout(ch.timer);
    ch.password = null;
    ch.jar?.clear?.();
    this.challenges.delete(id);
    this.log(`OTP 挑战已结束 ${id}: ${reason}`);
    return true;
  }

  #clearAllChallenges(reason) {
    for (const id of [...this.challenges.keys()]) this.#dropChallenge(id, reason);
  }

  async #acquireSessionFence(epoch) {
    if (!this.#usePersistSession()) return null;
    try {
      return await this.#withSessionLock(async () => {
        this.#assertEpoch(epoch);
        const fence = await acquireSessionFenceState(this.secretStore, this.#secretKey('session-fence'), { locked: true });
        this.#assertEpoch(epoch);
        return fence;
      });
    } catch (err) {
      if (epoch !== this.logoutEpoch) throw err;
      this.log(`初始化登录态围栏失败: ${err.message}`);
      return null;
    }
  }

  async #deletePersistedSessionIfRawMatchesUnlocked(expectedRaw) {
    const sessKey = this.#secretKey('session');
    const cur = await this.secretStore.get(sessKey).catch(() => null);
    if (cur === expectedRaw) {
      await this.secretStore.del(sessKey).catch(() => false);
    }
  }

  async #deletePersistedSessionIfIdMatchesUnlocked(expectedSessionId) {
    const sessKey = this.#secretKey('session');
    const hasRawCheck = typeof this.secretStore.readRawBlob === 'function'
      && typeof this.secretStore.delIfRawMatches === 'function';
    const rawBlob = hasRawCheck ? this.secretStore.readRawBlob(sessKey) : undefined;
    if (hasRawCheck && !rawBlob) return false;
    const cur = await this.secretStore.get(sessKey).catch(() => null);
    if (!cur) return false;
    let parsed;
    try {
      parsed = JSON.parse(cur);
    } catch {
      return false;
    }
    if (deriveSessionId(parsed, cur) !== expectedSessionId) return false;
    if (hasRawCheck) {
      return this.secretStore.delIfRawMatches(sessKey, rawBlob);
    }
    return this.secretStore.del(sessKey);
  }

  async #clearPersistedSessionIfMatches(login) {
    if (!this.#usePersistSession() || !login?.sessionId) return false;
    return this.#withSessionLock(() => this.#deletePersistedSessionIfIdMatchesUnlocked(login.sessionId));
  }

  async #isFenceCurrentUnlocked(fence, epoch) {
    if (!fence?.fenceId || !Number.isInteger(fence?.revokeGen)) return false;
    if (epoch !== this.logoutEpoch) return false;
    const { fence: cur, meta } = await getCurrentFenceStateUnlocked(this.secretStore, this.#secretKey('session'));
    return Boolean(
      cur
      && cur.fenceId === fence.fenceId
      && cur.revokeGen === fence.revokeGen
      && (meta.revokeGen || 0) <= fence.revokeGen
    );
  }

  async #rollbackPersistedSessionUnlocked({ sessionId, sessionVersion, fence, prevRaw = null, prevParsed = null, epoch = this.logoutEpoch }) {
    const sessKey = this.#secretKey('session');
    const { user, jumpserver: { baseUrl } } = this.config;
    const curRaw = await this.secretStore.get(sessKey).catch(() => null);
    const curParsed = parsePersistedSession(curRaw, { user, baseUrl });
    if (!curParsed || curParsed.sessionId !== sessionId || (curParsed.sessionVersion ?? sessionVersion) !== sessionVersion) {
      return false;
    }
    const metaNow = await readStoreMeta(this.secretStore, sessKey).catch(() => ({ revokeGen: 0, sessionVersion: 0 }));
    const fenceStillValid = await this.#isFenceCurrentUnlocked(fence, epoch);
    const prevValidToRestore = Boolean(
      fenceStillValid
      && prevRaw
      && prevParsed
      && prevParsed.fenceId === fence.fenceId
      && prevParsed.revokeGen === fence.revokeGen
      && (metaNow.revokeGen || 0) <= prevParsed.revokeGen
      && this.now() < prevParsed.expiresAt
    );
    if (prevValidToRestore) {
      await this.secretStore.set(sessKey, prevRaw).catch(() => {});
      const nextVer = Math.max(metaNow.sessionVersion || 0, sessionVersion) + 1;
      await writeStoreMeta(this.secretStore, sessKey, {
        revokeGen: Math.max(metaNow.revokeGen || 0, fence.revokeGen),
        sessionVersion: nextVer,
      }).catch(() => {});
      if (!(await this.#isFenceCurrentUnlocked(fence, epoch))) {
        await this.#deletePersistedSessionIfIdMatchesUnlocked(prevParsed.sessionId).catch(() => {});
        return false;
      }
      return true;
    }
    await this.#deletePersistedSessionIfIdMatchesUnlocked(sessionId).catch(() => {});
    return true;
  }

  async rollbackCommittedSession(snapshot) {
    if (!snapshot || !this.#usePersistSession()) return false;
    const ok = await this.#withSessionLock(() => this.#rollbackPersistedSessionUnlocked(snapshot));
    if (this.sessions.get(LOGIN_KEY)?.sessionId === snapshot.sessionId) {
      this.close(LOGIN_KEY, '登录已取消，已回滚会话', { clearPersisted: false });
    }
    return ok;
  }

  async #finalizeLogin(res, epoch, { fence = null, signal = null, onCommit = null } = {}) {
    const { user, ttlMs } = this.config;
    const baseUrl = this.config.jumpserver.baseUrl;
    this.#assertEpoch(epoch);
    assertNotCancelled(signal);
    const readyAt = this.now();
    const expiresAt = Math.min(readyAt + ttlMs, res.expiresAt ?? Infinity);
    const sessionId = randomUUID();
    let persisted = false;
    let commitSnapshot = null;
    if (this.#usePersistSession() && fence?.fenceId && Number.isInteger(fence?.revokeGen)) {
      const sessKey = this.#secretKey('session');
      try {
        await this.#withSessionLock(async () => {
          this.#assertEpoch(epoch);
          assertNotCancelled(signal);
          if (!(await this.#isFenceCurrentUnlocked(fence, epoch))) {
            throw Object.assign(new Error('登录期间已执行注销，本次登录已作废'), { code: 'revoked' });
          }
          const prevRaw = signal ? await this.secretStore.get(sessKey).catch(() => null) : null;
          const metaBefore = await readStoreMeta(this.secretStore, sessKey).catch(() => ({ revokeGen: 0, sessionVersion: 0 }));
          const prevParsed = prevRaw ? parsePersistedSession(prevRaw, { user, baseUrl }) : null;
          const prevCanRestore = Boolean(
            prevParsed
            && prevParsed.fenceId === fence.fenceId
            && prevParsed.revokeGen === fence.revokeGen
            && (metaBefore.revokeGen || 0) <= prevParsed.revokeGen
            && this.now() < prevParsed.expiresAt
          );
          const sessionVersion = Math.max(metaBefore.sessionVersion || 0, prevParsed?.sessionVersion || 0) + 1;
          const payload = JSON.stringify({
            sessionId,
            sessionVersion,
            fenceId: fence.fenceId,
            revokeGen: fence.revokeGen,
            token: res.token,
            user,
            baseUrl,
            readyAt,
            expiresAt,
          });
          this.#assertEpoch(epoch);
          assertNotCancelled(signal);
          await this.secretStore.set(sessKey, payload);
          await writeStoreMeta(this.secretStore, sessKey, {
            revokeGen: Math.max(metaBefore.revokeGen || 0, fence.revokeGen),
            sessionVersion,
          });
          if (!(await this.#isFenceCurrentUnlocked(fence, epoch))) {
            await this.#deletePersistedSessionIfIdMatchesUnlocked(sessionId).catch(() => {});
            throw Object.assign(new Error('登录期间已执行注销，本次登录已作废'), { code: 'revoked' });
          }
          if (signal?.aborted) {
            await this.#rollbackPersistedSessionUnlocked({
              sessionId,
              sessionVersion,
              fence,
              prevRaw: prevCanRestore ? prevRaw : null,
              prevParsed: prevCanRestore ? prevParsed : null,
              epoch,
            });
            assertNotCancelled(signal);
          }
          persisted = true;
          commitSnapshot = {
            epoch,
            sessionId,
            sessionVersion,
            fence,
            prevRaw: prevCanRestore ? prevRaw : null,
            prevParsed: prevCanRestore ? prevParsed : null,
          };
        });
      } catch (err) {
        if (err?.code === 'revoked') {
          this.close(LOGIN_KEY, '登录态已被外部注销', { clearPersisted: false });
          throw err;
        }
        if (err?.code === 'aborted' || signal?.aborted || epoch !== this.logoutEpoch) {
          if (persisted && commitSnapshot) {
            await this.rollbackCommittedSession(commitSnapshot).catch(() => {});
          }
          throw err;
        }
        this.log(`保存登录态到系统凭据库失败: ${err.message}`);
      }
    }
    try {
      this.#assertEpoch(epoch);
      assertNotCancelled(signal);
    } catch (err) {
      if (persisted && commitSnapshot) {
        await this.rollbackCommittedSession(commitSnapshot).catch(() => {});
      }
      throw err;
    }
    const entry = this.#installSession({
      sessionId,
      fenceId: fence?.fenceId ?? null,
      revokeGen: fence?.revokeGen ?? null,
      token: res.token,
      user,
      readyAt,
      expiresAt,
    }, persisted);
    if (persisted && commitSnapshot) {
      try { onCommit?.(commitSnapshot); } catch { /* ignore */ }
    }
    this.log(`已登录 ${user}，有效期至 ${new Date(expiresAt).toISOString()}`);
    const until = new Date(expiresAt).toLocaleString('zh-CN', { hour12: false, month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    Promise.resolve(this.notify({ title: 'JumpServer 已登录', message: `${user} 登录成功，有效期至 ${until}。期间 AI 连接各服务器不再需要输入。` })).catch(() => {});
    return entry;
  }

  #installSession({ sessionId = randomUUID(), fenceId = null, revokeGen = null, token, user, readyAt, expiresAt }, persisted) {
    const prev = this.sessions.get(LOGIN_KEY);
    if (prev?.timer) clearTimeout(prev.timer);
    const entry = { sessionId, fenceId, revokeGen, token, user, readyAt, expiresAt, persisted, timer: null };
    entry.timer = setTimeout(() => {
      if (this.sessions.get(LOGIN_KEY) === entry) {
        this.close(LOGIN_KEY, '到达有效期', { clearPersisted: false });
      }
    }, clampDelay(expiresAt - this.now()));
    if (typeof entry.timer.unref === 'function') entry.timer.unref();
    this.sessions.set(LOGIN_KEY, entry);
    return entry;
  }

  /** 初始化：检查是否已托管密码，并在开启 persistSession 时恢复未过期的登录态。幂等。 */
  async init() {
    if (!this.#initPromise) {
      const epoch = this.logoutEpoch;
      this.#initPromise = (async () => {
        await this.syncAuthStatus();
        if (this.#usePersistSession() && this.#activeLogouts === 0 && epoch === this.logoutEpoch) {
          await this.restoreSession();
        }
        this.#initSettled = true;
      })().catch((error) => {
        this.#initPromise = null;
        this.#initSettled = false;
        throw error;
      });
    }
    return this.#initPromise;
  }

  /** 确保完成初始化并在尚无内存登录态时最多执行一次持久化恢复（避免刚 init 完立即重复恢复）。 */
  async ensureSessionLoaded() {
    const alreadyInitialized = this.#initSettled;
    if (this.secretStore?.available) await this.init();
    if (alreadyInitialized && !this.hasValidSession()) {
      await this.restoreSession();
    }
    return this.hasValidSession();
  }

  /** 从系统凭据库恢复未过期登录态（按 baseUrl 与 user 严格匹配）。并发调用共用同一次读取，并与注销串行化。 */
  async restoreSession() {
    if (!this.#usePersistSession() || this.#activeLogouts > 0 || this.hasValidSession()) return false;
    if (!this.#restorePromise) {
      const epoch = this.logoutEpoch;
      const p = this.#restoreSessionOnce(epoch).finally(() => {
        if (this.#restorePromise === p) this.#restorePromise = null;
      });
      this.#restorePromise = p;
    }
    return this.#restorePromise;
  }

  async #restoreSessionOnce(epoch) {
    const revokeEpoch = this.#revokeEpoch;
    if (!this.#usePersistSession() || this.#activeLogouts > 0 || epoch !== this.logoutEpoch || revokeEpoch !== this.#revokeEpoch || this.hasValidSession()) return false;
    // 先等待在途存储写入/注销完成，避免读出待删除的旧态
    await this.#withStore(() => {});
    if (!this.#usePersistSession() || this.#activeLogouts > 0 || epoch !== this.logoutEpoch || revokeEpoch !== this.#revokeEpoch || this.hasValidSession()) return false;
    const sessKey = this.#secretKey('session');
    const hasRawCheck = typeof this.secretStore.readRawBlob === 'function'
      && typeof this.secretStore.delIfRawMatches === 'function';
    let initialRawBlob;
    if (hasRawCheck) {
      initialRawBlob = this.secretStore.readRawBlob(sessKey);
      if (!initialRawBlob) return false;
    } else if (this.secretStore.backend !== 'macos-keychain') {
      const exists = await this.secretStore.has(sessKey).catch(() => false);
      if (!exists) return false;
    }
    if (this.#activeLogouts > 0 || epoch !== this.logoutEpoch || revokeEpoch !== this.#revokeEpoch || this.hasValidSession()) return false;
    const initialRaw = await this.secretStore.get(sessKey).catch(() => null);
    if (!initialRaw || this.#activeLogouts > 0 || epoch !== this.logoutEpoch || revokeEpoch !== this.#revokeEpoch) return false;
    return this.#withSessionLock(async () => {
      if (!this.#usePersistSession() || this.#activeLogouts > 0 || epoch !== this.logoutEpoch || revokeEpoch !== this.#revokeEpoch) return false;
      if (this.hasValidSession()) return true;

      let latestRaw = initialRaw;
      let latestRawBlob = initialRawBlob;
      let preReadFenceState = null;

      if (hasRawCheck) {
        latestRawBlob = this.secretStore.readRawBlob(sessKey);
        if (!latestRawBlob) return false;
        if (latestRawBlob !== initialRawBlob) {
          latestRaw = await this.secretStore.get(sessKey).catch(() => null);
          if (!latestRaw || this.#activeLogouts > 0 || epoch !== this.logoutEpoch || revokeEpoch !== this.#revokeEpoch) return false;
        }
      } else {
        const stillExists = await this.secretStore.has(sessKey).catch(() => false);
        if (!stillExists) return false;
        const initialParsed = parsePersistedSession(initialRaw, {
          user: this.config.user,
          baseUrl: this.config.jumpserver.baseUrl,
        });
        preReadFenceState = await getCurrentFenceStateUnlocked(this.secretStore, sessKey);
        if (this.#activeLogouts > 0 || epoch !== this.logoutEpoch || revokeEpoch !== this.#revokeEpoch) return false;
        if ((preReadFenceState.meta.sessionVersion || 0) > (initialParsed?.sessionVersion || 0)) {
          latestRaw = await this.secretStore.get(sessKey).catch(() => null);
          if (!latestRaw || this.#activeLogouts > 0 || epoch !== this.logoutEpoch || revokeEpoch !== this.#revokeEpoch) return false;
          preReadFenceState = null;
        }
      }

      const deleteIfUnchanged = async () => {
        if (hasRawCheck && latestRawBlob) {
          await this.secretStore.delIfRawMatches(sessKey, latestRawBlob).catch(() => false);
        } else {
          await this.#deletePersistedSessionIfRawMatchesUnlocked(latestRaw);
        }
      };

      const parsed = parsePersistedSession(latestRaw, {
        user: this.config.user,
        baseUrl: this.config.jumpserver.baseUrl,
      });
      if (!parsed) {
        await deleteIfUnchanged();
        return false;
      }
      const { fence: curFence, meta } = preReadFenceState ?? await getCurrentFenceStateUnlocked(this.secretStore, sessKey);
      if (this.#activeLogouts > 0 || epoch !== this.logoutEpoch || revokeEpoch !== this.#revokeEpoch) return false;
      if (
        !curFence
        || curFence.fenceId !== parsed.fenceId
        || curFence.revokeGen !== parsed.revokeGen
        || (meta.revokeGen || 0) > parsed.revokeGen
      ) {
        await deleteIfUnchanged();
        return false;
      }
      const now = this.now();
      const readyAt = Number.isFinite(parsed.readyAt) ? parsed.readyAt : now;
      const expiresAt = Math.min(parsed.expiresAt, readyAt + this.config.ttlMs);
      if (now >= expiresAt) {
        if (now >= parsed.expiresAt) await deleteIfUnchanged();
        return false;
      }
      if (this.#activeLogouts > 0 || epoch !== this.logoutEpoch || revokeEpoch !== this.#revokeEpoch) return false;
      this.#installSession({
        sessionId: parsed.sessionId,
        fenceId: parsed.fenceId,
        revokeGen: parsed.revokeGen,
        token: parsed.token,
        user: parsed.user,
        readyAt,
        expiresAt,
      }, true);
      this.#clearAllChallenges('已恢复登录态');
      this.log(`已从系统凭据库恢复登录态 ${parsed.user}，有效期至 ${new Date(expiresAt).toISOString()}`);
      return true;
    });
  }

  /** 取有效登录态；没有或已过期则弹窗登录（已存密码时仅弹 OTP，否则密码 + OTP）。并发调用共用同一次登录。 */
  async ensureLogin(context = null) {
    const epoch = this.logoutEpoch;
    const alreadyInitialized = this.#initSettled;
    if (this.secretStore?.available) await this.init();
    this.#assertEpoch(epoch);
    if (alreadyInitialized && !this.hasValidSession()) {
      await this.restoreSession();
      this.#assertEpoch(epoch);
    }
    const cur = this.sessions.get(LOGIN_KEY);
    if (cur && this.now() < cur.expiresAt) return cur;
    if (cur) this.close(LOGIN_KEY, '已到有效期', { clearPersisted: false });
    if (!this.pending.has(LOGIN_KEY)) {
      const p = this.#login(context).finally(() => { if (this.pending.get(LOGIN_KEY) === p) this.pending.delete(LOGIN_KEY); });
      this.pending.set(LOGIN_KEY, p);
    }
    return this.pending.get(LOGIN_KEY);
  }

  /**
   * 弹窗登录：
   *  - keychain-totp 且系统凭据库已有密码：静默提交密码，仅弹 1 个 TOTP 窗口；
   *    若服务端报 password_failed（如刚改密），立即清除旧密码并降级为手动输入，绝不自动重放旧密码。
   *  - 密码输错且剩余次数充足时，在弹窗里提示原因并让用户重输；其余失败弹出提示框告知用户。
   *  - 用户主动取消不算失败，不弹提示。
   * @param {{asset: string, account: string, privileged?: boolean}|null} context 是谁触发的登录，写进弹窗
   */
  async #login(context) {
    const { user, ttlMs, pinentryPath } = this.config;
    const useSaved = this.#useSavedPassword();
    const epoch = this.logoutEpoch;
    const fence = await this.#acquireSessionFence(epoch);
    const assertNotLoggedOut = () => this.#assertEpoch(epoch);
    const title = `JumpServer 登录 - ${user}`;
    // 弹窗显示实际接收密码和动态码的 API 地址
    const host = new URL(this.config.jumpserver.baseUrl).host;
    const dialog = (step, error) => ({
      ...loginDialog({ user, host, ttlMs, step, context, savePassword: useSaved }),
      error,
      description: loginDescription({ user, host, ttlMs, step, context, error, savePassword: useSaved }),
    });
    /** 弹窗超时时通知用户（窗口已消失，不能让人一头雾水），并给 AI 一个明确的原因 */
    const ask = async (fn, what, seconds) => {
      try {
        return await fn();
      } catch (e) {
        if (e.code !== 'prompt_timeout') throw e;
        Promise.resolve(this.notify({ title: 'JumpServer 登录窗口已超时', message: `${minutes(seconds)}内没有输入，窗口已自动关闭。需要时请让 AI 重新发起。` })).catch(() => {});
        throw Object.assign(new Error(`${what}窗口等待 ${minutes(seconds)}无人输入，已自动关闭，登录未完成`), { code: 'prompt_timeout' });
      }
    };
    const authenticate = async (password, step) => {
      let suppliedOtp = false;
      const result = await this.api.login(user, password, async ({ error }) => {
        assertNotLoggedOut();
        this.log(`等待人工输入 OTP: ${user}`);
        const code = await ask(() => this.otpPrompt({ title, ...dialog(step, error), okLabel: '验证', timeoutSec: OTP_PROMPT_SEC, pinentryPath }), '动态码', OTP_PROMPT_SEC);
        assertNotLoggedOut();
        if (!code) throw new Error('未输入 OTP（已取消），登录未完成');
        suppliedOtp = true;
        return code;
      });
      if (useSaved && !suppliedOtp) throw new Error('JumpServer 未要求本次 OTP 验证，无法建立托管模式登录态');
      return result;
    };

    let res = null;
    let error = null;
    let attemptOffset = 0;

    if (useSaved) {
      try {
        res = await this.#withSavedPassword((password) => {
          assertNotLoggedOut();
          this.log(`使用系统凭据库中已保存的密码登录: ${user}`);
          return authenticate(password, 'otp-only');
        });
      } catch (e) {
        assertNotLoggedOut();
        const left = e.remaining;
        if (e.code === 'password_failed' && left != null && left >= MIN_REMAINING_FOR_RETRY) {
          attemptOffset = 1;
          error = `系统凭据库中保存的密码已失效（可能已改密），已自动清除，还剩 ${left} 次机会。请输入新密码。`;
        } else {
          if (e.code !== 'prompt_timeout' && !/^未输入/.test(e.message)) {
            await this.showError({ title: `JumpServer 登录失败 - ${user}`, message: failureMessage(e), pinentryPath });
          }
          throw e;
        }
      }
      assertNotLoggedOut();
    }

    if (!res) {
      let enteredPassword = null;
      for (let attempt = 1 + attemptOffset; ; attempt++) {
        this.log(`等待人工输入密码: ${user}`);
        const password = await ask(() => this.passwordPrompt({ title, ...dialog('password', error), okLabel: '登录', timeoutSec: PASSWORD_PROMPT_SEC, pinentryPath }), '密码', PASSWORD_PROMPT_SEC);
        if (!password) throw new Error('未输入密码（已取消），登录未进行');
        assertNotLoggedOut(); // 等待输入期间已注销：不再提交密码
        try {
          res = await authenticate(password, 'otp');
          enteredPassword = password;
          break;
        } catch (e) {
          const left = e.remaining;
          if (e.code === 'password_failed' && attempt < MAX_PASSWORD_ATTEMPTS && left != null && left >= MIN_REMAINING_FOR_RETRY) {
            error = `密码不正确，还剩 ${left} 次机会。请重新输入。`;
            continue;
          }
          if (e.code !== 'prompt_timeout' && !/^未输入/.test(e.message)) await this.showError({ title: `JumpServer 登录失败 - ${user}`, message: failureMessage(e), pinentryPath });
          throw e;
        }
      }
      assertNotLoggedOut();
      if (useSaved && enteredPassword) {
        try {
          await this.#withStore(async () => {
            await this.secretStore.set(this.#secretKey('password'), enteredPassword);
            await this.secretStore.del(this.#secretKey('password-attempt'));
            this.hasSavedPasswordCached = true;
          });
          this.log(`已将登录密码加密保存到系统凭据库(${this.secretStore.backend}): ${user}`);
        } catch (err) {
          this.log(`保存登录密码到系统凭据库失败: ${err.message}`);
        }
      }
    }

    return this.#finalizeLogin(res, epoch, { fence });
  }

  #publicChallenge(ch) {
    return {
      status: 'otp_required',
      challengeId: ch.id,
      user: ch.user,
      host: ch.host,
      trigger: ch.context,
      expiresAt: ch.expiresAt,
      expiresInSec: Math.max(1, Math.round((ch.expiresAt - this.now()) / 1000)),
      remainingAttempts: Math.max(0, MAX_OTP_ATTEMPTS - ch.attempts),
    };
  }

  /**
   * 发起两阶段 OTP 挑战（供 MCP Elicitation 填空卡片或手机端聊天回复使用）。
   * 仅使用本机凭据库已托管的密码，绝不通过聊天或表单索要密码。
   */
  async beginOtpChallenge(context = null, { force = false, skipRestore = false } = {}) {
    const epoch = this.logoutEpoch;
    const alreadyInitialized = this.#initSettled;
    if (this.secretStore?.available && !skipRestore) {
      if (force) await this.syncAuthStatus();
      else await this.init();
    }
    this.#assertEpoch(epoch);
    if (!force && !skipRestore && alreadyInitialized && !this.hasValidSession()) {
      await this.restoreSession();
      this.#assertEpoch(epoch);
    }
    if (!force && this.hasValidSession()) {
      return { alreadyAuthenticated: true, sessionExpiresAt: this.sessions.get(LOGIN_KEY).expiresAt };
    }
    if (!this.#useSavedPassword()) {
      return { status: 'no_saved_password', blocked: false };
    }
    // 复用未过期且未完成的现有挑战，避免并发调用重复消耗密码认证
    for (const ch of this.challenges.values()) {
      if (ch.epoch === this.logoutEpoch && this.now() < ch.expiresAt) {
        if (context) ch.context = context;
        return this.#publicChallenge(ch);
      }
      this.#dropChallenge(ch.id, '已过期或失效');
    }
    if (!this.#pendingChallenge) {
      const p = this.#createOtpChallenge(context, epoch).finally(() => {
        if (this.#pendingChallenge === p) this.#pendingChallenge = null;
      });
      this.#pendingChallenge = p;
    }
    return this.#pendingChallenge;
  }

  async #createOtpChallenge(context, epoch) {
    const { user } = this.config;
    const host = new URL(this.config.jumpserver.baseUrl).host;
    const fence = await this.#acquireSessionFence(epoch);
    let started = null;
    try {
      started = await this.#withSavedPassword(async (password) => {
        this.#assertEpoch(epoch);
        this.log(`使用系统凭据库中已保存的密码发起 OTP 挑战: ${user}`);
        const res = await this.api.startMfaLogin(user, password);
        if (!res.mfaRequired) throw new Error('JumpServer 未要求本次 OTP 验证，无法建立托管模式登录态');
        return { ...res, password };
      });
    } catch (e) {
      this.#assertEpoch(epoch);
      if (e.code === 'password_failed') {
        const left = e.remaining != null ? `（还剩 ${e.remaining} 次机会）` : '';
        throw new Error(`系统凭据库中保存的密码已失效（可能已在 Web 改密），已自动清除${left}。请先在电脑终端执行 node src/cli.js auth save 更新密码后重试`);
      }
      throw e;
    }
    this.#assertEpoch(epoch);
    if (!started) {
      const blocked = await this.#withStore(async () =>
        await this.secretStore.has(this.#secretKey('password'))
        && await this.secretStore.has(this.#secretKey('password-attempt'))
      ).catch(() => false);
      return { status: 'no_saved_password', blocked };
    }

    const id = `ch_${randomBytes(6).toString('hex')}`;
    const expiresAt = this.now() + CHALLENGE_TTL_MS;
    const ch = {
      id,
      user,
      host,
      context,
      jar: started.jar,
      challengeUrl: started.challengeUrl,
      password: started.password,
      epoch,
      fence,
      attempts: 0,
      expiresAt,
      busy: false,
      timer: null,
    };
    ch.timer = setTimeout(() => this.#dropChallenge(id, '已超时'), CHALLENGE_TTL_MS);
    if (typeof ch.timer.unref === 'function') ch.timer.unref();
    this.challenges.set(id, ch);
    this.log(`已创建 OTP 挑战 ${id}（${user}），有效期 ${Math.round(CHALLENGE_TTL_MS / 1000)}s`);
    return this.#publicChallenge(ch);
  }

  /** 提交 6-8 位一次性动态码完成两阶段登录；普通账号与特权账号共享同一登录态。 */
  async completeOtpChallenge({ challengeId, code, signal, onCommit } = {}) {
    const cleanCode = String(code ?? '').trim();
    if (!OTP_CODE_RE.test(cleanCode)) {
      throw new Error('动态码格式无效，请输入 6-8 位数字');
    }
    assertNotCancelled(signal);
    const ch = this.challenges.get(challengeId);
    if (!ch || ch.epoch !== this.logoutEpoch || this.now() >= ch.expiresAt) {
      if (ch) this.#dropChallenge(challengeId, '已过期或已注销');
      throw new Error('动态码挑战不存在或已过期，请重新执行命令发起验证');
    }
    if (ch.busy) throw new Error('该动态码挑战正在验证中，请勿重复提交');
    ch.busy = true;
    let res;
    try {
      res = await this.api.completeMfaLogin(ch.user, ch.password, { jar: ch.jar, challengeUrl: ch.challengeUrl }, cleanCode);
    } catch (e) {
      ch.busy = false;
      ch.attempts++;
      const left = MAX_OTP_ATTEMPTS - ch.attempts;
      if (e.status === 400 && /^MFA 验证失败/.test(e.message) && left > 0 && this.now() < ch.expiresAt && ch.epoch === this.logoutEpoch) {
        const detail = e.message.replace(/^MFA 验证失败:\s*/, '');
        return {
          authenticated: false,
          retryable: true,
          challengeId: ch.id,
          remainingAttempts: left,
          expiresInSec: Math.max(1, Math.round((ch.expiresAt - this.now()) / 1000)),
          message: `动态码不正确（${detail}），还可重试 ${left} 次。请等待验证器刷新出新的动态码后再输入。`,
        };
      }
      this.#dropChallenge(challengeId, '验证失败');
      throw e;
    }
    const { epoch, fence } = ch;
    if (signal?.aborted) {
      this.#dropChallenge(challengeId, '已取消');
      assertNotCancelled(signal);
    }
    this.#dropChallenge(challengeId, '验证通过');
    const entry = await this.#finalizeLogin(res, epoch, { fence, signal, onCommit });
    return {
      authenticated: true,
      user: entry.user,
      sessionExpiresAt: new Date(entry.expiresAt).toISOString(),
      remainingMinutes: Math.max(0, Math.round((entry.expiresAt - this.now()) / 60_000)),
    };
  }

  cancelOtpChallenge(challengeId) {
    return { cancelled: this.#dropChallenge(challengeId, '已取消') };
  }

  async #withSavedPassword(authenticate) {
    const marker = this.#secretKey('password-attempt');
    const key = this.#secretKey('password');
    const attemptId = randomUUID();
    const claimed = await this.#withStore(async () => {
      if (!await this.secretStore.has(key)) return false;
      // 在提交前留下标记。进程中断或无法删除失效密码时，下次必须手输。
      return this.secretStore.claim(marker, attemptId);
    }).catch(() => false);
    this.hasSavedPasswordCached = false;
    if (!claimed) return null;

    let rejected = false;
    let saved;
    try {
      saved = await this.secretStore.get(key);
      if (!saved) return null;
      return await authenticate(saved);
    } catch (error) {
      rejected = error.code === 'password_failed';
      if (rejected) this.hasSavedPasswordCached = false;
      throw error;
    } finally {
      await this.#withStore(async () => {
        const owner = await this.secretStore.get(marker);
        if (owner == null && await this.secretStore.has(marker)) throw new Error('无法读取托管密码的尝试记录，已停止自动登录');
        if (owner !== attemptId) return;
        if (rejected) {
          const current = await this.secretStore.get(key);
          if (current == null && await this.secretStore.has(key)) throw new Error('无法确认失效的托管密码，已停止自动登录');
          if (current === saved) await this.secretStore.del(key);
        }
        await this.secretStore.del(marker);
        this.hasSavedPasswordCached = Boolean(saved && !rejected);
      });
    }
  }

  /** 资产名 → { assetId, alias }：alias 是申请连接令牌时 account 要用的账号别名。 */
  async #resolve(login, asset, account) {
    let c = this.assetCache.get(asset.name);
    let fresh = false;
    if (!c) {
      const id = asset.id ?? await this.api.findAssetId(login.token, asset.name);
      if (!id) throw new Error(`JumpServer 里没有授权给你的资产 ${asset.name}`);
      c = { id, accounts: await this.api.assetAccounts(login.token, id) };
      this.assetCache.set(asset.name, c);
      fresh = true;
    }
    let matches = c.accounts.filter((x) => x.username === account || x.name === account);
    if (!matches.length && !fresh) {
      const id = asset.id ?? await this.api.findAssetId(login.token, asset.name);
      if (!id) {
        this.assetCache.delete(asset.name);
        this.generation++;
        throw new Error(`JumpServer 里没有授权给你的资产 ${asset.name}`);
      }
      c = { id, accounts: await this.api.assetAccounts(login.token, id) };
      this.assetCache.set(asset.name, c);
      this.generation++;
      matches = c.accounts.filter((x) => x.username === account || x.name === account);
    }
    if (matches.length > 1) {
      throw new Error(`资产 ${asset.name} 上账号 ${account} 匹配到多个授权账号（${matches.map((x) => `${x.name}/${x.username}`).join(', ')}），已拒绝；请在 JumpServer 里消除重名`);
    }
    const a = matches[0];
    // 最终选中的账号若是特权账号，而请求的名字不是配置里的特权账号，说明名字撞了：拒绝
    const priv = asset.privilegedAccounts;
    if (a && (priv.includes(a.username) || priv.includes(a.name)) && !priv.includes(account)) {
      throw new Error(`资产 ${asset.name} 上账号 ${account} 实际对应特权账号 ${a.name}/${a.username}，已拒绝；请在 JumpServer 里消除重名`);
    }
    if (!a) throw new Error(`资产 ${asset.name} 上没有授权给你的账号 ${account}，已授权: ${c.accounts.map((x) => x.username).join(', ') || '无'}`);
    return { assetId: c.id, alias: a.alias };
  }

  /** 用令牌连 KoKo。KoKo 若仍要求 MFA 说明令牌方案没生效，不回答，直接报错。 */
  #openKoko(conn, { signal, deadlineAt } = {}) {
    try {
      assertPreDispatch({ signal, deadlineAt });
    } catch (e) {
      return Promise.reject(e);
    }
    const { koko } = this.config;
    const client = this.clientFactory();
    return new Promise((resolve, reject) => {
      let settled = false;
      let hostKeyOk = false;
      let deadlineTimer = null;
      let onAbort = null;
      const cleanup = () => {
        if (deadlineTimer) { clearTimeout(deadlineTimer); deadlineTimer = null; }
        if (onAbort && signal) { signal.removeEventListener('abort', onAbort); onAbort = null; }
      };
      const fail = (err) => {
        if (settled) return;
        settled = true;
        cleanup();
        try { client.end(); } catch { /* 已关闭 */ }
        reject(err);
      };
      if (signal) {
        onAbort = () => {
          const reason = signal.reason;
          const msg = reason instanceof Error ? reason.message : (typeof reason === 'string' ? reason : '客户端已断开或取消请求，未向远端下发命令');
          fail(Object.assign(new Error(msg), { code: 'aborted', dispatched: false }));
        };
        signal.addEventListener('abort', onAbort, { once: true });
      }
      if (deadlineAt !== undefined) {
        deadlineTimer = setTimeout(() => {
          fail(Object.assign(new Error('请求已超过截止时间，未向远端下发命令'), { code: 'timeout', dispatched: false }));
        }, clampDelay(deadlineAt - Date.now()));
        if (typeof deadlineTimer.unref === 'function') deadlineTimer.unref();
      }
      client.on('keyboard-interactive', (_n, _i, _l, prompts, finish) => {
        finish((prompts ?? []).map(() => ''));
        fail(new Error('KoKo 仍要求 MFA 验证，连接令牌没有生效；请检查 JumpServer 对该资产或账号的 MFA 规则'));
      });
      client.on('ready', () => {
        if (settled) return;
        try {
          assertPreDispatch({ signal, deadlineAt });
        } catch (e) {
          fail(e);
          return;
        }
        settled = true;
        cleanup();
        resolve(client);
      });
      client.on('error', (err) => {
        let msg = err.message;
        if (!hostKeyOk) msg = `KoKo 主机指纹校验失败或无法连接: ${err.message}`;
        else if (/authentication methods failed/i.test(err.message)) msg = `KoKo 拒绝了连接令牌（已过期或已被使用）: ${err.message}`;
        fail(new Error(msg));
      });
      client.on('close', () => fail(new Error('连接在认证完成前被关闭')));
      client.connect({
        host: koko.host,
        port: koko.port,
        username: tokenUsername(conn.id),
        password: conn.value,
        tryKeyboard: true,
        readyTimeout: KOKO_READY_TIMEOUT_MS,
        hostVerifier: (hostKey) => {
          hostKeyOk = koko.hostKeySha256.includes(sha256Fingerprint(hostKey));
          if (!hostKeyOk) this.log(`拒绝未知的 KoKo 主机指纹 SHA256:${sha256Fingerprint(hostKey)}`);
          return hostKeyOk;
        },
      });
    });
  }

  /**
   * 在资产上以指定账号执行一条命令：确保登录态 → 申请一次性令牌 → 连 KoKo 执行 → 断开。
   * 登录态失效（401）时重新登录一次；账号别名过期时刷新一次资产信息。
   * @returns {Promise<Awaited<ReturnType<typeof execOnce>> & {sessionExpiresAt: number}>}
   */
  async run(asset, account, command, timeoutMs, { otpMode = 'prompt', signal, deadlineAt, onDispatched } = {}) {
    const epoch = this.logoutEpoch;
    const preOpts = { signal, deadlineAt };
    let relogged = false;
    let refreshed = false;
    for (;;) {
      assertPreDispatch(preOpts);
      let login;
      if (otpMode === 'challenge') {
        const alreadyInitialized = this.#initSettled;
        if (this.secretStore?.available) await racePreDispatch(this.init(), preOpts);
        this.#assertEpoch(epoch);
        assertPreDispatch(preOpts);
        if (alreadyInitialized && !this.hasValidSession()) {
          await racePreDispatch(this.restoreSession(), preOpts);
          this.#assertEpoch(epoch);
          assertPreDispatch(preOpts);
        }
        login = this.sessions.get(LOGIN_KEY);
        if (!login || this.now() >= login.expiresAt) {
          if (login) this.close(LOGIN_KEY, '已到有效期', { clearPersisted: false });
          throw Object.assign(
            new Error('当前无有效 JumpServer 登录态（challenge 模式禁止弹窗）。请重新发起动态码验证，或在终端执行 node src/cli.js auth login'),
            { code: 'unauthorized' },
          );
        }
      } else {
        login = await racePreDispatch(
          this.ensureLogin({ asset: asset.name, account, privileged: asset.privilegedAccounts.includes(account) }),
          preOpts,
        );
        this.#assertEpoch(epoch);
        assertPreDispatch(preOpts);
      }
      let client;
      try {
        const { assetId, alias } = await racePreDispatch(this.#resolve(login, asset, account), preOpts);
        assertPreDispatch(preOpts);
        const conn = await racePreDispatch(this.api.connectionToken(login.token, assetId, alias), preOpts);
        assertPreDispatch(preOpts);
        client = await this.#openKoko(conn, preOpts);
      } catch (e) {
        if (e.code === 'unauthorized') {
          if (this.sessions.get(LOGIN_KEY) === login) {
            this.close(LOGIN_KEY, '登录态已失效', { clearPersisted: false });
          }
          if (epoch === this.logoutEpoch && this.#usePersistSession()) {
            await this.#clearPersistedSessionIfMatches(login);
          }
          this.#assertEpoch(epoch);
          assertPreDispatch(preOpts);
          if (otpMode === 'challenge') {
            throw Object.assign(
              new Error('JumpServer 登录态已失效（401），已清除旧登录态（challenge 模式禁止弹窗）。请重新执行命令发起 MFA 动态码验证，或在终端执行 node src/cli.js auth login'),
              { code: 'unauthorized' },
            );
          }
          if (!relogged) { relogged = true; continue; }
        }
        if (e.code === 'perm_account_invalid' && !refreshed) {
          refreshed = true;
          this.assetCache.delete(asset.name);
          this.generation++;
          assertPreDispatch(preOpts);
          continue;
        }
        throw e;
      }
      try {
        assertPreDispatch(preOpts);
        const r = await execOnce(client, command, timeoutMs, this.killGraceMs, { signal, deadlineAt, onDispatched });
        return { ...r, sessionExpiresAt: login.expiresAt };
      } finally {
        try { client.end(); } catch { /* 已关闭 */ }
      }
    }
  }

  /** 丢弃登录态；令牌是一次性的，不需要单独吊销。clearPersisted=false 仅用于 broker 平滑换新或系统关机。 */
  close(key = LOGIN_KEY, reason = '手动注销', { clearPersisted = true } = {}) {
    if (clearPersisted && this.#usePersistSession()) {
      this.clearPersistedSession().catch((err) => this.log(`清除持久化登录态失败: ${err.message}`));
    }
    const entry = this.sessions.get(key);
    if (!entry) return false;
    clearTimeout(entry.timer);
    this.sessions.delete(key);
    this.assetCache.clear();
    this.generation++;
    this.log(`登录态已结束 ${entry.user}: ${reason}`);
    return true;
  }

  closeAll(reason, opts = {}) {
    this.logoutEpoch++; // 使进行中的登录作废；后续调用另起一次登录
    this.#revokeEpoch++;
    this.#restorePromise = null;
    this.pending.delete(LOGIN_KEY);
    this.#clearAllChallenges(reason ?? '注销');
    return Number(this.close(LOGIN_KEY, reason, opts));
  }

  /** 确保系统凭据库中的持久化登录态已被删除（供 logout / stop 等待完成，避免竞态）。 */
  async clearPersistedSession() {
    if (!this.secretStore?.available) return false;
    this.#revokeEpoch++;
    this.#activeLogouts++;
    try {
      return await this.#withSessionLock(() => revokePersistedSession(this.secretStore, this.#secretKey('session'), { locked: true }));
    } finally {
      this.#activeLogouts--;
    }
  }

  /** 先使在途登录作废，再等待之前的凭据写入结束并清除持久化数据。 */
  async logout({ clearPassword = false } = {}) {
    this.#activeLogouts++;
    try {
      const closed = this.closeAll('手动注销', { clearPersisted: false });
      if (!clearPassword) {
        await this.clearPersistedSession();
        return { closed };
      }
      const deleted = this.secretStore?.available
        ? await this.#withSessionLock(() => clearStoredCredentials(this.secretStore, this.#secretKey('password'), { locked: true }))
        : { deletedPassword: false, deletedSession: false };
      this.hasSavedPasswordCached = false;
      return { closed, ...deleted };
    } finally {
      this.#activeLogouts--;
    }
  }

  /** 刷新是否已托管密码的标记（不读取密码内容），供 jms_list 实时展示 */
  async syncAuthStatus() {
    if (!this.#useSavedPassword()) {
      this.hasSavedPasswordCached = false;
      return;
    }
    this.hasSavedPasswordCached = await this.#withStore(async () =>
      await this.secretStore.has(this.#secretKey('password')) &&
      !await this.secretStore.has(this.#secretKey('password-attempt'))
    ).catch(() => false);
  }

  authStatus() {
    return {
      mode: this.config.auth?.mode ?? 'keychain-totp',
      persistSession: Boolean(this.config.auth?.persistSession),
      otpChannel: this.config.auth?.otpChannel ?? 'auto',
      secretStore: this.secretStore?.backend ?? 'none',
      savedPassword: this.hasSavedPasswordCached,
    };
  }

  status() {
    const now = this.now();
    return [...this.sessions.values()].map((s) => ({
      asset: '*（全部已授权资产）',
      account: s.user,
      connectedAt: new Date(s.readyAt).toISOString(),
      expiresAt: new Date(s.expiresAt).toISOString(),
      remainingMinutes: Math.max(0, Math.round((s.expiresAt - now) / 60_000)),
    }));
  }
}

/** 一次 jms_exec 里登录弹窗可能占用的最长时间：密码、动态码各最多输 3 次，再留 1 分钟余量。MCP 客户端的工具超时要大于它。 */
export const LOGIN_BUDGET_MS = (MAX_PASSWORD_ATTEMPTS * PASSWORD_PROMPT_SEC + 3 * OTP_PROMPT_SEC + 60) * 1000;
