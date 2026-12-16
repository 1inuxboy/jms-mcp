// jms 业务逻辑：资产/账号校验、主机名核对、执行与注销。broker 与进程内模式共用。
import { resolveAccount } from './config.js';
import { SessionPool } from './session.js';

export const DEFAULT_TIMEOUT_SEC = 60;
export const MAX_TIMEOUT_SEC = 600;
/** 远端 TERM 后再等多久发 KILL */
const REMOTE_KILL_AFTER_SEC = 5;
/** 本地兜底比远端多等的时间，保证正常情况下由远端先结束并带回退出码 */
const LOCAL_SLACK_SEC = REMOTE_KILL_AFTER_SEC + 5;
/** timeout(1) 超时退出码：124 = TERM 后结束；137 = 128+KILL */
const REMOTE_TIMEOUT_CODES = new Set([124, 137]);

function assertNotAborted(signal, deadlineAt, now = Date.now) {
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
    assertNotAborted(signal, deadlineAt, now);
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
      }, Math.min(0x7fffffff, Math.max(0, deadlineAt - now())));
      if (typeof timer.unref === 'function') timer.unref();
    }
  });
  return Promise.race([p, abortPromise]).finally(() => {
    if (timer) clearTimeout(timer);
    if (onAbort && signal) signal.removeEventListener('abort', onAbort);
  });
}

/** 单引号包裹，供 bash -c 使用 */
export function shQuote(s) {
  return `'${String(s).replace(/'/g, `'\\''`)}'`;
}

/** 用远端 timeout 包装命令：超时后 timeout 会结束它创建的整个进程组。 */
export function wrapRemoteTimeout(command, sec) {
  return `timeout -k ${REMOTE_KILL_AFTER_SEC} ${sec} bash -c ${shQuote(command)}`;
}

export class JmsService {
  constructor(config, pool = new SessionPool(config)) {
    this.config = config;
    this.pool = pool;
    /** 已核对过主机名的（资产, 账号）；登录态或资产缓存失效（pool.generation 变化）后作废 */
    this.verified = new Set();
    this.verifiedGeneration = 0;
  }

  list() {
    return {
      koko: `${this.config.koko.host}:${this.config.koko.port}`,
      ttlHours: this.config.ttlMs / 3600_000,
      auth: this.pool.authStatus(),
      assets: Object.values(this.config.assets).map((a) => ({
        name: a.name,
        description: a.description,
        defaultAccount: a.defaultAccount,
        accounts: a.accounts,
        privilegedAccounts: a.privilegedAccounts,
      })),
      activeSessions: this.pool.status(),
    };
  }

  /** 每个（资产, 账号）首次使用前核对主机名，防止资产配错时在别的机器上执行。 */
  async #verifyHostname(asset, account, timeoutMs, { otpMode = 'prompt', signal, deadlineAt } = {}) {
    if (!asset.expectHostname) return;
    assertNotAborted(signal, deadlineAt);
    // prompt 模式下先确保登录态有效，使 generation 反映当前登录；challenge 模式禁止静默拉起弹窗
    if (otpMode !== 'challenge') {
      await racePreDispatch(
        this.pool.ensureLogin({ asset: asset.name, account, privileged: asset.privilegedAccounts.includes(account) }),
        { signal, deadlineAt },
      );
    }
    assertNotAborted(signal, deadlineAt);
    const key = `${asset.name}|${account}`;
    if (this.verifiedGeneration !== this.pool.generation) { this.verified.clear(); this.verifiedGeneration = this.pool.generation; }
    if (this.verified.has(key)) return;
    let r;
    try {
      r = await this.pool.run(asset, account, 'hostname', Math.min(timeoutMs, 15_000), { otpMode, signal, deadlineAt });
    } catch (e) {
      if (e?.dispatched) {
        throw Object.assign(
          new Error(e.code === 'timeout' ? '主机名核对超时，未向远端下发目标命令' : '客户端已断开或取消请求，未向远端下发目标命令'),
          { code: e.code, dispatched: false },
        );
      }
      throw e;
    }
    const got = r.stdout.trim().split('.')[0];
    if (r.exitCode !== 0 || got !== asset.expectHostname) {
      throw new Error(`主机名核对失败：期望 ${asset.expectHostname}，实际 ${got || '(空)'}，未执行命令`);
    }
    if (this.verifiedGeneration !== this.pool.generation) { this.verified.clear(); this.verifiedGeneration = this.pool.generation; } // 核对期间重新登录过：只认新登录下的结果
    this.verified.add(key);
  }

  /** 失败时抛出可直接展示给用户的错误。otpMode='challenge' 时优先走两阶段动态码验证（适配手机端/各智能体）。 */
  async exec({ asset: assetName, command, account, privileged, timeout_sec }, { otpMode = 'prompt', signal, deadlineAt, onDispatched } = {}) {
    const asset = this.config.assets[assetName];
    if (!asset) throw new Error(`未知资产 ${assetName}，可用: ${Object.keys(this.config.assets).join(', ')}`);
    if (typeof command !== 'string' || !command) throw new Error('command 不能为空');
    const acc = resolveAccount(asset, account, privileged === true);
    const sec = timeout_sec ?? DEFAULT_TIMEOUT_SEC;
    if (!(Number.isInteger(sec) && sec >= 1 && sec <= MAX_TIMEOUT_SEC)) throw new Error(`timeout_sec 必须是 1-${MAX_TIMEOUT_SEC} 的整数`);
    const wrap = asset.remoteTimeout;
    const remoteCmd = wrap ? wrapRemoteTimeout(command, sec) : command;
    const timeoutMs = (wrap ? sec + LOCAL_SLACK_SEC : sec) * 1000;
    try {
      assertNotAborted(signal, deadlineAt);
      if (otpMode === 'challenge') {
        if (this.pool.secretStore?.available) {
          if (typeof this.pool.ensureSessionLoaded === 'function') {
            await racePreDispatch(this.pool.ensureSessionLoaded(), { signal, deadlineAt });
          } else {
            await racePreDispatch(this.pool.init(), { signal, deadlineAt });
            assertNotAborted(signal, deadlineAt);
            if (!this.pool.hasValidSession()) await racePreDispatch(this.pool.restoreSession(), { signal, deadlineAt });
          }
        }
        assertNotAborted(signal, deadlineAt);
        if (!this.pool.hasValidSession()) {
          const trigger = { asset: asset.name, account: acc, privileged: asset.privilegedAccounts.includes(acc) };
          const ch = await racePreDispatch(
            this.pool.beginOtpChallenge(trigger, { skipRestore: Boolean(this.pool.secretStore?.available) }),
            { signal, deadlineAt },
          );
          if (ch.status === 'otp_required') {
            return {
              status: 'otp_required',
              challengeId: ch.challengeId,
              user: ch.user,
              host: ch.host,
              trigger: ch.trigger,
              expiresAt: new Date(ch.expiresAt).toISOString(),
              expiresInSec: ch.expiresInSec,
              remainingAttempts: ch.remainingAttempts,
              message: '需要输入 6 位 MFA 动态码完成 JumpServer 登录。请向用户展示以上触发信息（用户、入口、资产与账号），待用户回复动态码后调用 jms_verify_otp，再重新执行本命令。严禁向用户索要 JumpServer 登录密码或 TOTP 种子。',
            };
          }
          if (ch.status === 'no_saved_password') {
            throw Object.assign(new Error(ch.blocked
              ? '本机托管密码的防重放保护已触发（上次登录中断或旧密未能清除），未触发弹窗。请先在电脑终端执行 node src/cli.js auth save 重新保存密码，再执行 node src/cli.js auth login 或重试'
              : '本机系统凭据库尚未保存 JumpServer 登录密码，无法在 challenge 模式下认证（未触发弹窗）。请先在电脑终端执行 node src/cli.js auth save 保存密码，再执行 node src/cli.js auth login 或重试'),
            { code: 'no_saved_password' });
          }
        }
      }
      await this.#verifyHostname(asset, acc, sec * 1000, { otpMode, signal, deadlineAt });
      assertNotAborted(signal, deadlineAt);
      const r = await this.pool.run(asset, acc, remoteCmd, timeoutMs, { otpMode, signal, deadlineAt, onDispatched });
      const remoteTimedOut = wrap && !r.timedOut && REMOTE_TIMEOUT_CODES.has(r.exitCode);
      let note;
      if (remoteTimedOut) note = `超过 ${sec}s，远端 timeout 已结束该命令及其子进程（退出码 ${r.exitCode}；若命令本身就以 124/137 退出会被误判为超时）`;
      else if (r.timedOut && wrap) note = `超过 ${sec}s 且远端未按时结束，本地已关闭通道；远端进程可能仍在运行，请人工确认`;
      else if (r.timedOut) note = `超过 ${sec}s 已关闭通道；该资产未启用远端超时，远端进程可能仍在运行`;
      return {
        asset: asset.name,
        account: acc,
        exitCode: r.exitCode,
        ...(r.signal ? { signal: r.signal } : {}),
        ...(r.timedOut || remoteTimedOut ? { timedOut: true, note } : {}),
        ...(r.truncated ? { truncated: true } : {}),
        stdout: r.stdout,
        stderr: r.stderr,
        sessionExpiresAt: new Date(r.sessionExpiresAt).toISOString(),
      };
    } catch (e) {
      throw Object.assign(
        new Error(`${asset.name} / ${acc}: ${e.message}`),
        e.code ? { code: e.code } : {},
        e.dispatched !== undefined ? { dispatched: e.dispatched } : {},
        e.uncertain !== undefined ? { uncertain: e.uncertain } : {},
      );
    }
  }

  verifyOtp({ challenge_id, code }) {
    return this.pool.completeOtpChallenge({ challengeId: challenge_id, code });
  }

  cancelOtp({ challenge_id }) {
    return this.pool.cancelOtpChallenge(challenge_id);
  }

  /** 结束登录态（对所有 AI 会话生效），之后再执行命令要重新输入密码和 OTP。 */
  logout(options) {
    this.verified.clear();
    return this.pool.logout(options);
  }
}
