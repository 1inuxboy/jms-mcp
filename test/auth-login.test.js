import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { authLogin } from '../src/auth-login.js';
import { normalizeConfig } from '../src/config.js';
import { createMemorySecretStore } from '../src/secret-store.js';
import { JmsService } from '../src/service.js';
import { RAW, makePool } from './helpers.js';

const PW_KEY = { baseUrl: 'https://koko.test', user: 'alice', kind: 'password' };
const ATTEMPT_KEY = { ...PW_KEY, kind: 'password-attempt' };
const SESS_KEY = { ...PW_KEY, kind: 'session' };

function makeIo(lines = [], { end = true } = {}) {
  const input = new PassThrough();
  for (const line of lines) input.write(`${line}\n`);
  if (end) input.end();
  let out = '';
  let err = '';
  return {
    input,
    output: { write(chunk) { out += String(chunk); return true; } },
    errOutput: { write(chunk) { err += String(chunk); return true; } },
    stdout: () => out,
    stderr: () => err,
  };
}

test('auth login：已有有效持久化登录态时默认跳过重登（不浪费 MFA 次数），--force 强制重登并覆盖旧态', async () => {
  const secretStore = createMemorySecretStore();
  await secretStore.set(PW_KEY, 'pw-saved');
  let now = 1_000_000;
  const first = makePool({}, { secretStore, now: () => now });
  await first.pool.ensureLogin();
  const originalRaw = await secretStore.get(SESS_KEY);
  first.pool.closeAll('清理', { clearPersisted: false });

  // 1. 默认执行：直接跳过并输出有效期，0 登录请求、0 弹窗
  const env1 = makePool({}, { secretStore, now: () => now + 60_000 });
  const io1 = makeIo();
  const r1 = await authLogin({
    config: env1.config,
    secretStore,
    api: env1.api,
    probeBroker: async () => null,
    input: io1.input,
    output: io1.output,
    errOutput: io1.errOutput,
    now: () => now + 60_000,
  });
  assert.equal(r1.status, 'already_authenticated');
  assert.equal(r1.source, 'secret_store');
  assert.equal(env1.api.logins, 0);
  assert.equal(env1.passwords(), 0);
  assert.equal(env1.prompts(), 0);
  assert.match(io1.stdout(), /无需重新登录/);
  assert.match(io1.stdout(), /有效期至：/);

  // 2. --force 但空回车取消：保留原有效登录态不被破坏
  const envCancel = makePool({}, { secretStore, now: () => now + 120_000 });
  const ioCancel = makeIo(['']);
  const rCancel = await authLogin({
    config: envCancel.config,
    secretStore,
    api: envCancel.api,
    probeBroker: async () => null,
    input: ioCancel.input,
    output: ioCancel.output,
    errOutput: ioCancel.errOutput,
    force: true,
    now: () => now + 120_000,
  });
  assert.equal(rCancel.status, 'cancelled');
  assert.equal(envCancel.api.logins, 1);
  assert.equal(await secretStore.get(SESS_KEY), originalRaw);

  // 3. --force 输入正确动态码：重新完成登录并刷新持久化登录态
  const env2 = makePool({}, { secretStore, now: () => now + 180_000 });
  const io2 = makeIo(['123456'], { end: false });
  const r2 = await authLogin({
    config: env2.config,
    secretStore,
    api: env2.api,
    probeBroker: async () => null,
    input: io2.input,
    output: io2.output,
    errOutput: io2.errOutput,
    force: true,
    now: () => now + 180_000,
  });
  assert.equal(r2.status, 'authenticated');
  assert.equal(env2.api.logins, 1);
  const updatedRaw = await secretStore.get(SESS_KEY);
  assert.notEqual(updatedRaw, originalRaw);
  assert.equal(JSON.parse(updatedRaw).readyAt, now + 180_000);
});

test('auth login：运行中的 broker 已持有内存登录态时也直接跳过重登', async () => {
  const secretStore = createMemorySecretStore();
  const { config, api, passwords, prompts } = makePool({}, { secretStore });
  const io = makeIo();
  const expiresAt = new Date(Date.now() + 3600_000).toISOString();
  const res = await authLogin({
    config,
    secretStore,
    api,
    probeBroker: async () => ({ expiresAt, remainingMinutes: 60 }),
    input: io.input,
    output: io.output,
    errOutput: io.errOutput,
  });
  assert.equal(res.status, 'already_authenticated');
  assert.equal(res.source, 'broker');
  assert.equal(api.logins, 0);
  assert.equal(passwords(), 0);
  assert.equal(prompts(), 0);
  assert.match(io.stdout(), /运行中的 broker/);
});

test('auth login：缺少托管密码、存在 password-attempt 锁或配置不支持时直接报错且不触发弹窗', async () => {
  // 1. 无托管密码
  const emptyStore = createMemorySecretStore();
  const m1 = makePool({}, { secretStore: emptyStore });
  const io1 = makeIo();
  await assert.rejects(
    authLogin({
      config: m1.config,
      secretStore: emptyStore,
      api: m1.api,
      probeBroker: async () => null,
      input: io1.input,
      output: io1.output,
      errOutput: io1.errOutput,
    }),
    /auth save/,
  );
  assert.equal(m1.api.logins, 0);
  assert.equal(m1.passwords(), 0);
  assert.equal(m1.prompts(), 0);

  // 2. 存在 password-attempt 防重放锁
  const lockedStore = createMemorySecretStore();
  await lockedStore.set(PW_KEY, 'pw-saved');
  await lockedStore.set(ATTEMPT_KEY, 'stale-attempt');
  const m2 = makePool({}, { secretStore: lockedStore });
  const io2 = makeIo();
  await assert.rejects(
    authLogin({
      config: m2.config,
      secretStore: lockedStore,
      api: m2.api,
      probeBroker: async () => null,
      input: io2.input,
      output: io2.output,
      errOutput: io2.errOutput,
    }),
    /防重放锁定.*auth save/,
  );
  assert.equal(m2.api.logins, 0);
  assert.equal(m2.passwords(), 0);
  assert.equal(m2.prompts(), 0);

  // 3. interactive 模式拒绝执行
  const interRaw = structuredClone(RAW);
  interRaw.auth = { mode: 'interactive' };
  const interCfg = normalizeConfig(interRaw);
  const io3 = makeIo();
  await assert.rejects(
    authLogin({
      config: interCfg,
      secretStore: lockedStore,
      probeBroker: async () => null,
      input: io3.input,
      output: io3.output,
      errOutput: io3.errOutput,
    }),
    /auth\.mode="interactive"/,
  );
});

test('auth login：正常 challenge -> 格式/错码重试 -> 6 位码成功落盘且不挂起未关闭 stdin', async () => {
  const secretStore = createMemorySecretStore();
  await secretStore.set(PW_KEY, 'pw-saved');
  let now = 2_000_000;
  const { pool, config } = makePool({}, { secretStore, now: () => now });
  const io = makeIo(['abc', '000000', '123456'], { end: false });

  const res = await authLogin({
    config,
    secretStore,
    pool,
    probeBroker: async () => null,
    input: io.input,
    output: io.output,
    errOutput: io.errOutput,
    now: () => now,
  });

  assert.equal(res.status, 'authenticated');
  assert.equal(res.user, 'alice');
  assert.equal(res.host, 'koko.test');
  assert.equal(pool.challenges.size, 0);
  assert.match(io.stdout(), /已发起 OTP 挑战/);
  assert.match(io.stdout(), /用户：alice（koko\.test）/);
  assert.match(io.stdout(), /剩余可尝试次数：3/);
  assert.match(io.stderr(), /格式无效/);
  assert.match(io.stderr(), /动态码不正确/);
  assert.match(io.stdout(), /登录成功，已加密持久化/);

  // 验证另一独立池（例如已重启或外部读取）可从 secretStore 无弹窗恢复
  const verifier = makePool({}, { secretStore, now: () => now + 5_000 });
  const svc = new JmsService(verifier.config, verifier.pool);
  const execRes = await svc.exec({ asset: 'web-1', command: 'id' }, { otpMode: 'challenge' });
  assert.equal(execRes.exitCode, 0);
  assert.equal(verifier.api.logins, 0);
  assert.equal(verifier.passwords(), 0);
  assert.equal(verifier.prompts(), 0);
  pool.closeAll();
  verifier.pool.closeAll();
});

test('auth login：空回车取消会主动 cancelOtpChallenge 并安全退出', async () => {
  const secretStore = createMemorySecretStore();
  await secretStore.set(PW_KEY, 'pw-saved');
  const { pool, config } = makePool({}, { secretStore });
  let cancelledId = null;
  const origCancel = pool.cancelOtpChallenge.bind(pool);
  pool.cancelOtpChallenge = (id) => {
    cancelledId = id;
    return origCancel(id);
  };
  const io = makeIo(['   '], { end: false });

  const res = await authLogin({
    config,
    secretStore,
    pool,
    probeBroker: async () => null,
    input: io.input,
    output: io.output,
    errOutput: io.errOutput,
  });

  assert.equal(res.status, 'cancelled');
  assert.match(cancelledId, /^ch_/);
  assert.equal(pool.challenges.size, 0);
  assert.equal(await secretStore.has(SESS_KEY), false);
  assert.match(io.stdout(), /已取消本次登录/);
  pool.closeAll();
});

test('auth login：连续输错达上限时失败退出并清理挑战，不可重试响应也会中止并取消', async () => {
  const secretStore = createMemorySecretStore();
  await secretStore.set(PW_KEY, 'pw-saved');
  const { pool, config } = makePool({}, { secretStore });
  const io = makeIo(['000000', '000000', '000000'], { end: false });

  await assert.rejects(
    authLogin({
      config,
      secretStore,
      pool,
      probeBroker: async () => null,
      input: io.input,
      output: io.output,
      errOutput: io.errOutput,
    }),
    /MFA 验证失败/,
  );
  assert.equal(pool.challenges.size, 0);
  assert.equal(await secretStore.has(SESS_KEY), false);

  // 模拟 completeOtpChallenge 返回 { authenticated: false, retryable: false }
  const { pool: pool2, config: cfg2 } = makePool({}, { secretStore });
  pool2.completeOtpChallenge = async () => ({ authenticated: false, retryable: false, message: '服务端拒绝重试' });
  const io2 = makeIo(['123456'], { end: false });
  await assert.rejects(
    authLogin({
      config: cfg2,
      secretStore,
      pool: pool2,
      probeBroker: async () => null,
      input: io2.input,
      output: io2.output,
      errOutput: io2.errOutput,
    }),
    /服务端拒绝重试/,
  );
  assert.equal(pool2.challenges.size, 0);
});

test('auth login：网络/挑战步骤超时不会无限期卡住，网络报错时清理防重放锁且保留密码', async () => {
  const secretStore = createMemorySecretStore();
  await secretStore.set(PW_KEY, 'pw-saved');
  const { config, api } = makePool({}, { secretStore });
  api.startMfaLogin = () => new Promise(() => {});
  const io = makeIo();

  await assert.rejects(
    authLogin({
      config,
      secretStore,
      api,
      probeBroker: async () => null,
      input: io.input,
      output: io.output,
      errOutput: io.errOutput,
      stepTimeoutMs: 40,
    }),
    (e) => e.code === 'ETIMEDOUT' && /发起 OTP 挑战超时/.test(e.message),
  );

  // 清除中断遗留锁后，模拟 JumpServerApi 自身超时/网络异常拒绝：锁应自动释放且托管密码保留
  await secretStore.del(ATTEMPT_KEY);
  api.startMfaLogin = async () => {
    throw Object.assign(new Error('无法连接 JumpServer: ETIMEDOUT'), { code: 'network' });
  };
  await assert.rejects(
    authLogin({
      config,
      secretStore,
      api,
      probeBroker: async () => null,
      input: makeIo().input,
      output: io.output,
      errOutput: io.errOutput,
    }),
    /无法连接 JumpServer/,
  );
  assert.equal(await secretStore.has(ATTEMPT_KEY), false);
  assert.equal(await secretStore.has(PW_KEY), true);
});
