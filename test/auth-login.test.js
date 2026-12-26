import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { authLogin } from '../src/auth-login.js';
import { normalizeConfig } from '../src/config.js';
import { acquireSessionFenceState, createMemorySecretStore, createWindowsDpapiStore, parseFenceRecord, secretSlot } from '../src/secret-store.js';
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

test('P1-4：交互 TTY 下明文回显动态码且支持退格擦除与整段粘贴；非 TTY 重定向输出零明文回显并恢复 raw mode', async () => {
  const secretStore = createMemorySecretStore();
  await secretStore.set(PW_KEY, 'pw-saved');

  // 1a. 交互 TTY（input.isTTY=true, output.isTTY=true）：明文回显输入数字、退格同步擦除（\b \b）、过滤方向键转义，且恢复 raw mode
  {
    const input = new PassThrough();
    input.isTTY = true;
    const rawHistory = [];
    let paused = false;
    let resolveRaw;
    const rawEnabled = new Promise((r) => { resolveRaw = r; });
    input.setRawMode = (flag) => {
      rawHistory.push(Boolean(flag));
      if (flag) resolveRaw();
    };
    const origPause = input.pause.bind(input);
    input.pause = () => { paused = true; return origPause(); };

    let out = '';
    let err = '';
    const output = { isTTY: true, write(chunk) { out += String(chunk); return true; } };
    const errOutput = { isTTY: true, write(chunk) { err += String(chunk); return true; } };

    const { pool, config } = makePool({}, { secretStore });
    const loginPromise = authLogin({
      config,
      secretStore,
      pool,
      probeBroker: async () => null,
      input,
      output,
      errOutput,
    });

    await rawEnabled;
    for (const ch of ['1', '2', '9', '\b', '\x1b[A', '3', '4', '5', '9', '\x7f', '6', '\r', '\n']) {
      input.write(ch);
    }
    const res = await loginPromise;
    assert.equal(res.status, 'authenticated');
    assert.deepEqual(rawHistory, [true, false]);
    assert.equal(rawHistory.at(-1), false);
    assert.equal(paused, true);
    assert.ok(out.includes('正在检查登录态并连接 JumpServer...'));
    assert.ok(out.includes('129\b \b3459\b \b6\n'));
    assert.ok(out.includes('正在验证动态码并保存登录态...'));
    assert.equal(out.includes('\x1b[A'), false);
    assert.equal(err, '');
    pool.closeAll('清理', { clearPersisted: false });
  }

  // 1b. 交互 TTY 下空缓冲退格不误输出擦除序列，且整段粘贴 6 位数字完整明文回显
  {
    const inputPaste = new PassThrough();
    inputPaste.isTTY = true;
    let resolveRawPaste;
    const rawEnabledPaste = new Promise((r) => { resolveRawPaste = r; });
    inputPaste.setRawMode = (flag) => {
      if (flag) resolveRawPaste();
    };
    let outPaste = '';
    const { pool, config } = makePool({}, { secretStore });
    const pPaste = authLogin({
      config,
      secretStore,
      pool,
      probeBroker: async () => null,
      input: inputPaste,
      output: { isTTY: true, write(chunk) { outPaste += String(chunk); return true; } },
      errOutput: { isTTY: true, write() { return true; } },
      force: true,
    });
    await rawEnabledPaste;
    inputPaste.write('\b\x7f');
    inputPaste.write('123456\r');
    const resPaste = await pPaste;
    assert.equal(resPaste.status, 'authenticated');
    assert.ok(outPaste.includes('请输入 6 位 MFA 动态码（直接回车取消）: 123456\n'));
    assert.equal(outPaste.includes('\b \b'), false);
    pool.closeAll('清理', { clearPersisted: false });
  }

  // 2a. 伪 TTY 输入 + 重定向非 TTY 输出（output.isTTY=false）：绝不向 stdout/stderr 回显动态码原文与退格擦除序列
  {
    const input = new PassThrough();
    input.isTTY = true;
    const rawHistory = [];
    let paused = false;
    let resolveRaw1;
    const rawEnabled1 = new Promise((r) => { resolveRaw1 = r; });
    input.setRawMode = (flag) => {
      rawHistory.push(Boolean(flag));
      if (flag) resolveRaw1();
    };
    const origPause = input.pause.bind(input);
    input.pause = () => { paused = true; return origPause(); };

    let out = '';
    let err = '';
    const output = { isTTY: false, write(chunk) { out += String(chunk); return true; } };
    const errOutput = { isTTY: false, write(chunk) { err += String(chunk); return true; } };

    const { pool, config } = makePool({}, { secretStore });
    const loginPromise = authLogin({
      config,
      secretStore,
      pool,
      probeBroker: async () => null,
      input,
      output,
      errOutput,
      force: true,
    });

    await rawEnabled1;
    for (const ch of ['1', '2', '9', '\b', '\x1b[A', '3', '4', '5', '9', '\x7f', '6', '\r', '\n']) {
      input.write(ch);
    }
    const res = await loginPromise;
    assert.equal(res.status, 'authenticated');
    assert.deepEqual(rawHistory, [true, false]);
    assert.equal(rawHistory.at(-1), false);
    assert.equal(paused, true);
    assert.doesNotMatch(out + err, /123456|129|3459/);
    assert.equal(out.includes('\b \b'), false);
    assert.equal(out.includes('正在检查登录态并连接 JumpServer...'), false);
    assert.equal(out.includes('正在验证动态码并保存登录态...'), false);
    pool.closeAll('清理', { clearPersisted: false });
  }

  // 2b. 伪 TTY 输入 + 非 TTY 输出下按 Ctrl+C 中止，也务必恢复 setRawMode(false) 且无明文回显
  {
    const input2 = new PassThrough();
    input2.isTTY = true;
    const raw2 = [];
    let resolveRaw2;
    const rawEnabled2 = new Promise((r) => { resolveRaw2 = r; });
    input2.setRawMode = (flag) => {
      raw2.push(Boolean(flag));
      if (flag) resolveRaw2();
    };
    let out2 = '';
    let err2 = '';
    const { pool: pool2, config: cfg2 } = makePool({}, { secretStore });
    const p2 = authLogin({
      config: cfg2,
      secretStore,
      pool: pool2,
      probeBroker: async () => null,
      input: input2,
      output: { isTTY: false, write(c) { out2 += String(c); return true; } },
      errOutput: { isTTY: false, write(c) { err2 += String(c); return true; } },
      force: true,
    });
    await rawEnabled2;
    input2.write('123');
    input2.write('\x03');
    const r2 = await p2;
    assert.equal(r2.status, 'cancelled');
    assert.deepEqual(raw2, [true, false]);
    assert.doesNotMatch(out2 + err2, /123/);
    pool2.closeAll('清理', { clearPersisted: false });
  }
});

test('P2-1：--force 提交或写盘期间按 Ctrl+C 中止，绝不覆盖或破坏原有持久化会话', async () => {
  const secretStore = createMemorySecretStore();
  await secretStore.set(PW_KEY, 'pw-saved');

  let now = 3_000_000;
  const origEnv = makePool({}, { secretStore, now: () => now });
  await origEnv.pool.ensureLogin();
  const originalRaw = await secretStore.get(SESS_KEY);
  origEnv.pool.closeAll('清理', { clearPersisted: false });

  // 1. 在 completeMfaLogin 请求发出后触发 Ctrl+C（cooked mode 下为 SIGINT）
  let onMfaEntered;
  const mfaEntered = new Promise((resolve) => { onMfaEntered = resolve; });
  let releaseMfa;
  const env1 = makePool({}, { secretStore, now: () => now + 10_000 });
  const origComplete = env1.api.completeMfaLogin.bind(env1.api);
  env1.api.completeMfaLogin = async (...args) => {
    onMfaEntered();
    await new Promise((r) => { releaseMfa = r; });
    return origComplete(...args);
  };
  const io1 = makeIo(['123456'], { end: false });
  io1.input.isTTY = true;
  io1.input.setRawMode = () => {};
  const p1 = authLogin({
    config: env1.config,
    secretStore,
    pool: env1.pool,
    probeBroker: async () => null,
    input: io1.input,
    output: io1.output,
    errOutput: io1.errOutput,
    force: true,
    now: () => now + 10_000,
  });
  await mfaEntered;
  process.emit('SIGINT');
  releaseMfa();
  const r1 = await p1;
  assert.equal(r1.status, 'cancelled');
  assert.equal(await secretStore.get(SESS_KEY), originalRaw);
  env1.pool.closeAll('清理', { clearPersisted: false });

  // 2. 在 secretStore.set 写盘途中触发 Ctrl+C（SIGINT），回滚并保留原持久化会话
  let setStartedResolve;
  const setStarted = new Promise((r) => { setStartedResolve = r; });
  let releaseSet;
  const origSet = secretStore.set.bind(secretStore);
  secretStore.set = async (key, value) => {
    if (key.kind === 'session') {
      setStartedResolve();
      await new Promise((r) => { releaseSet = r; });
    }
    return origSet(key, value);
  };

  const env2 = makePool({}, { secretStore, now: () => now + 20_000 });
  const io2 = makeIo(['123456'], { end: false });
  const p2 = authLogin({
    config: env2.config,
    secretStore,
    pool: env2.pool,
    probeBroker: async () => null,
    input: io2.input,
    output: io2.output,
    errOutput: io2.errOutput,
    force: true,
    now: () => now + 20_000,
  });
  await setStarted;
  process.emit('SIGINT');
  secretStore.set = origSet;
  releaseSet();
  const r2 = await p2;
  assert.equal(r2.status, 'cancelled');
  assert.equal(await secretStore.get(SESS_KEY), originalRaw);
  env2.pool.closeAll('清理', { clearPersisted: false });
});

test('P1-1（R2）①：外部注销与 --force 取消回滚交错时绝不恢复 prevRaw，且旧版无 fenceId 会话不可恢复', async (t) => {
  const lockDir = mkdtempSync(join(tmpdir(), 'jms-auth-p11-rollback-'));
  t.after(() => rmSync(lockDir, { recursive: true, force: true }));
  const secretStore = createMemorySecretStore({}, { lockDir });
  await secretStore.set(PW_KEY, 'pw-saved');

  let now = 4_000_000;
  const origEnv = makePool({}, { secretStore, now: () => now });
  await origEnv.pool.ensureLogin();
  const prevRaw = await secretStore.get(SESS_KEY);
  origEnv.pool.closeAll('清理', { clearPersisted: false });

  // 1. --force 提交在写后复核围栏（postFence）前等待时，外部执行 logout 且随后触发取消回滚：绝不能写回 prevRaw
  const brokerEnv = makePool({}, { secretStore, now: () => now + 1000 });
  const cliEnv = makePool({}, { secretStore, now: () => now + 1000 });
  const io = makeIo(['123456'], { end: false });

  let setDoneResolve;
  const setDone = new Promise((r) => { setDoneResolve = r; });
  let releasePostFence;
  const holdPostFence = new Promise((r) => { releasePostFence = r; });
  const origGet = secretStore.get.bind(secretStore);
  let sawSessionSet = false;
  const origSet = secretStore.set.bind(secretStore);
  secretStore.set = async (key, value) => {
    const res = await origSet(key, value);
    if (key.kind === 'session') sawSessionSet = true;
    return res;
  };
  secretStore.get = async (key) => {
    if (sawSessionSet && key.kind === 'session-fence') {
      sawSessionSet = false;
      setDoneResolve();
      await holdPostFence;
    }
    return origGet(key);
  };

  const pForce = authLogin({
    config: cliEnv.config,
    secretStore,
    pool: cliEnv.pool,
    probeBroker: async () => null,
    input: io.input,
    output: io.output,
    errOutput: io.errOutput,
    force: true,
    now: () => now + 1000,
  });

  await setDone;
  // 模拟在释放锁或提交收尾的同时并发收到取消信号 + 外部注销
  const cancelPromise = (async () => {
    process.emit('SIGINT');
  })();
  // 在 postFence 阻塞解除后，在内存中通过不同 SessionPool（绕过或紧接着锁）模拟外部注销并升级 revokeGen
  secretStore.get = origGet;
  secretStore.set = origSet;
  // 先释放 postFence 让取消回滚执行前或执行后与外部注销交错
  const rollbackThenLogout = (async () => {
    await cancelPromise;
    releasePostFence();
  })();
  await rollbackThenLogout;
  const rForce = await pForce;
  assert.equal(rForce.status, 'cancelled');

  // 2. 专门验证：已提交新会话并捕获 commitSnapshot 时，若外部先注销（升级 revokeGen 并删 session），随后迟到的取消回滚绝不写回 prevRaw
  await secretStore.set(SESS_KEY, prevRaw);
  const envCommit = makePool({}, { secretStore, now: () => now + 2000 });
  const ch = await envCommit.pool.beginOtpChallenge({ source: 'cli' }, { force: true });
  let capturedSnap = null;
  await envCommit.pool.completeOtpChallenge({
    challengeId: ch.challengeId,
    code: '123456',
    onCommit: (snap) => { capturedSnap = snap; },
  });
  assert.ok(capturedSnap);
  await brokerEnv.pool.logout();
  assert.equal(await secretStore.has(SESS_KEY), false);
  const revokedFence = parseFenceRecord(await secretStore.get({ ...PW_KEY, kind: 'session-fence' }));
  assert.ok(revokedFence.revokeGen >= 2);

  await envCommit.pool.rollbackCommittedSession(capturedSnap);
  assert.equal(await secretStore.has(SESS_KEY), false);
  const verifier = makePool({}, { secretStore, now: () => now + 3000 });
  assert.equal(await verifier.pool.restoreSession(), false);

  // 3. 旧版无 fenceId / revokeGen 会话在取消回滚与恢复场景中均不可恢复
  await secretStore.set(SESS_KEY, JSON.stringify({
    token: 'legacy-no-fence-token',
    user: 'alice',
    baseUrl: 'https://koko.test',
    readyAt: now,
    expiresAt: now + 3600_000,
  }));
  const legacyPool = makePool({}, { secretStore, now: () => now + 4000 });
  assert.equal(await legacyPool.pool.restoreSession(), false);
  assert.equal(await secretStore.has(SESS_KEY), false);

  cliEnv.pool.closeAll('清理', { clearPersisted: false });
  brokerEnv.pool.closeAll('清理', { clearPersisted: false });
  envCommit.pool.closeAll('清理', { clearPersisted: false });
});

test('P1-1（R2）②：等待 postFence 写后校验期间触发取消，绝不一边提示已取消一边残留新令牌', async () => {
  const secretStore = createMemorySecretStore();
  await secretStore.set(PW_KEY, 'pw-saved');

  // 情况 A：首次登录（无历史有效会话），在等待 postFence 时触发取消，存储中绝不能残留新令牌
  let postFenceEnteredResolve;
  const postFenceEntered = new Promise((r) => { postFenceEnteredResolve = r; });
  let releasePostFence;
  let sawSetSession = false;
  const origSet = secretStore.set.bind(secretStore);
  const origGet = secretStore.get.bind(secretStore);
  secretStore.set = async (key, value) => {
    const r = await origSet(key, value);
    if (key.kind === 'session') sawSetSession = true;
    return r;
  };
  secretStore.get = async (key) => {
    if (sawSetSession && key.kind === 'session-fence') {
      sawSetSession = false;
      postFenceEnteredResolve();
      await new Promise((r) => { releasePostFence = r; });
    }
    return origGet(key);
  };

  const envA = makePool({}, { secretStore });
  const ioA = makeIo(['123456'], { end: false });
  const pA = authLogin({
    config: envA.config,
    secretStore,
    pool: envA.pool,
    probeBroker: async () => null,
    input: ioA.input,
    output: ioA.output,
    errOutput: ioA.errOutput,
  });
  await postFenceEntered;
  assert.equal(await origGet(SESS_KEY) !== null, true); // 此时新令牌已被写入等待 postFence 校验
  process.emit('SIGINT');
  secretStore.set = origSet;
  secretStore.get = origGet;
  releasePostFence();
  const resA = await pA;
  assert.equal(resA.status, 'cancelled');
  assert.match(ioA.stdout(), /已取消本次登录/);
  assert.equal(await secretStore.has(SESS_KEY), false);
  assert.equal(envA.pool.hasValidSession(), false);
  envA.pool.closeAll('清理', { clearPersisted: false });

  // 情况 B：--force 登录（存在未注销的原会话 originalRaw），在等待 postFence 校验时取消，必须回滚原会话且绝不残留新令牌
  const baseEnv = makePool({}, { secretStore });
  await baseEnv.pool.ensureLogin();
  const originalRaw = await secretStore.get(SESS_KEY);
  const originalToken = JSON.parse(originalRaw).token;
  baseEnv.pool.closeAll('清理', { clearPersisted: false });

  let postFenceBEnteredResolve;
  const postFenceBEntered = new Promise((r) => { postFenceBEnteredResolve = r; });
  let releasePostFenceB;
  let sawSetB = false;
  secretStore.set = async (key, value) => {
    const r = await origSet(key, value);
    if (key.kind === 'session') sawSetB = true;
    return r;
  };
  secretStore.get = async (key) => {
    if (sawSetB && key.kind === 'session-fence') {
      sawSetB = false;
      postFenceBEnteredResolve();
      await new Promise((r) => { releasePostFenceB = r; });
    }
    return origGet(key);
  };

  const envB = makePool({}, { secretStore });
  const ioB = makeIo(['123456'], { end: false });
  const pB = authLogin({
    config: envB.config,
    secretStore,
    pool: envB.pool,
    probeBroker: async () => null,
    input: ioB.input,
    output: ioB.output,
    errOutput: ioB.errOutput,
    force: true,
  });
  await postFenceBEntered;
  process.emit('SIGINT');
  secretStore.set = origSet;
  secretStore.get = origGet;
  releasePostFenceB();
  const resB = await pB;
  assert.equal(resB.status, 'cancelled');
  assert.match(ioB.stdout(), /已取消本次登录/);
  const restoredRaw = await secretStore.get(SESS_KEY);
  assert.equal(restoredRaw, originalRaw);
  assert.equal(JSON.parse(restoredRaw).token, originalToken);
  envB.pool.closeAll('清理', { clearPersisted: false });
});

test('P2-1（R2）：TTY setRawMode(true) 失败立即中止且不泄露输入；提交/结束前先停监听收键再恢复 setRawMode(false)', async () => {
  const secretStore = createMemorySecretStore();
  await secretStore.set(PW_KEY, 'pw-saved');

  // 1. TTY setRawMode(true) 抛错：立即中止读取、取消挑战且零读取/零回显后续输入
  const failInput = new PassThrough();
  failInput.isTTY = true;
  failInput.setRawMode = (enable) => {
    if (enable) throw new Error('ENOTTY raw failed');
  };
  failInput.write('654321\n');
  let failOut = '';
  let failErr = '';
  const failEnv = makePool({}, { secretStore });
  await assert.rejects(
    authLogin({
      config: failEnv.config,
      secretStore,
      pool: failEnv.pool,
      probeBroker: async () => null,
      input: failInput,
      output: { write(c) { failOut += String(c); return true; } },
      errOutput: { write(c) { failErr += String(c); return true; } },
    }),
    /无法开启终端无回显模式/,
  );
  assert.equal(failEnv.pool.challenges.size, 0);
  assert.doesNotMatch(failOut + failErr, /654321/);
  assert.equal(failInput.listenerCount('data'), 0);

  // 2. TTY 缺少 setRawMode 方法：同样立即失败并取消挑战
  const missingRawInput = new PassThrough();
  missingRawInput.isTTY = true;
  missingRawInput.write('654321\n');
  const missEnv = makePool({}, { secretStore });
  await assert.rejects(
    authLogin({
      config: missEnv.config,
      secretStore,
      pool: missEnv.pool,
      probeBroker: async () => null,
      input: missingRawInput,
      output: { write() { return true; } },
      errOutput: { write() { return true; } },
    }),
    /不支持 setRawMode/,
  );
  assert.equal(missEnv.pool.challenges.size, 0);

  // 3. 提交期间先停止监听收键（off:data + pause），再恢复 setRawMode(false)，且提交期写入输入被忽略
  const events = [];
  const ordInput = new PassThrough();
  ordInput.isTTY = true;
  let resolveRawOn;
  const rawOn = new Promise((r) => { resolveRawOn = r; });
  ordInput.setRawMode = (flag) => {
    events.push(`setRaw:${Boolean(flag)}`);
    if (flag) resolveRawOn();
  };
  const origOff = ordInput.off.bind(ordInput);
  ordInput.off = (ev, fn) => {
    events.push(`off:${ev}`);
    return origOff(ev, fn);
  };
  const origPause = ordInput.pause.bind(ordInput);
  ordInput.pause = () => {
    events.push('pause');
    return origPause();
  };

  let submitEnteredResolve;
  const submitEntered = new Promise((r) => { submitEnteredResolve = r; });
  let releaseSubmit;
  const ordEnv = makePool({}, { secretStore });
  const origComplete = ordEnv.api.completeMfaLogin.bind(ordEnv.api);
  ordEnv.api.completeMfaLogin = async (...args) => {
    submitEnteredResolve();
    await new Promise((r) => { releaseSubmit = r; });
    return origComplete(...args);
  };

  let ordOut = '';
  let ordErr = '';
  const pOrd = authLogin({
    config: ordEnv.config,
    secretStore,
    pool: ordEnv.pool,
    probeBroker: async () => null,
    input: ordInput,
    output: { write(c) { ordOut += String(c); return true; } },
    errOutput: { write(c) { ordErr += String(c); return true; } },
  });

  await rawOn;
  ordInput.write('123456\r');
  await submitEntered;
  // 验证顺序：在进入提交前，off:data 与 pause 严格早于 setRaw:false
  const offDataIdx = events.indexOf('off:data');
  const pauseIdx = events.indexOf('pause');
  const rawFalseIdx = events.indexOf('setRaw:false');
  assert.ok(offDataIdx >= 0 && pauseIdx >= 0 && rawFalseIdx >= 0);
  assert.ok(offDataIdx < rawFalseIdx);
  assert.ok(pauseIdx < rawFalseIdx);
  // 提交期回显已恢复，向 input 写入额外按键应完全被忽略
  ordInput.write('999999\r');
  releaseSubmit();
  const ordRes = await pOrd;
  assert.equal(ordRes.status, 'authenticated');
  assert.doesNotMatch(ordOut + ordErr, /999999|123456/);
  ordEnv.pool.closeAll('清理', { clearPersisted: false });
});

test('P2-2（R2）：等待输入期间收到进程 SIGINT 立即退出并彻底清理所有监听器', async () => {
  const secretStore = createMemorySecretStore();
  await secretStore.set(PW_KEY, 'pw-saved');

  const input = new PassThrough();
  input.isTTY = true;
  const rawHistory = [];
  let resolveRaw;
  const waitingAsk = new Promise((r) => { resolveRaw = r; });
  input.setRawMode = (flag) => {
    rawHistory.push(Boolean(flag));
    if (flag) resolveRaw();
  };

  const beforeSigintCount = process.listenerCount('SIGINT');
  const { pool, config } = makePool({}, { secretStore });
  let out = '';
  const t0 = Date.now();
  const p = authLogin({
    config,
    secretStore,
    pool,
    probeBroker: async () => null,
    input,
    output: { write(c) { out += String(c); return true; } },
    errOutput: { write() { return true; } },
    force: true,
  });

  await waitingAsk;
  assert.equal(process.listenerCount('SIGINT'), beforeSigintCount + 1);
  assert.equal(input.listenerCount('data'), 1);

  process.emit('SIGINT');
  const res = await p;
  assert.ok(Date.now() - t0 < 500);
  assert.equal(res.status, 'cancelled');
  assert.equal(pool.challenges.size, 0);
  assert.match(out, /已取消本次登录/);
  assert.deepEqual(rawHistory, [true, false]);

  // 确认零监听器泄漏
  assert.equal(process.listenerCount('SIGINT'), beforeSigintCount);
  assert.equal(input.listenerCount('data'), 0);
  assert.equal(input.listenerCount('SIGINT'), 0);
  assert.equal(input.listenerCount('end'), 0);
  assert.equal(input.listenerCount('close'), 0);
  pool.closeAll('清理', { clearPersisted: false });
});

test('auth login：交互 TTY 下立即输出进度提示，非 TTY 下不输出 TTY 进度文案', async () => {
  const secretStore = createMemorySecretStore();
  await secretStore.set(PW_KEY, 'pw-saved');
  let now = 5_000_000;

  // 1. 交互 TTY 下已有有效持久化登录态：立即输出检查进度后短路
  const seed = makePool({}, { secretStore, now: () => now });
  await seed.pool.ensureLogin();
  seed.pool.closeAll('清理', { clearPersisted: false });

  let ttyOut1 = '';
  const env1 = makePool({}, { secretStore, now: () => now + 10_000 });
  const r1 = await authLogin({
    config: env1.config,
    secretStore,
    api: env1.api,
    probeBroker: async () => null,
    input: makeIo().input,
    output: { isTTY: true, write(c) { ttyOut1 += String(c); return true; } },
    errOutput: { isTTY: true, write() { return true; } },
    now: () => now + 10_000,
  });
  assert.equal(r1.status, 'already_authenticated');
  assert.equal(r1.source, 'secret_store');
  assert.equal(env1.api.logins, 0);
  assert.ok(ttyOut1.startsWith('正在检查登录态并连接 JumpServer...\n'));
  assert.match(ttyOut1, /无需重新登录/);

  // 2. 交互 TTY 下命中运行中 broker：同样先输出检查进度再短路
  let ttyOut2 = '';
  const env2 = makePool({}, { secretStore: createMemorySecretStore(), now: () => now + 20_000 });
  const r2 = await authLogin({
    config: env2.config,
    secretStore: createMemorySecretStore(),
    api: env2.api,
    probeBroker: async () => ({ expiresAt: new Date(now + 3600_000).toISOString(), remainingMinutes: 60 }),
    input: makeIo().input,
    output: { isTTY: true, write(c) { ttyOut2 += String(c); return true; } },
    errOutput: { isTTY: true, write() { return true; } },
    now: () => now + 20_000,
  });
  assert.equal(r2.status, 'already_authenticated');
  assert.equal(r2.source, 'broker');
  assert.ok(ttyOut2.startsWith('正在检查登录态并连接 JumpServer...\n'));
  assert.match(ttyOut2, /运行中的 broker/);

  // 3. 交互 TTY 下 --force：输出发起验证与提交保存进度
  let ttyOut3 = '';
  const input3 = new PassThrough();
  input3.isTTY = true;
  let resolveRaw3;
  const raw3 = new Promise((r) => { resolveRaw3 = r; });
  input3.setRawMode = (flag) => { if (flag) resolveRaw3(); };
  const env3 = makePool({}, { secretStore, now: () => now + 30_000 });
  const p3 = authLogin({
    config: env3.config,
    secretStore,
    pool: env3.pool,
    probeBroker: async () => null,
    input: input3,
    output: { isTTY: true, write(c) { ttyOut3 += String(c); return true; } },
    errOutput: { isTTY: true, write() { return true; } },
    force: true,
    now: () => now + 30_000,
  });
  await raw3;
  input3.write('123456\r');
  const r3 = await p3;
  assert.equal(r3.status, 'authenticated');
  assert.match(ttyOut3, /正在连接 JumpServer 并发起 MFA 验证\.\.\./);
  assert.match(ttyOut3, /已发起 OTP 挑战/);
  assert.match(ttyOut3, /正在验证动态码并保存登录态\.\.\./);
  assert.match(ttyOut3, /登录成功，已加密持久化/);
  env3.pool.closeAll('清理', { clearPersisted: false });

  // 4. 非 TTY 输出（output.isTTY=false）：不输出 TTY 进度文案
  const ioNonTty = makeIo(['123456'], { end: false });
  const env4 = makePool({}, { secretStore, now: () => now + 40_000 });
  const r4 = await authLogin({
    config: env4.config,
    secretStore,
    pool: env4.pool,
    probeBroker: async () => null,
    input: ioNonTty.input,
    output: ioNonTty.output,
    errOutput: ioNonTty.errOutput,
    force: true,
    now: () => now + 40_000,
  });
  assert.equal(r4.status, 'authenticated');
  assert.doesNotMatch(ioNonTty.stdout() + ioNonTty.stderr(), /正在检查登录态|正在连接 JumpServer|正在验证动态码/);
  env4.pool.closeAll('清理', { clearPersisted: false });
});

test('auth login 启动优化：消除重复 restoreSession 与双次解密，Windows DPAPI 显著减少 PowerShell 启动次数', async (t) => {
  // 1. 内存凭据库统计 secretStore.get 调用次数：确认无重复 restoreSession 与双次读取 session
  {
    const secretStore = createMemorySecretStore();
    await secretStore.set(PW_KEY, 'pw-saved');
    let now = 6_000_000;

    // 1a. 冷启动登录（无已有 session）：发起挑战前 session 读取 0 次、password 读取仅 1 次
    const getCountsCold = new Map();
    const origGet = secretStore.get.bind(secretStore);
    secretStore.get = async (key) => {
      getCountsCold.set(key.kind, (getCountsCold.get(key.kind) ?? 0) + 1);
      return origGet(key);
    };
    const coldEnv = makePool({}, { secretStore, now: () => now });
    let countsBeforeOtp = null;
    const origStart = coldEnv.api.startMfaLogin.bind(coldEnv.api);
    coldEnv.api.startMfaLogin = async (...args) => {
      const r = await origStart(...args);
      countsBeforeOtp = Object.fromEntries(getCountsCold);
      return r;
    };
    const coldIo = makeIo(['123456'], { end: false });
    const coldRes = await authLogin({
      config: coldEnv.config,
      secretStore,
      pool: coldEnv.pool,
      probeBroker: async () => null,
      input: coldIo.input,
      output: coldIo.output,
      errOutput: coldIo.errOutput,
      now: () => now,
    });
    assert.equal(coldRes.status, 'authenticated');
    assert.equal(countsBeforeOtp.session ?? 0, 0);
    assert.equal(countsBeforeOtp.password, 1);
    coldEnv.pool.closeAll('清理', { clearPersisted: false });

    // 1b. 已有有效持久化登录态短路：session 仅解密读取 1 次（非 2/3 次）
    const getCountsWarm = new Map();
    secretStore.get = async (key) => {
      getCountsWarm.set(key.kind, (getCountsWarm.get(key.kind) ?? 0) + 1);
      return origGet(key);
    };
    const warmEnv = makePool({}, { secretStore, now: () => now + 10_000 });
    const warmIo = makeIo();
    const warmRes = await authLogin({
      config: warmEnv.config,
      secretStore,
      api: warmEnv.api,
      probeBroker: async () => null,
      input: warmIo.input,
      output: warmIo.output,
      errOutput: warmIo.errOutput,
      now: () => now + 10_000,
    });
    assert.equal(warmRes.status, 'already_authenticated');
    assert.equal(getCountsWarm.get('session'), 1);
    assert.equal(getCountsWarm.get('session-fence'), 1);
    assert.equal(getCountsWarm.get('password') ?? 0, 0);
  }

  // 2. Windows DPAPI 后端统计模拟 PowerShell 调用次数
  {
    const dir = mkdtempSync(join(tmpdir(), 'jms-dpapi-perf-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    let psCalls = 0;
    const exec = async (_file, args, opts = {}) => {
      psCalls++;
      const script = String(args[args.length - 1] ?? '');
      const entropy = String(opts?.env?.JMS_MCP_ENTROPY ?? '');
      const input = String(opts?.input ?? '');
      if (script.includes('ProtectedData]::Protect')) {
        const cipher = Buffer.from(`MOCK_DPAPI:${entropy}:${input}`, 'utf8').toString('base64');
        return { ok: true, code: 0, stdout: cipher, stderr: '' };
      }
      if (script.includes('ProtectedData]::Unprotect')) {
        const decoded = Buffer.from(input.trim(), 'base64').toString('utf8');
        const prefix = `MOCK_DPAPI:${entropy}:`;
        if (!decoded.startsWith(prefix)) return { ok: false, code: 1, stdout: '', stderr: 'bad entropy' };
        return { ok: true, code: 0, stdout: decoded.slice(prefix.length), stderr: '' };
      }
      throw new Error(`unexpected script: ${script}`);
    };
    const dpapiStore = createWindowsDpapiStore({ dir, exec });
    await dpapiStore.set(PW_KEY, 'pw-saved');

    // 2a. 冷启动：发起挑战前仅 1 次 PS（解 password），提交登录后总计 2 次 PS（+ 加密 session）
    let now = 7_000_000;
    psCalls = 0;
    const envCold = makePool({}, { secretStore: dpapiStore, now: () => now });
    let psBeforeOtp = null;
    const origStart = envCold.api.startMfaLogin.bind(envCold.api);
    envCold.api.startMfaLogin = async (...args) => {
      const r = await origStart(...args);
      psBeforeOtp = psCalls;
      return r;
    };
    const ioCold = makeIo(['123456'], { end: false });
    const rCold = await authLogin({
      config: envCold.config,
      secretStore: dpapiStore,
      pool: envCold.pool,
      probeBroker: async () => null,
      input: ioCold.input,
      output: ioCold.output,
      errOutput: ioCold.errOutput,
      now: () => now,
    });
    assert.equal(rCold.status, 'authenticated');
    assert.equal(psBeforeOtp, 1);
    assert.equal(psCalls, 2);
    envCold.pool.closeAll('清理', { clearPersisted: false });

    // 2b. 已有有效登录态短路：仅 1 次 PS（解 session）
    psCalls = 0;
    const envWarm = makePool({}, { secretStore: dpapiStore, now: () => now + 10_000 });
    const rWarm = await authLogin({
      config: envWarm.config,
      secretStore: dpapiStore,
      api: envWarm.api,
      probeBroker: async () => null,
      input: makeIo().input,
      output: makeIo().output,
      errOutput: makeIo().errOutput,
      now: () => now + 10_000,
    });
    assert.equal(rWarm.status, 'already_authenticated');
    assert.equal(psCalls, 1);

    // 2c. 已有会话已过期：清理旧会话 + 发起挑战前仅 2 次 PS（解旧 session + 解 password），完成后 3 次 PS
    psCalls = 0;
    const expiredNow = now + envWarm.config.ttlMs + 10_000;
    const envExp = makePool({}, { secretStore: dpapiStore, now: () => expiredNow });
    let psBeforeOtpExp = null;
    const origStartExp = envExp.api.startMfaLogin.bind(envExp.api);
    envExp.api.startMfaLogin = async (...args) => {
      const r = await origStartExp(...args);
      psBeforeOtpExp = psCalls;
      return r;
    };
    const ioExp = makeIo(['123456'], { end: false });
    const rExp = await authLogin({
      config: envExp.config,
      secretStore: dpapiStore,
      pool: envExp.pool,
      probeBroker: async () => null,
      input: ioExp.input,
      output: ioExp.output,
      errOutput: ioExp.errOutput,
      now: () => expiredNow,
    });
    assert.equal(rExp.status, 'authenticated');
    assert.equal(psBeforeOtpExp, 2);
    assert.equal(psCalls, 3);
    envExp.pool.closeAll('清理', { clearPersisted: false });
  }
});

test('--otp-stdin：缺失、畸形、TTY 和超时在发起挑战前中止，清理输入监听', async () => {
  const secretStore = createMemorySecretStore();
  await secretStore.set(PW_KEY, 'pw-saved');
  const { config, pool, api } = makePool({}, { secretStore });
  for (const [line, expected] of [
    ['', /缺少/], ['12345', /格式/], [' 123456', /格式/], ['12\b3456', /格式/],
    ['1234567', /格式/], ['123456\r', /格式/], [null, /超时/], ['TTY', /拒绝从终端/],
  ]) {
    const io = makeIo([], { end: false });
    if (line === 'TTY') io.input.isTTY = true;
    else if (line !== null) io.input.end(line);
    await assert.rejects(authLogin({
      config, pool, secretStore, ...io, otpStdin: true, probeBroker: async () => null, stepTimeoutMs: 50,
    }), expected);
    for (const event of ['data', 'end', 'close', 'error']) assert.equal(io.input.listenerCount(event), 0);
    assert.equal(io.stdout() + io.stderr(), '');
  }
  assert.equal(api.logins, 0);
  assert.equal(pool.challenges.size, 0);
  assert.equal(await secretStore.has(ATTEMPT_KEY), false);
});

test('--otp-stdin：分块 CRLF 不等 EOF，失败只试一次、清理挑战并隐藏服务端回传内容', async () => {
  for (const failure of ['retry', 'error', 'timeout']) {
    const secretStore = createMemorySecretStore();
    await secretStore.set(PW_KEY, 'pw-saved');
    const { config, pool, api } = makePool({}, { secretStore });
    const io = makeIo([], { end: false });
    for (const part of ['00', '1234\r', '\n', '123456\n']) io.input.write(part);
    let attempts = 0;
    api.completeMfaLogin = async (_user, password, _state, code) => {
      attempts++;
      assert.equal(code, '001234');
      if (failure === 'timeout') return new Promise(() => {});
      throw Object.assign(new Error(`MFA 验证失败: ${password} ${code}`), {
        status: failure === 'retry' ? 400 : 500, code: 'ETIMEDOUT',
      });
    };
    await assert.rejects(authLogin({
      config, pool, secretStore, ...io, otpStdin: true, force: true, stepTimeoutMs: 50,
      probeBroker: async () => assert.fail('--force 不应探测 broker'),
    }), e => {
      assert.match(e.message, failure === 'timeout' ? /超时/ : /未重试/);
      assert.doesNotMatch(e.message + io.stdout() + io.stderr(), /001234|pw-saved|123456/);
      return true;
    });
    assert.equal(attempts, 1);
    assert.equal(pool.challenges.size, 0);
    assert.equal(await secretStore.has(SESS_KEY), false);
  }
});

test('--otp-stdin：活跃 broker 无需碰凭据库或消费输入，过期 broker 不采信', async () => {
  const secretStore = createMemorySecretStore();
  const { config, pool } = makePool({}, { secretStore });
  const io = makeIo(['001234'], { end: false });
  const login = expiresAt => authLogin({
    config, pool, secretStore, ...io, otpStdin: true,
    probeBroker: async () => ({ expiresAt: new Date(expiresAt).toISOString() }),
  });
  const reads = [];
  const has = secretStore.has.bind(secretStore);
  secretStore.has = key => { reads.push(key.kind); return has(key); };
  assert.equal((await login(Date.now() + 60_000)).source, 'broker');
  assert.deepEqual(reads, []);
  await assert.rejects(login(Date.now() - 1), /auth save/);
  assert.equal(io.input.readableLength, 7);
});
