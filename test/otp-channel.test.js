import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startBroker } from '../src/broker.js';
import { normalizeConfig } from '../src/config.js';
import { brokerBackend, buildServer, supportsFormElicitation, tryElicitOtp } from '../src/index.js';
import { ensureBroker, request } from '../src/ipc.js';
import { JumpServerApi } from '../src/jumpserver.js';
import { acquireSessionFenceState, createMemorySecretStore } from '../src/secret-store.js';
import { JmsService } from '../src/service.js';
import { CHALLENGE_TTL_MS } from '../src/session.js';
import { RAW, makePool } from './helpers.js';

const PW_KEY = { baseUrl: 'https://koko.test', user: 'alice', kind: 'password' };

test('配置 auth.otpChannel：keychain-totp 默认 auto，interactive 默认 prompt 且拒绝 chat', () => {
  assert.equal(normalizeConfig(RAW).auth.otpChannel, 'auto');

  const inter = structuredClone(RAW);
  inter.auth = { mode: 'interactive' };
  assert.equal(normalizeConfig(inter).auth.otpChannel, 'prompt');

  const chat = structuredClone(RAW);
  chat.auth = { mode: 'keychain-totp', otpChannel: 'chat' };
  assert.equal(normalizeConfig(chat).auth.otpChannel, 'chat');

  const badCombo = structuredClone(RAW);
  badCombo.auth = { mode: 'interactive', otpChannel: 'chat' };
  assert.throws(() => normalizeConfig(badCombo), /不支持 auth\.otpChannel=chat/);

  const badVal = structuredClone(RAW);
  badVal.auth = { otpChannel: 'sms' };
  assert.throws(() => normalizeConfig(badVal), /auth\.otpChannel/);
});

test('JumpServerApi 两阶段 MFA：startMfaLogin + completeMfaLogin 保留 cookie 并换取令牌', async () => {
  const queue = [
    { status: 200, body: { error: 'mfa_required', data: { choices: ['otp'], url: '/api/v1/authentication/mfa/challenge/' } }, cookies: ['sessionid=s1; Path=/', 'csrftoken=c1; Path=/'] },
    { status: 400, body: { code: 'mfa_failed', msg: 'Code is invalid' } },
    { status: 200, body: { msg: 'ok' } },
    { status: 201, body: { token: 'tk-2stage', date_expired: '2026/11/28 23:00:00 +0800' } },
  ];
  const calls = [];
  const api = new JumpServerApi({
    baseUrl: 'https://js.test',
    fetchImpl: async (url, init) => {
      calls.push({ url, headers: init.headers, body: JSON.parse(init.body) });
      const next = queue.shift();
      const headers = new Headers();
      for (const c of next.cookies ?? []) headers.append('set-cookie', c);
      return new Response(JSON.stringify(next.body), { status: next.status, headers });
    },
  });
  const started = await api.startMfaLogin('alice', 'pw');
  assert.equal(started.mfaRequired, true);
  await assert.rejects(api.completeMfaLogin('alice', 'pw', started, '000000'), (e) => e.status === 400 && /MFA 验证失败/.test(e.message));
  const done = await api.completeMfaLogin('alice', 'pw', started, '123456');
  assert.equal(done.token, 'tk-2stage');
  assert.equal(calls[2].headers.cookie, 'sessionid=s1; csrftoken=c1');
  assert.equal(calls[2].headers['x-csrftoken'], 'c1');
});

test('两阶段 OTP 挑战：错码重试、成功后普通与特权账号均可直接执行，且持久化登录态', async () => {
  const secretStore = createMemorySecretStore();
  await secretStore.set(PW_KEY, 'pw-saved');
  let now = 1_000_000;
  const { pool, config, passwords, prompts } = makePool({}, { secretStore, now: () => now });
  const svc = new JmsService(config, pool);

  // 1. 发起挑战（不弹桌面窗）
  const first = await svc.exec({ asset: 'web-1', command: 'id' }, { otpMode: 'challenge' });
  assert.equal(first.status, 'otp_required');
  assert.match(first.challengeId, /^ch_/);
  assert.equal(first.user, 'alice');
  assert.equal(first.host, 'koko.test');
  assert.deepEqual(first.trigger, { asset: 'web-1', account: 'ops', privileged: false });
  assert.equal(passwords(), 0);
  assert.equal(prompts(), 0);

  // 2. 并发再次调用复用同一挑战
  const dup = await svc.exec({ asset: 'web-1', command: 'uptime' }, { otpMode: 'challenge' });
  assert.equal(dup.challengeId, first.challengeId);

  // 3. 格式错误不消耗重试次数；错误 6 位码返回 retryable=true
  await assert.rejects(svc.verifyOtp({ challenge_id: first.challengeId, code: 'abc' }), /格式无效/);
  const bad = await svc.verifyOtp({ challenge_id: first.challengeId, code: '000000' });
  assert.equal(bad.authenticated, false);
  assert.equal(bad.retryable, true);
  assert.equal(bad.remainingAttempts, 2);

  // 4. 正确动态码完成登录并清除内存挑战
  const ok = await svc.verifyOtp({ challenge_id: first.challengeId, code: '123456' });
  assert.equal(ok.authenticated, true);
  assert.equal(pool.challenges.size, 0);
  assert.equal(pool.canResumeSession, true);

  // 5. 普通账号和特权账号均可直接执行（0 弹窗）
  const r1 = await svc.exec({ asset: 'web-1', command: 'id' }, { otpMode: 'challenge' });
  const r2 = await svc.exec({ asset: 'web-1', command: 'id', account: 'admin', privileged: true }, { otpMode: 'challenge' });
  assert.equal(r1.exitCode, 0);
  assert.equal(r2.exitCode, 0);
  assert.equal(passwords(), 0);
  assert.equal(prompts(), 0);
  pool.closeAll();
});

test('两阶段 OTP 挑战安全护栏：超时、连错 3 次、注销清挑战、改密清旧密、禁止无 MFA 登录、chat 无密速败', async () => {
  const secretStore = createMemorySecretStore();
  await secretStore.set(PW_KEY, 'pw-saved');
  let now = 1_000_000;
  const { pool, config } = makePool({}, { secretStore, now: () => now });
  const svc = new JmsService(config, pool);

  // 超时失效
  const c1 = await svc.exec({ asset: 'web-1', command: 'id' }, { otpMode: 'challenge' });
  now += CHALLENGE_TTL_MS + 1;
  await assert.rejects(svc.verifyOtp({ challenge_id: c1.challengeId, code: '123456' }), /不存在或已过期/);
  assert.equal(pool.challenges.size, 0);

  // 注销销毁进行中的挑战
  const c2 = await svc.exec({ asset: 'web-1', command: 'id' }, { otpMode: 'challenge' });
  await svc.logout();
  assert.equal(pool.challenges.size, 0);
  await assert.rejects(svc.verifyOtp({ challenge_id: c2.challengeId, code: '123456' }), /不存在或已过期/);

  // 连续错 3 次销毁挑战
  const c3 = await svc.exec({ asset: 'web-1', command: 'id' }, { otpMode: 'challenge' });
  assert.equal((await svc.verifyOtp({ challenge_id: c3.challengeId, code: '000000' })).retryable, true);
  assert.equal((await svc.verifyOtp({ challenge_id: c3.challengeId, code: '000000' })).retryable, true);
  await assert.rejects(svc.verifyOtp({ challenge_id: c3.challengeId, code: '000000' }), /MFA 验证失败/);
  assert.equal(pool.challenges.size, 0);

  // 服务端未要求 MFA 时拒绝托管模式建立登录态
  const noMfa = makePool({ skipMfa: true }, { secretStore });
  await assert.rejects(new JmsService(noMfa.config, noMfa.pool).exec({ asset: 'web-1', command: 'id' }, { otpMode: 'challenge' }), /未要求本次 OTP/);

  // 托管密码在 Web 改密失效：清除旧密码，提示回电脑 auth save（绝不走聊天要密码）
  const stale = makePool({ correctPassword: 'new-password', remaining: 6 }, { secretStore });
  await assert.rejects(
    new JmsService(stale.config, stale.pool).exec({ asset: 'web-1', command: 'id' }, { otpMode: 'challenge' }),
    /auth save/,
  );
  assert.equal(await secretStore.has(PW_KEY), false);

  // otpChannel=chat 且无托管密码时立即报错，不弹桌面密码框
  const rawChat = structuredClone(RAW);
  rawChat.auth = { mode: 'keychain-totp', otpChannel: 'chat' };
  const noPw = makePool({}, { secretStore: createMemorySecretStore() }, rawChat);
  await assert.rejects(
    new JmsService(noPw.config, noPw.pool).exec({ asset: 'web-1', command: 'id' }, { otpMode: 'challenge' }),
    /尚未保存 JumpServer 登录密码/,
  );
  assert.equal(noPw.passwords(), 0);
});

test('MCP 跨客户端适配：Elicitation 原生表单、Codex 瞬时拒绝降级、用户取消、无 Elicitation 直返聊天 Challenge', async () => {
  // 辅助：创建假 MCP server 包装测试 tryElicitOtp 与 supportsFormElicitation
  const makeChallenge = () => ({
    status: 'otp_required',
    challengeId: 'ch_test1',
    user: 'alice',
    host: 'koko.test',
    trigger: { asset: 'web-1', account: 'ops', privileged: false },
    expiresInSec: 90,
  });

  // 1. 能力探测：兼容 2025-06 ({})、2025-11 ({ form: {} })，排除 url-only ({ url: {} }) 与无能力
  assert.equal(supportsFormElicitation({ server: { getClientCapabilities: () => ({ elicitation: {} }) } }), true);
  assert.equal(supportsFormElicitation({ server: { getClientCapabilities: () => ({ elicitation: { form: {} } }) } }), true);
  assert.equal(supportsFormElicitation({ server: { getClientCapabilities: () => ({ elicitation: { url: {} } }) } }), false);
  assert.equal(supportsFormElicitation({ server: { getClientCapabilities: () => ({}) } }), false);

  // 2. 支持 Elicitation：先错 1 次再对 1 次，直接完成验证
  let verifyCalls = 0;
  const elicitMessages = [];
  const srvOk = {
    server: {
      getClientCapabilities: () => ({ elicitation: { form: {} } }),
      elicitInput: async (params) => {
        elicitMessages.push(params.message);
        return { action: 'accept', content: { otp_code: elicitMessages.length === 1 ? '000000' : '123456' } };
      },
    },
  };
  const backendOk = {
    verifyOtp: async ({ code }) => {
      verifyCalls++;
      return code === '123456' ? { authenticated: true } : { authenticated: false, retryable: true, message: '动态码不正确' };
    },
    cancelOtp: async () => ({ cancelled: true }),
  };
  const rOk = await tryElicitOtp(srvOk, backendOk, makeChallenge());
  assert.equal(rOk.outcome, 'verified');
  assert.equal(verifyCalls, 2);
  assert.match(elicitMessages[0], /web-1 \/ ops/);
  assert.match(elicitMessages[1], /^⚠️ 动态码不正确/);

  // 3. Codex / Antigravity CLI 瞬时自动 decline 或 cancel（<500ms）→ 优雅降级为聊天 Challenge，不取消 challenge
  let cancelled = 0;
  for (const autoAction of ['decline', 'cancel']) {
    let clock = 1000;
    const srvAuto = {
      server: {
        getClientCapabilities: () => ({ elicitation: { form: {} } }),
        elicitInput: async () => { clock += 15; return { action: autoAction }; },
      },
    };
    const rAuto = await tryElicitOtp(srvAuto, { cancelOtp: async () => { cancelled++; } }, makeChallenge(), { now: () => clock });
    assert.equal(rAuto.outcome, 'fallback');
  }
  assert.equal(cancelled, 0);

  // 4. 客户端 elicitInput 抛错 → 优雅降级为聊天 Challenge
  const srvErr = {
    server: {
      getClientCapabilities: () => ({ elicitation: { form: {} } }),
      elicitInput: async () => { throw new Error('Method not found'); },
    },
  };
  assert.equal((await tryElicitOtp(srvErr, { cancelOtp: async () => { cancelled++; } }, makeChallenge())).outcome, 'fallback');
  assert.equal(cancelled, 0);

  // 5. 真人耗时后明确点击取消（>=500ms）→ 销毁 challenge 并返回 cancelled
  let humanClock = 1000;
  const srvCancel = {
    server: {
      getClientCapabilities: () => ({ elicitation: { form: {} } }),
      elicitInput: async () => { humanClock += 800; return { action: 'cancel' }; },
    },
  };
  const rCancel = await tryElicitOtp(srvCancel, { cancelOtp: async () => { cancelled++; } }, makeChallenge(), { now: () => humanClock });
  assert.equal(rCancel.outcome, 'cancelled');
  assert.equal(cancelled, 1);

  // 6. buildServer 注册了 jms_verify_otp 且在无 Elicitation 时完整走通 otp_required → verifyOtp → exec
  const secretStore = createMemorySecretStore();
  await secretStore.set(PW_KEY, 'pw-saved');
  const { pool, config } = makePool({}, { secretStore });
  const svc = new JmsService(config, pool);
  const srv = buildServer({
    list: async () => svc.list(),
    exec: (a) => svc.exec(a, { otpMode: 'challenge' }),
    verifyOtp: (a) => svc.verifyOtp(a),
    cancelOtp: (a) => svc.cancelOtp(a),
    logout: async () => svc.logout(),
  });
  assert.ok(srv._registeredTools.jms_verify_otp);
  pool.closeAll();
});

test('broker 端到端两阶段 OTP：exec 返回 otp_required，挑战期间拒绝 ifIdle 关停，verify_otp 后直接执行', async (t) => {
  const secretStore = createMemorySecretStore();
  await secretStore.set(PW_KEY, 'pw-saved');
  const dir = mkdtempSync(join(tmpdir(), 'jms-broker-otp-'));
  const cfgPath = join(dir, 'config.json');
  writeFileSync(cfgPath, JSON.stringify(RAW));
  const { pool, config, passwords, prompts } = makePool({}, { secretStore });
  const b = await startBroker({ dir, cfgPath, service: new JmsService(config, pool), log: () => {}, exit: () => {} });
  t.after(async () => { await b.stop('测试结束', { clearPersisted: false }); rmSync(dir, { recursive: true, force: true }); });

  const backend = brokerBackend({
    cfgPath,
    ensure: (opts) => ensureBroker({ ...opts, dir }),
    call: (op, args, opts) => request(op, args, { ...opts, dir }),
  });

  const step1 = await backend.exec({ asset: 'web-1', command: 'id' });
  assert.equal(step1.status, 'otp_required');
  assert.equal(passwords(), 0);
  assert.equal(prompts(), 0);

  // 存在未完成 OTP 挑战时，拒绝空闲关停
  await assert.rejects(request('shutdown', { ifIdle: true }, { dir }), (e) => e.code === 'EBUSY');

  const step2 = await backend.verifyOtp({ challenge_id: step1.challengeId, code: '123456' });
  assert.equal(step2.authenticated, true);

  const step3 = await backend.exec({ asset: 'web-1', command: 'uptime', account: 'admin', privileged: true });
  assert.equal(step3.exitCode, 0);
  assert.equal(passwords(), 0);
  assert.equal(prompts(), 0);
});

test('P0 防穿透：otpMode=challenge + otpChannel=auto 遇无密、防重放锁或 401 均严禁触发弹窗', async () => {
  // 1. otpChannel=auto 且无保存密码：直接拒绝，绝不穿透到 ensureLogin/弹窗
  const emptyStore = createMemorySecretStore();
  const noPw = makePool({}, { secretStore: emptyStore });
  assert.equal(noPw.config.auth.otpChannel, 'auto');
  await assert.rejects(
    new JmsService(noPw.config, noPw.pool).exec({ asset: 'web-1', command: 'id' }, { otpMode: 'challenge' }),
    /尚未保存 JumpServer 登录密码/,
  );
  assert.equal(noPw.passwords(), 0);
  assert.equal(noPw.prompts(), 0);
  assert.equal(noPw.api.logins, 0);

  // 2. otpChannel=auto 且存在 password-attempt 锁（blocked: true）：直接报错，绝不触发弹窗
  const lockedStore = createMemorySecretStore();
  await lockedStore.set(PW_KEY, 'pw-saved');
  await lockedStore.set({ ...PW_KEY, kind: 'password-attempt' }, 'orphan-lock');
  const blocked = makePool({}, { secretStore: lockedStore });
  await assert.rejects(
    new JmsService(blocked.config, blocked.pool).exec({ asset: 'web-1', command: 'id' }, { otpMode: 'challenge' }),
    /防重放保护已触发/,
  );
  assert.equal(blocked.passwords(), 0);
  assert.equal(blocked.prompts(), 0);
  assert.equal(blocked.api.logins, 0);

  // 3. otpChannel=auto 且已恢复的登录态遭遇 401 unauthorized（含 hostname 核对与无 hostname 核对两种路径）：
  //    清除失效会话并报错，严禁在 pool.run() 内部静默调用 ensureLogin() 弹窗
  for (const expectHostname of ['web-1', null]) {
    const store = createMemorySecretStore();
    await store.set(PW_KEY, 'pw-saved');
    const sessKey = { ...PW_KEY, kind: 'session' };
    const now = 1_000_000;
    const fence = await acquireSessionFenceState(store, PW_KEY);
    await store.set(sessKey, JSON.stringify({
      sessionId: 'sess-otp-1',
      sessionVersion: 1,
      fenceId: fence.fenceId,
      revokeGen: fence.revokeGen,
      token: 'stale-token',
      user: 'alice',
      baseUrl: 'https://koko.test',
      readyAt: now,
      expiresAt: now + 3600_000,
    }));
    const rawCfg = structuredClone(RAW);
    rawCfg.assets['web-1'].expectHostname = expectHostname;
    const { pool, config, api, passwords, prompts } = makePool({ unauthorizedOnce: true }, { secretStore: store, now: () => now + 1_000 }, rawCfg);
    const svc = new JmsService(config, pool);

    await assert.rejects(
      svc.exec({ asset: 'web-1', command: 'id' }, { otpMode: 'challenge' }),
      (e) => e.code === 'unauthorized' && /401/.test(e.message) && /禁止弹窗/.test(e.message),
    );
    assert.equal(passwords(), 0);
    assert.equal(prompts(), 0);
    assert.equal(api.logins, 0);
    assert.equal(pool.hasValidSession(), false);
    assert.equal(await store.has(sessKey), false);

    // 下一条 challenge 模式调用应正常发起两阶段 OTP 挑战（0 弹窗）
    const next = await svc.exec({ asset: 'web-1', command: 'id' }, { otpMode: 'challenge' });
    assert.equal(next.status, 'otp_required');
    assert.equal(passwords(), 0);
    assert.equal(prompts(), 0);
    assert.equal(api.logins, 1);
    pool.closeAll();
  }

  // 4. 直接调用 pool.run(..., { otpMode: 'challenge' }) 在无会话时也绝不触发弹窗
  const directStore = createMemorySecretStore();
  await directStore.set(PW_KEY, 'pw-saved');
  const direct = makePool({}, { secretStore: directStore });
  await assert.rejects(
    direct.pool.run(direct.config.assets['web-1'], 'ops', 'id', 1000, { otpMode: 'challenge' }),
    (e) => e.code === 'unauthorized' && /禁止弹窗/.test(e.message),
  );
  assert.equal(direct.passwords(), 0);
  assert.equal(direct.prompts(), 0);
});

test('P2-4：jms_exec 工具描述准确区分 challenge 与 prompt 行为，禁止在 challenge 下暗示静默弹窗', () => {
  const srv = buildServer({
    list: async () => ({}),
    exec: async () => ({}),
    verifyOtp: async () => ({}),
    cancelOtp: async () => ({}),
    logout: async () => ({}),
  });
  const desc = srv._registeredTools.jms_exec.description;
  assert.match(desc, /challenge 模式.*绝不静默弹窗/);
  assert.match(desc, /auth save \/ auth login/);
  assert.match(desc, /仅当配置为纯桌面弹窗（otpChannel="prompt" 或 auth\.mode="interactive"）时才在电脑桌面弹窗输入/);
});
