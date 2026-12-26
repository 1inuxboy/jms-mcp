import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter, once } from 'node:events';
import { fstatSync, mkdtempSync, rmSync, statSync, writeFileSync, existsSync } from 'node:fs';
import { connect, createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startBroker } from '../src/broker.js';
import { buildId, endpoint, ensureBroker, lineReader, request, spawnBroker, tokenPath } from '../src/ipc.js';
import { CHALLENGE_IPC_OVERHEAD_MS, brokerBackend, buildServer, inprocessBackend } from '../src/index.js';
import { authLogin } from '../src/auth-login.js';
import { authIdentityOf } from '../src/config.js';
import { acquireSessionFenceState, createMemorySecretStore } from '../src/secret-store.js';
import { JmsService } from '../src/service.js';
import { LOGIN_BUDGET_MS } from '../src/session.js';
import { RAW, makePool } from './helpers.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function setup(t, opts = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'jms-broker-'));
  const cfgPath = join(dir, 'config.json');
  writeFileSync(cfgPath, JSON.stringify(RAW));
  const { pool, config, prompts, passwords, api, clients } = makePool();
  const exits = [];
  const b = await startBroker({
    dir, cfgPath, service: new JmsService(config, pool), log: () => {}, exit: (c) => exits.push(c), ...opts,
  });
  t.after(async () => { await b?.stop('测试结束', { clearPersisted: false }); rmSync(dir, { recursive: true, force: true }); });
  return { dir, cfgPath, b, prompts, passwords, api, clients, exits, pool };
}

test('broker：令牌只有本人可读，错误令牌被拒', async (t) => {
  const { dir, b } = await setup(t);
  if (process.platform !== 'win32') {
    assert.equal(statSync(tokenPath(dir)).mode & 0o777, 0o600);
    assert.equal(statSync(dir).mode & 0o777, 0o700);
  }
  const hello = await request('hello', {}, { dir });
  assert.equal(hello.activeSessions, 0);
  writeFileSync(tokenPath(dir), 'wrong');
  await assert.rejects(request('hello', {}, { dir }), (e) => e.code === 'EAUTH');
  writeFileSync(tokenPath(dir), b.token);
});

test('broker：多个会话共用一次登录（密码和 OTP 各一次），logout 对所有会话生效', async (t) => {
  const { dir, prompts, passwords, api } = await setup(t);
  const args = { asset: 'web-1', command: 'id' };
  // 两个“会话”各自连 broker、并发执行
  const [r1, r2] = await Promise.all([request('exec', args, { dir }), request('exec', args, { dir })]);
  assert.equal(r1.exitCode, 0);
  assert.equal(r2.exitCode, 0);
  assert.equal(passwords(), 1);
  assert.equal(prompts(), 1);
  assert.equal(api.logins, 1);
  const listed = await request('list', {}, { dir });
  assert.equal(listed.activeSessions.length, 1);
  assert.equal((await request('hello', {}, { dir })).sessionExpiresAt, listed.activeSessions[0].expiresAt);
  assert.deepEqual(await request('logout', {}, { dir }), { closed: 1 });
  assert.equal((await request('list', {}, { dir })).activeSessions.length, 0);
});

test('broker：业务错误原样返回，不影响后续请求', async (t) => {
  const { dir } = await setup(t);
  await assert.rejects(request('exec', { asset: 'nope', command: 'id' }, { dir }), /未知资产/);
  await assert.rejects(request('exec', { asset: 'web-1', command: 'id', account: 'admin' }, { dir }), /特权账号/);
  assert.equal((await request('exec', { asset: 'web-1', command: 'id' }, { dir })).exitCode, 0);
});

test('broker：同一目录只允许一个实例', async (t) => {
  const { dir, cfgPath } = await setup(t);
  const exits = [];
  const second = await startBroker({ dir, cfgPath, service: new JmsService(makePool().config, makePool().pool), log: () => {}, exit: (c) => exits.push(c) });
  assert.equal(second, null);
  assert.deepEqual(exits, [0]);
  assert.equal((await request('hello', {}, { dir })).activeSessions, 0); // 原实例仍可用
});

test('broker：有登录态时拒绝 ifIdle 关停，登录态结束且空闲后自动退出', async (t) => {
  const { dir, exits } = await setup(t, { idleExitMs: 50 });
  await request('exec', { asset: 'web-1', command: 'id' }, { dir });
  await assert.rejects(request('shutdown', { ifIdle: true }, { dir }), (e) => e.code === 'EBUSY');
  await sleep(150);
  assert.deepEqual(exits, []); // 有登录态就不退出
  await request('logout', {}, { dir });
  await sleep(200);
  assert.deepEqual(exits, [0]);
  assert.equal(existsSync(tokenPath(dir)), false);
});

test('MCP 后端：broker 跑旧代码且有登录态时提示 stale', async () => {
  const calls = [];
  const backend = brokerBackend({
    cfgPath: '/nonexistent',
    ensure: async () => ({ stale: true }),
    call: async (op, args, opts) => { calls.push({ op, opts }); return { activeSessions: [] }; },
  });
  const r = await backend.list();
  assert.match(r.warning, /旧代码或旧配置/);
  // stale 时 exec 必须拒绝：命令可能发往旧配置的环境，且不能调用 broker
  await assert.rejects(backend.exec({ asset: 'web-1', command: 'id', timeout_sec: 10 }), /旧代码或旧配置/);
  assert.equal(calls.length, 1);
});

test('MCP 后端：broker 指纹一致时 exec 正常转发并带登录预算', async () => {
  const calls = [];
  const backend = brokerBackend({
    cfgPath: '/nonexistent',
    ensure: async () => ({ buildId: 'x' }),
    call: async (op, args, opts) => { calls.push({ op, opts }); return {}; },
  });
  await backend.exec({ asset: 'web-1', command: 'id', timeout_sec: 10 });
  assert.equal(calls[0].opts.timeoutMs, 10_000 + LOGIN_BUDGET_MS);
  assert.equal(calls[0].opts.expectedBuildId, 'x');
});

test('broker：开启 persistSession 时 preserveSession 关停保留登录态，新 broker 零弹窗接管，logout 同步清除', async (t) => {
  const secretStore = createMemorySecretStore();
  const dir = mkdtempSync(join(tmpdir(), 'jms-broker-persist-'));
  const cfgPath = join(dir, 'config.json');
  writeFileSync(cfgPath, JSON.stringify(RAW));
  const first = makePool({}, { secretStore });
  const b1 = await startBroker({
    dir, cfgPath, service: new JmsService(first.config, first.pool), log: () => {}, exit: () => {},
  });
  let replacement;
  const updated = { ...RAW, ttlHours: 2 };
  const second = makePool({}, { secretStore }, updated);
  const startReplacement = async () => {
    replacement = startBroker({
      dir, cfgPath, service: new JmsService(second.config, second.pool), log: () => {}, exit: () => {},
    });
    await replacement;
  };
  t.after(async () => {
    await b1?.stop('测试结束', { clearPersisted: false });
    await (await replacement)?.stop('测试结束', { clearPersisted: false });
    rmSync(dir, { recursive: true, force: true });
  });

  await request('exec', { asset: 'web-1', command: 'id' }, { dir });
  const hello1 = await request('hello', {}, { dir });
  assert.equal(hello1.activeSessions, 1);
  assert.equal(hello1.persistSession, true);
  assert.equal(hello1.authIdentity, authIdentityOf(first.config));

  // 替换实例使用同一测试凭据库。
  writeFileSync(cfgPath, JSON.stringify(updated));
  const hello2 = await ensureBroker({ dir, configPath: cfgPath, start: startReplacement });
  assert.notEqual(hello1.buildId, hello2.buildId);
  assert.equal(hello2.buildId, buildId(cfgPath));
  assert.equal(hello2.canResumeSession, true);
  const list2 = await request('list', {}, { dir });
  assert.equal(list2.activeSessions.length, 1);
  assert.equal(list2.auth.mode, 'keychain-totp');
  assert.equal(list2.auth.savedPassword, true);
  const r = await request('exec', { asset: 'web-1', command: 'uptime' }, { dir });
  assert.equal(r.exitCode, 0);
  assert.equal(second.passwords(), 0);
  assert.equal(second.prompts(), 0);

  // logout 清除内存与持久化登录态
  await request('logout', {}, { dir });
  assert.equal((await request('hello', {}, { dir })).activeSessions, 0);
  assert.equal(await secretStore.has({ baseUrl: 'https://koko.test', user: 'alice', kind: 'session' }), false);
});

test('broker：长驻 MCP 在配置切换用户后拒绝执行，保留原 broker', async (t) => {
  const secretStore = createMemorySecretStore();
  const dir = mkdtempSync(join(tmpdir(), 'jms-broker-stale-'));
  const cfgPath = join(dir, 'config.json');
  writeFileSync(cfgPath, JSON.stringify(RAW));
  const first = makePool({}, { secretStore });
  const b1 = await startBroker({
    dir, cfgPath, service: new JmsService(first.config, first.pool), log: () => {}, exit: () => {},
  });
  t.after(async () => { await b1?.stop('测试结束', { clearPersisted: false }); rmSync(dir, { recursive: true, force: true }); });

  await request('exec', { asset: 'web-1', command: 'id' }, { dir });
  const backend = brokerBackend({
    cfgPath,
    ensure: (opts) => ensureBroker({ ...opts, dir, startTimeoutMs: 250 }),
    call: (op, args, opts) => request(op, args, { ...opts, dir }),
  });
  // MCP 保持运行期间，用户切换配置。
  const changed = structuredClone(RAW);
  changed.user = 'bob';
  writeFileSync(cfgPath, JSON.stringify(changed));

  await assert.rejects(backend.exec({ asset: 'web-1', command: 'id' }), /已拒绝执行/);
  assert.equal((await request('hello', {}, { dir })).activeSessions, 1);
});

test('broker：凭据库初始化期间改配置，握手仍报告实际加载的配置指纹', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'jms-broker-snapshot-'));
  const cfgPath = join(dir, 'config.json');
  writeFileSync(cfgPath, JSON.stringify(RAW));
  const expected = buildId(cfgPath);
  const store = createMemorySecretStore();
  store.has = async () => {
    writeFileSync(cfgPath, JSON.stringify({ ...RAW, user: 'bob' }));
    return false;
  };
  const broker = await startBroker({ dir, cfgPath, secretStore: store, exit: () => {}, log: () => {} });
  t.after(async () => { await broker.stop('测试结束'); rmSync(dir, { recursive: true, force: true }); });
  const hello = await request('hello', {}, { dir });
  assert.equal(hello.buildId, expected);
  assert.notEqual(buildId(cfgPath), expected);
});

test('broker：换新等待期间切换用户，中止原调用', async (t) => {
  const { config, pool } = makePool({}, { secretStore: createMemorySecretStore() });
  const { dir, cfgPath, b } = await setup(t, { service: new JmsService(config, pool) });
  await request('exec', { asset: 'web-1', command: 'id' }, { dir });
  writeFileSync(cfgPath, JSON.stringify({ ...RAW, ttlHours: 2 }));
  b.server.once('close', () => writeFileSync(cfgPath, JSON.stringify({ ...RAW, user: 'bob' })));
  const start = () => assert.fail('配置变化后不应启动新的 broker');
  await assert.rejects(ensureBroker({ dir, configPath: cfgPath, start }), { code: 'ESTALE' });
});

test('broker：不能恢复当前会话时保留原进程', async (t) => {
  const store = createMemorySecretStore();
  const save = store.set;
  store.set = async (key, value) => {
    if (key.kind === 'session') throw new Error('保存失败');
    await save(key, value);
  };
  const { config, pool } = makePool({}, { secretStore: store });
  const { dir, cfgPath } = await setup(t, { service: new JmsService(config, pool) });
  await request('exec', { asset: 'web-1', command: 'id' }, { dir });
  writeFileSync(cfgPath, JSON.stringify({ ...RAW, ttlHours: 2 }));
  const hello = await ensureBroker({ dir, configPath: cfgPath, startTimeoutMs: 250 });
  assert.equal(hello.stale, true);
  assert.equal(hello.activeSessions, 1);
});

test('broker：拒绝使用过期指纹或其他身份注销当前会话', async (t) => {
  const { dir } = await setup(t);
  await request('exec', { asset: 'web-1', command: 'id' }, { dir });
  await assert.rejects(request('logout', {}, { dir, expectedBuildId: 'obsolete' }), { code: 'ESTALE' });
  await assert.rejects(request('logout', { clearPassword: true, authIdentity: 'other' }, { dir }), { code: 'ESTALE' });
  assert.equal((await request('hello', {}, { dir })).activeSessions, 1);
});

test('broker：修改资产配置后，在途命令结束前保留旧 broker', async (t) => {
  const { config, pool, api } = makePool({}, { secretStore: createMemorySecretStore() });
  const { dir, cfgPath } = await setup(t, { service: new JmsService(config, pool) });
  const args = { asset: 'web-1', command: 'id' };
  await request('exec', args, { dir });
  const events = new EventEmitter();
  const waiting = once(events, 'waiting');
  const connectionToken = api.connectionToken.bind(api);
  api.connectionToken = async (...params) => {
    events.emit('waiting');
    await once(events, 'release');
    return connectionToken(...params);
  };
  const running = request('exec', args, { dir });
  await waiting;
  try {
    const assets = { ...RAW.assets, 'web-2': RAW.assets['web-1'] };
    writeFileSync(cfgPath, JSON.stringify({ ...RAW, assets }));
    const hello = await ensureBroker({ dir, configPath: cfgPath, startTimeoutMs: 250 });
    assert.equal(hello.stale, true);
    assert.equal(hello.canResumeSession, true);
  } finally {
    events.emit('release');
    assert.equal((await running).exitCode, 0);
  }
});

test('broker：清除持久化登录态失败时，logout 和 stop 均返回错误，允许重试', async (t) => {
  const store = createMemorySecretStore();
  const remove = store.del;
  store.del = async () => { throw new Error('凭据库不可写'); };
  const { config, pool } = makePool({}, { secretStore: store });
  const { dir } = await setup(t, { service: new JmsService(config, pool) });
  await request('exec', { asset: 'web-1', command: 'id' }, { dir });
  await assert.rejects(request('logout', {}, { dir }), /凭据库/);
  await assert.rejects(request('shutdown', {}, { dir }), /凭据库/);
  store.del = remove;
  await request('logout', {}, { dir });
});

test('broker：关停等待删除凭据期间拒绝新请求', async (t) => {
  const store = createMemorySecretStore();
  const events = new EventEmitter();
  const started = once(events, 'deleting');
  const remove = store.del;
  store.del = async (key) => {
    events.emit('deleting');
    await once(events, 'release');
    return remove(key);
  };
  const { config, pool } = makePool({}, { secretStore: store });
  const { dir, b } = await setup(t, { service: new JmsService(config, pool) });
  const done = once(b.server, 'close');
  const stopping = request('shutdown', {}, { dir });
  await started;
  try {
    await assert.rejects(request('exec', { asset: 'web-1', command: 'id' }, { dir }), { code: 'EBUSY' });
  } finally {
    events.emit('release');
    await stopping;
    await done;
  }
});

test('进程内模式保留密码托管，并与 broker 的持久化登录态隔离', async () => {
  const store = createMemorySecretStore();
  const { config } = makePool();
  const key = { baseUrl: config.jumpserver.baseUrl, user: config.user, kind: 'session' };
  const now = Date.now();
  await store.set(key, JSON.stringify({ ...key, token: 'test-session', readyAt: now, expiresAt: now + 60_000 }));
  await store.set({ ...key, kind: 'password' }, 'test-password');
  const backend = inprocessBackend(config, { secretStore: store });
  const list = await backend.list();
  assert.equal(list.auth.persistSession, false);
  assert.equal(list.auth.savedPassword, true);
  assert.deepEqual(list.activeSessions, []);
  await backend.logout();
  assert.equal(await store.has(key), true);
});

test('MCP 后端：challenge 模式下 exec 的 IPC 超时不叠加 LOGIN_BUDGET_MS', async () => {
  for (const otpChannel of ['auto', 'chat']) {
    const calls = [];
    const backend = brokerBackend({
      cfgPath: '/nonexistent',
      ensure: async () => ({ buildId: 'x', otpChannel }),
      call: async (op, args, opts) => { calls.push({ op, args, opts }); return {}; },
    });
    await backend.exec({ asset: 'web-1', command: 'id', timeout_sec: 15 });
    assert.equal(calls[0].opts.timeoutMs, 15_000 + CHALLENGE_IPC_OVERHEAD_MS);
    assert.equal(calls[0].opts.timeoutMs < 15_000 + LOGIN_BUDGET_MS, true);
    assert.deepEqual(calls[0].opts.options, { otpMode: 'challenge' });
  }

  // prompt 模式仍保留 LOGIN_BUDGET_MS
  const promptCalls = [];
  const promptBackend = brokerBackend({
    cfgPath: '/nonexistent',
    ensure: async () => ({ buildId: 'x', otpChannel: 'prompt' }),
    call: async (op, args, opts) => { promptCalls.push({ op, opts }); return {}; },
  });
  await promptBackend.exec({ asset: 'web-1', command: 'id', timeout_sec: 15 });
  assert.equal(promptCalls[0].opts.timeoutMs, 15_000 + LOGIN_BUDGET_MS);
});

test('常驻 broker：内存无 session 时自动懒加载外部 auth login 新写入的有效 session（无需重启 broker）', async (t) => {
  const secretStore = createMemorySecretStore();
  const pwKey = { baseUrl: 'https://koko.test', user: 'alice', kind: 'password' };
  await secretStore.set(pwKey, 'pw-saved');

  let now = 1_000_000;
  const dir = mkdtempSync(join(tmpdir(), 'jms-broker-lazy-'));
  const cfgPath = join(dir, 'config.json');
  writeFileSync(cfgPath, JSON.stringify(RAW));

  const { pool, config, api, passwords, prompts } = makePool({}, { secretStore, now: () => now });
  const b = await startBroker({ dir, cfgPath, service: new JmsService(config, pool), log: () => {}, exit: () => {} });
  t.after(async () => { await b.stop('测试结束', { clearPersisted: false }); rmSync(dir, { recursive: true, force: true }); });

  const backend = brokerBackend({
    cfgPath,
    ensure: (opts) => ensureBroker({ ...opts, dir }),
    call: (op, args, opts) => request(op, args, { ...opts, dir }),
  });

  // 1. 初始无登录态
  assert.equal((await backend.list()).activeSessions.length, 0);

  // 2. 外部进程（模拟独立终端 auth login）向同一凭据库写入 session
  const { PassThrough } = await import('node:stream');
  const input = new PassThrough();
  input.end('123456\n');
  const extPool = makePool({}, { secretStore, now: () => now });
  const loginRes = await authLogin({
    config: extPool.config,
    secretStore,
    pool: extPool.pool,
    probeBroker: async () => null,
    input,
    output: { write() { return true; } },
    errOutput: { write() { return true; } },
    now: () => now,
  });
  assert.equal(loginRes.status, 'authenticated');
  extPool.pool.closeAll('cli-exit', { clearPersisted: false });

  // 3. 运行中的常驻 broker 无需重启：先测试直接 exec 也能懒加载并执行命令
  const execRes = await backend.exec({ asset: 'web-1', command: 'uptime' });
  assert.equal(execRes.exitCode, 0);
  assert.equal(api.logins, 0);
  assert.equal(passwords(), 0);
  assert.equal(prompts(), 0);

  // 4. list 也能看到外部登录态，即使在内存中旧登录态已过期后外部重新 auth login
  now += config.ttlMs + 10_000; // 原内存登录态到达有效期
  const sessKey = { baseUrl: 'https://koko.test', user: 'alice', kind: 'session' };
  const extFence = await acquireSessionFenceState(secretStore, sessKey);
  await secretStore.set(sessKey, JSON.stringify({
    sessionId: 'sess-ext-lazy-2',
    sessionVersion: 2,
    fenceId: extFence.fenceId,
    revokeGen: extFence.revokeGen,
    token: 'fresh-external-token',
    user: 'alice',
    baseUrl: 'https://koko.test',
    readyAt: now,
    expiresAt: now + 3600_000,
  }));
  const listed = await backend.list();
  assert.equal(listed.activeSessions.length, 1);
  assert.equal(listed.activeSessions[0].remainingMinutes, 60);
  assert.equal((await backend.exec({ asset: 'web-1', command: 'id' })).exitCode, 0);
});

test('spawnBroker：child.unref() 后及 spawn 异常时均立即关闭父进程日志文件句柄', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'jms-spawn-fd-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  let capturedFd;
  let unreffed = false;
  spawnBroker(dir, process.env, {
    spawnImpl(_cmd, _args, opts) {
      capturedFd = opts.stdio[1];
      assert.equal(opts.stdio[2], capturedFd);
      assert.equal(fstatSync(capturedFd).isFile(), true);
      return { unref() { unreffed = true; } };
    },
  });
  assert.equal(unreffed, true);
  assert.throws(() => fstatSync(capturedFd), (e) => e.code === 'EBADF');

  let failedFd;
  assert.throws(() => spawnBroker(dir, process.env, {
    spawnImpl(_cmd, _args, opts) {
      failedFd = opts.stdio[1];
      throw new Error('模拟 spawn 失败');
    },
  }), /模拟 spawn 失败/);
  assert.throws(() => fstatSync(failedFd), (e) => e.code === 'EBADF');
});

test('P1-3：API 或 SSH 建连超过 deadline 或客户端断开时立即中止，确认零远端命令下发', async (t) => {
  const store = createMemorySecretStore();
  const dir = mkdtempSync(join(tmpdir(), 'jms-p13-pre-'));
  const cfgPath = join(dir, 'config.json');
  writeFileSync(cfgPath, JSON.stringify(RAW));

  const { pool, config, api, clients } = makePool({}, { secretStore: store });
  const b = await startBroker({ dir, cfgPath, service: new JmsService(config, pool), log: () => {}, exit: () => {} });
  t.after(async () => { await b.stop('测试结束', { clearPersisted: false }); rmSync(dir, { recursive: true, force: true }); });

  // 先建立有效登录态并完成首次 hostname 核对
  await request('exec', { asset: 'web-1', command: 'echo warmup' }, { dir });
  const beforeCount = clients.flatMap((c) => c.execs).length;

  // 1. connectionToken 慢于 deadline：客户端超时且 broker 在建连前中止，不连 SSH、不下发任何命令
  const origConnToken = api.connectionToken.bind(api);
  api.connectionToken = async (...args) => {
    await sleep(140);
    return origConnToken(...args);
  };
  await assert.rejects(
    request('exec', { asset: 'web-1', command: 'echo should-not-run-1' }, { dir, timeoutMs: 35 }),
    (e) => (e.code === 'ETIMEDOUT' || e.code === 'timeout') && e.dispatched === false,
  );
  await sleep(160);
  assert.equal(clients.flatMap((c) => c.execs).length, beforeCount);

  // 2. SSH 握手慢于 deadline：未进入 execOnce 即中止并关闭连接，零命令下发
  api.connectionToken = origConnToken;
  const origFactory = pool.clientFactory;
  pool.clientFactory = () => {
    const c = origFactory();
    const origConnect = c.connect.bind(c);
    c.connect = (opts) => setTimeout(() => origConnect(opts), 140);
    return c;
  };
  await assert.rejects(
    request('exec', { asset: 'web-1', command: 'echo should-not-run-2' }, { dir, timeoutMs: 35 }),
    (e) => (e.code === 'ETIMEDOUT' || e.code === 'timeout') && e.dispatched === false,
  );
  await sleep(180);
  assert.equal(clients.flatMap((c) => c.execs).length, beforeCount);
  assert.ok(clients.every((c) => c.ended));

  // 3. 客户端 socket 在慢请求期间主动断开：broker 收到 close/AbortSignal 后不向远端下发命令
  pool.clientFactory = origFactory;
  const tokGate = new EventEmitter();
  api.connectionToken = async (...args) => {
    tokGate.emit('entered');
    await once(tokGate, 'release');
    return origConnToken(...args);
  };
  const entered = once(tokGate, 'entered');
  const sock = connect(endpoint(dir));
  await once(sock, 'connect');
  sock.write(JSON.stringify({
    token: b.token,
    op: 'exec',
    args: { asset: 'web-1', command: 'echo should-not-run-3' },
    deadlineAt: Date.now() + 5_000,
  }) + '\n');
  await entered;
  sock.destroy();
  await sleep(25);
  tokGate.emit('release');
  await sleep(30);
  assert.equal(clients.flatMap((c) => c.execs).length, beforeCount);

  // 4. 请求携带已过期的 deadlineAt 时直接被拒绝且不下发远端命令
  api.connectionToken = origConnToken;
  await assert.rejects(
    request('exec', { asset: 'web-1', command: 'echo should-not-run-4' }, { dir, timeoutMs: 500, deadlineAt: Date.now() - 10 }),
    (e) => (e.code === 'timeout' || e.code === 'ETIMEDOUT') && e.dispatched === false,
  );
  assert.equal(clients.flatMap((c) => c.execs).length, beforeCount);
});

test('P1-3：命令已向远端下发后超时或断开时明确返回结果未知警告', async (t) => {
  const store = createMemorySecretStore();
  const dir = mkdtempSync(join(tmpdir(), 'jms-p13-post-'));
  const cfgPath = join(dir, 'config.json');
  writeFileSync(cfgPath, JSON.stringify(RAW));

  const { pool, config, clients } = makePool({ exec: (cmd) => (cmd.includes('non-idempotent-op') ? 'hang' : undefined) }, { secretStore: store });
  const b = await startBroker({ dir, cfgPath, service: new JmsService(config, pool), log: () => {}, exit: () => {} });
  t.after(async () => { await b.stop('测试结束', { clearPersisted: false }); rmSync(dir, { recursive: true, force: true }); });

  await request('exec', { asset: 'web-1', command: 'echo warmup' }, { dir });
  await assert.rejects(
    request('exec', { asset: 'web-1', command: 'non-idempotent-op', timeout_sec: 10 }, { dir, timeoutMs: 70 }),
    (e) => (e.code === 'ETIMEDOUT' || e.code === 'timeout')
      && e.dispatched === true
      && e.uncertain === true
      && /命令可能已下发，执行结果未知，请先核实再重试（切勿盲目重试非幂等操作）/.test(e.message),
  );
  await sleep(30);
  assert.ok(clients.at(-1).execs.some((c) => c.includes('non-idempotent-op')));
  assert.equal(clients.at(-1).ended, true);

  // 模拟已下发事件后服务端连接立即断开（EBROKERCLOSED）：同样明确提示结果未知
  const disconnDir = mkdtempSync(join(tmpdir(), 'jms-p13-disc-'));
  writeFileSync(tokenPath(disconnDir), 'tok');
  const rawSrv = createServer((sock) => {
    sock.on('data', () => {
      sock.write(JSON.stringify({ event: 'dispatched' }) + '\n', () => sock.destroy());
    });
  });
  rawSrv.listen(endpoint(disconnDir));
  await once(rawSrv, 'listening');
  t.after(async () => {
    if (rawSrv.listening) await new Promise((r) => rawSrv.close(r));
    rmSync(disconnDir, { recursive: true, force: true });
  });
  await assert.rejects(
    request('exec', { asset: 'web-1', command: 'non-idempotent-op' }, { dir: disconnDir, timeoutMs: 500 }),
    (e) => e.code === 'EBROKERCLOSED'
      && e.dispatched === true
      && e.uncertain === true
      && /命令可能已下发，执行结果未知，请先核实再重试（切勿盲目重试非幂等操作）/.test(e.message),
  );
});

test('P2-2：broker 错误码白名单透传安全错误码，非白名单内部错误折叠为 EBROKER 且不泄露堆栈', async (t) => {
  const store = createMemorySecretStore();
  const dir = mkdtempSync(join(tmpdir(), 'jms-p22-codes-'));
  const cfgPath = join(dir, 'config.json');
  writeFileSync(cfgPath, JSON.stringify(RAW));

  const { pool, config } = makePool({}, { secretStore: store });
  const svc = new JmsService(config, pool);
  const b = await startBroker({ dir, cfgPath, service: svc, log: () => {}, exit: () => {} });
  t.after(async () => { await b.stop('测试结束', { clearPersisted: false }); rmSync(dir, { recursive: true, force: true }); });

  // 1. no_saved_password 透传
  await assert.rejects(
    request('exec', { asset: 'web-1', command: 'id' }, { dir, options: { otpMode: 'challenge' } }),
    (e) => e.code === 'no_saved_password',
  );

  // 2. unauthorized 透传
  await store.set({ baseUrl: 'https://koko.test', user: 'alice', kind: 'password' }, 'pw-saved');
  const origRun = pool.run.bind(pool);
  pool.run = async () => { throw Object.assign(new Error('JumpServer 登录态已失效（401）'), { code: 'unauthorized' }); };
  const fence22 = await acquireSessionFenceState(store, { baseUrl: 'https://koko.test', user: 'alice' });
  await store.set({ baseUrl: 'https://koko.test', user: 'alice', kind: 'session' }, JSON.stringify({
    sessionId: 'sess-p22-1',
    sessionVersion: 1,
    fenceId: fence22.fenceId,
    revokeGen: fence22.revokeGen,
    token: 't1',
    user: 'alice',
    baseUrl: 'https://koko.test',
    readyAt: Date.now(),
    expiresAt: Date.now() + 60_000,
  }));
  await assert.rejects(
    request('exec', { asset: 'web-1', command: 'id' }, { dir, options: { otpMode: 'challenge' } }),
    (e) => e.code === 'unauthorized',
  );

  // 3. timeout / aborted 透传（经 service -> broker -> ipc 完整链路）
  pool.run = async () => { throw Object.assign(new Error('请求已超过截止时间，未向远端下发命令'), { code: 'timeout', dispatched: false }); };
  await assert.rejects(
    request('exec', { asset: 'web-1', command: 'id' }, { dir, options: { otpMode: 'challenge' } }),
    (e) => e.code === 'timeout' && e.dispatched === false,
  );
  pool.run = async () => { throw Object.assign(new Error('客户端 IPC 连接已断开'), { code: 'aborted', dispatched: false }); };
  await assert.rejects(
    request('exec', { asset: 'web-1', command: 'id' }, { dir, options: { otpMode: 'challenge' } }),
    (e) => e.code === 'aborted' && e.dispatched === false,
  );

  // 4. 未知内部错误码折叠为 EBROKER，且不返回堆栈
  pool.run = origRun;
  const origExec = svc.exec.bind(svc);
  svc.exec = async () => {
    const err = Object.assign(new Error('内部异常'), { code: 'EINTERNAL_SECRET' });
    err.stack = 'Error: 内部异常\n    at secretInternalFrame (/secret/path.js:99:1)';
    throw err;
  };
  await assert.rejects(
    request('exec', { asset: 'web-1', command: 'id' }, { dir }),
    (e) => e.code === 'EBROKER' && !String(e.message).includes('secretInternalFrame'),
  );
  svc.exec = origExec;
});

test('P1-3（R2）：dispatched 通知丢失与通知到达前断连/超时均向上层返回执行结果未知文案', async (t) => {
  const EXPECTED_RE = /命令可能已下发，执行结果未知，请先核实再重试（切勿盲目重试非幂等操作）/;

  // 1. 异步 { event: 'dispatched' } 通知丢失（broker 返回失败但未确认 dispatched:false，或未发通知即断开）
  {
    const dir = mkdtempSync(join(tmpdir(), 'jms-p13-lost-'));
    writeFileSync(tokenPath(dir), 'tok');
    let mode = 'omit-dispatched-flag';
    const sockets = new Set();
    const srv = createServer((sock) => {
      sockets.add(sock);
      sock.on('error', () => {});
      sock.on('close', () => sockets.delete(sock));
      sock.on('data', lineReader(() => {
        if (mode === 'omit-dispatched-flag') {
          sock.end(JSON.stringify({ ok: false, code: 'EBROKER', error: '远端执行状态不明' }) + '\n');
        } else if (mode === 'drop-and-close') {
          sock.destroy();
        }
      }));
    });
    srv.listen(endpoint(dir));
    await once(srv, 'listening');
    t.after(async () => {
      for (const s of sockets) s.destroy();
      if (srv.listening) await new Promise((r) => srv.close(r));
      rmSync(dir, { recursive: true, force: true });
    });

    const backend = brokerBackend({
      cfgPath: '/nonexistent',
      ensure: async () => ({ buildId: 'b1', otpChannel: 'chat' }),
      call: (op, args, opts) => request(op, args, { ...opts, dir }),
    });
    const mcpServer = buildServer(backend);
    const callTool = (args) => mcpServer._registeredTools.jms_exec.handler(args, {});

    // 1a. broker 丢失 dispatched 标记且未返回 dispatched: false
    await assert.rejects(
      request('exec', { asset: 'web-1', command: 'touch /tmp/x' }, { dir, timeoutMs: 300 }),
      (e) => e.dispatched === true && e.uncertain === true && EXPECTED_RE.test(e.message),
    );
    const toolRes1 = await callTool({ asset: 'web-1', command: 'touch /tmp/x' });
    assert.equal(toolRes1.isError, true);
    assert.match(toolRes1.content[0].text, EXPECTED_RE);

    // 1b. 通知到达前即断开连接（EBROKERCLOSED）
    mode = 'drop-and-close';
    await assert.rejects(
      request('exec', { asset: 'web-1', command: 'touch /tmp/x' }, { dir, timeoutMs: 300 }),
      (e) => e.code === 'EBROKERCLOSED' && e.dispatched === true && e.uncertain === true && EXPECTED_RE.test(e.message),
    );
    const toolRes2 = await callTool({ asset: 'web-1', command: 'touch /tmp/x' });
    assert.equal(toolRes2.isError, true);
    assert.match(toolRes2.content[0].text, EXPECTED_RE);
  }

  // 2. 通知到达前即发生响应超时（ETIMEDOUT）vs 明确返回 dispatched: false（不提示结果未知）
  {
    const dir = mkdtempSync(join(tmpdir(), 'jms-p13-tmo-'));
    writeFileSync(tokenPath(dir), 'tok');
    let mode = 'hang';
    const sockets = new Set();
    const srv = createServer((sock) => {
      sockets.add(sock);
      sock.on('error', () => {});
      sock.on('close', () => sockets.delete(sock));
      sock.on('data', lineReader(() => {
        if (mode === 'confirmed-not-dispatched') {
          sock.end(JSON.stringify({ ok: false, code: 'unauthorized', error: '尚未登录，未向远端下发', dispatched: false }) + '\n');
        }
        // mode === 'hang': 不发 { event: 'dispatched' } 也不响应，触发客户端超时
      }));
    });
    srv.listen(endpoint(dir));
    await once(srv, 'listening');
    t.after(async () => {
      for (const s of sockets) s.destroy();
      if (srv.listening) await new Promise((r) => srv.close(r));
      rmSync(dir, { recursive: true, force: true });
    });

    const backend = brokerBackend({
      cfgPath: '/nonexistent',
      ensure: async () => ({ buildId: 'b1', otpChannel: 'chat' }),
      call: (op, args, opts) => request(op, args, { ...opts, dir, timeoutMs: 40, deadlineAt: Date.now() + 40 }),
    });
    const mcpServer = buildServer(backend);
    const callTool = (args) => mcpServer._registeredTools.jms_exec.handler(args, {});

    await assert.rejects(
      request('exec', { asset: 'web-1', command: 'systemctl restart app' }, { dir, timeoutMs: 40 }),
      (e) => e.code === 'ETIMEDOUT' && e.dispatched === true && e.uncertain === true && EXPECTED_RE.test(e.message),
    );
    const toolTimeoutRes = await callTool({ asset: 'web-1', command: 'systemctl restart app' });
    assert.equal(toolTimeoutRes.isError, true);
    assert.match(toolTimeoutRes.content[0].text, EXPECTED_RE);

    // 确认 broker 明确返回 dispatched: false 时，不误报结果未知
    mode = 'confirmed-not-dispatched';
    const toolNotDispatched = await callTool({ asset: 'web-1', command: 'systemctl restart app' });
    assert.equal(toolNotDispatched.isError, true);
    assert.match(toolNotDispatched.content[0].text, /未向远端下发/);
    assert.doesNotMatch(toolNotDispatched.content[0].text, EXPECTED_RE);
  }
});
