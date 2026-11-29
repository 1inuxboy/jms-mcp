import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter, once } from 'node:events';
import { mkdtempSync, rmSync, statSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startBroker } from '../src/broker.js';
import { buildId, ensureBroker, request, tokenPath } from '../src/ipc.js';
import { brokerBackend, inprocessBackend } from '../src/index.js';
import { authIdentityOf } from '../src/config.js';
import { createMemorySecretStore } from '../src/secret-store.js';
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
