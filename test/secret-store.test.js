import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, win32 } from 'node:path';
import {
  createMacKeychainStore,
  createMemorySecretStore,
  createSecretStore,
  createUnavailableSecretStore,
  createWindowsDpapiStore,
  decodeSecretValue,
  encodeSecretValue,
  secretSlot,
  withFileLock,
} from '../src/secret-store.js';

const NASTY = 'p@ss"w\\o\'rd%&;$`!#中文 空格 \n第二行';
const KEY_PW = { baseUrl: 'https://js.example.com', user: 'alice', kind: 'password' };
const KEY_SESS = { baseUrl: 'https://js.example.com', user: 'alice', kind: 'session' };
const KEY_ATTEMPT = { ...KEY_PW, kind: 'password-attempt' };

test('secretSlot：按 kind / baseUrl / user 严格隔离，去掉末尾斜杠保持一致', () => {
  const a = secretSlot({ baseUrl: 'https://js.example.com/', user: 'alice', kind: 'password' });
  const b = secretSlot({ baseUrl: 'https://js.example.com', user: 'alice', kind: 'password' });
  const c = secretSlot({ baseUrl: 'https://js.example.com', user: 'alice', kind: 'session' });
  const d = secretSlot({ baseUrl: 'https://js.example.com', user: 'bob', kind: 'password' });
  const e = secretSlot({ baseUrl: 'https://other.example.com', user: 'alice', kind: 'password' });
  assert.equal(a.hash, b.hash);
  assert.equal(a.entropy, b.entropy);
  assert.notEqual(a.hash, c.hash);
  assert.notEqual(a.hash, d.hash);
  assert.notEqual(a.hash, e.hash);
  assert.equal(a.service, 'jms-mcp:password');
  assert.equal(a.account, 'alice@https://js.example.com');
});

test('encodeSecretValue / decodeSecretValue：特殊字符、中文、换行与首尾空格无损往返', () => {
  const enc = encodeSecretValue(NASTY);
  assert.ok(enc.startsWith('v1:'));
  assert.match(enc.slice(3), /^[A-Za-z0-9+/=]+$/);
  assert.equal(decodeSecretValue(enc), NASTY);
  assert.equal(decodeSecretValue(''), null);
});

test('macOS Keychain 后端：通过 security -i 标准输入写入（敏感值不进 argv），读/判存/删正常', async () => {
  const calls = [];
  const items = new Map();
  const exec = async (file, args, opts = {}) => {
    calls.push({ file, args, input: opts.input });
    if (args[0] === '-i') {
      const m = /add-generic-password -U -s "([^"]+)" -a "([^"]+)" -w "([^"]+)"/.exec(opts.input);
      assert.ok(m, 'security -i 命令格式正确');
      items.set(`${m[1]}|${m[2]}`, m[3]);
      return { ok: true, code: 0, stdout: '', stderr: '' };
    }
    if (args[0] === 'find-generic-password') {
      const key = `${args[2]}|${args[4]}`;
      if (!items.has(key)) return { ok: false, code: 44, stdout: '', stderr: 'The specified item could not be found in the keychain.' };
      return { ok: true, code: 0, stdout: args.includes('-w') ? `${items.get(key)}\n` : 'keychain: "login.keychain-db"\n', stderr: '' };
    }
    if (args[0] === 'delete-generic-password') {
      const key = `${args[2]}|${args[4]}`;
      if (!items.has(key)) return { ok: false, code: 44, stdout: '', stderr: 'could not be found' };
      items.delete(key);
      return { ok: true, code: 0, stdout: '', stderr: '' };
    }
    throw new Error(`unexpected args: ${args.join(' ')}`);
  };

  const store = createMacKeychainStore({ exec });
  assert.equal(store.available, true);
  assert.equal(store.backend, 'macos-keychain');
  assert.equal(await store.has(KEY_PW), false);
  assert.equal(await store.get(KEY_PW), null);

  await store.set(KEY_PW, NASTY);
  // 写入参数中绝不能包含明文或编码后的密码
  const setCall = calls.find((c) => c.args[0] === '-i');
  assert.ok(!setCall.args.join(' ').includes(NASTY));
  assert.ok(!setCall.args.join(' ').includes(encodeSecretValue(NASTY)));

  assert.equal(await store.has(KEY_PW), true);
  assert.equal(await store.get(KEY_PW), NASTY);
  assert.equal(await store.del(KEY_PW), true);
  assert.equal(await store.del(KEY_PW), false);
  assert.equal(await store.has(KEY_PW), false);
});

test('macOS Keychain：写入前按 UTF-8 字节检查整行长度', async () => {
  let calls = 0;
  const store = createMacKeychainStore({ exec: async () => {
    calls++;
    return { ok: true };
  } });
  const key = { ...KEY_PW, baseUrl: 'https://' + '甲'.repeat(200) };
  await assert.rejects(store.set(key, 'x'.repeat(2700)), /长度/);
  assert.equal(calls, 0);
});

test('macOS Keychain：写入失败不输出原始诊断', async () => {
  const diagnostic = 'backend diagnostic fixture';
  const store = createMacKeychainStore({ exec: async () => ({
    ok: false, code: 1, stderr: diagnostic,
  }) });
  await assert.rejects(store.set(KEY_PW, NASTY), (error) => {
    assert.match(error.message, /写入.*失败/);
    assert.ok(!error.message.includes(diagnostic));
    return true;
  });
});

test('macOS Keychain：查询与删除时区别系统错误和条目不存在', async () => {
  const store = createMacKeychainStore({ exec: async () => ({
    ok: false, code: 35, stderr: 'The specified keychain could not be found.',
  }) });
  await assert.rejects(store.has(KEY_PW), /查询.*失败/);
  await assert.rejects(store.del(KEY_PW), /删除.*失败/);
});

test('macOS Keychain：仅插入尝试标记，仅重复条目返回 false', async () => {
  let result = { ok: true, code: 0, stderr: '' };
  const store = createMacKeychainStore({ exec: async (_file, args, { input }) => {
    assert.deepEqual(args, ['-i']);
    assert.ok(input.startsWith('add-generic-password -s '));
    return result;
  } });
  assert.equal(await store.claim(KEY_ATTEMPT, 'owner'), true);
  result = { ok: false, code: 45, stderr: 'add-generic-password: returned -25299\n' };
  assert.equal(await store.claim(KEY_ATTEMPT, 'other'), false);
  result = { ok: false, code: 1, stderr: 'backend diagnostic' };
  await assert.rejects(store.claim(KEY_ATTEMPT, 'other'), /写入 macOS Keychain 凭据失败$/);
});

test('Windows DPAPI：两个实例并发占用相同标记仅一个成功', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'jms-claim-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const exec = async (_file, _args, { input }) => ({ ok: true, stdout: input });
  const owners = ['first', 'second'];
  const stores = owners.map(() => createWindowsDpapiStore({ dir, exec }));
  const claims = await Promise.all(stores.map((store, i) => store.claim(KEY_ATTEMPT, owners[i])));
  assert.deepEqual([...claims].sort(), [false, true]);
  assert.equal(await stores[0].get(KEY_ATTEMPT), owners[claims.indexOf(true)]);
  assert.equal(readdirSync(join(dir, 'secrets')).length, 1);
});

test('Windows DPAPI 后端（模拟）：密码经系统 PowerShell 的 stdin 传输，文件不存明文，损坏记录静默返回 null', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'jms-dpapi-mock-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const calls = [];
  const exec = async (file, args, opts = {}) => {
    calls.push({ file, args, input: opts.input, entropy: opts.env?.JMS_MCP_ENTROPY });
    const cmd = args.join(' ');
    if (cmd.includes('::Protect(')) {
      const fakeCipher = Buffer.from(`ENC:${opts.env.JMS_MCP_ENTROPY}:${opts.input}`, 'utf8').toString('base64');
      return { ok: true, code: 0, stdout: fakeCipher, stderr: '' };
    }
    if (cmd.includes('::Unprotect(')) {
      const decoded = Buffer.from(opts.input, 'base64').toString('utf8');
      const prefix = `ENC:${opts.env.JMS_MCP_ENTROPY}:`;
      if (!decoded.startsWith(prefix)) return { ok: false, code: 1, stdout: '', stderr: 'bad entropy' };
      return { ok: true, code: 0, stdout: decoded.slice(prefix.length), stderr: '' };
    }
    throw new Error('unexpected command');
  };

  const store = createWindowsDpapiStore({ dir, exec });
  assert.equal(store.available, true);
  assert.equal(store.backend, 'windows-dpapi');

  await store.set(KEY_PW, NASTY);
  assert.equal(calls[0].file, win32.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'));
  assert.ok(!calls[0].args.join(' ').includes(NASTY));
  const files = readdirSync(join(dir, 'secrets'));
  assert.equal(files.length, 1);
  const onDisk = readFileSync(join(dir, 'secrets', files[0]), 'utf8');
  assert.ok(!onDisk.includes(NASTY));
  assert.ok(!onDisk.includes('中文'));

  assert.equal(await store.has(KEY_PW), true);
  assert.equal(await store.has(KEY_SESS), false);
  assert.equal(await store.get(KEY_PW), NASTY);

  // 文件被破坏时返回 null，不抛异常
  writeFileSync(join(dir, 'secrets', files[0]), 'corrupted-blob');
  assert.equal(await store.get(KEY_PW), null);

  assert.equal(await store.del(KEY_PW), true);
  assert.equal(await store.del(KEY_PW), false);
});

test('Windows DPAPI 真实端到端加解密往返（仅在 win32 运行）', { skip: process.platform !== 'win32' }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'jms-dpapi-real-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const store = createWindowsDpapiStore({ dir });
  await store.set(KEY_PW, NASTY);
  const files = readdirSync(join(dir, 'secrets'));
  assert.equal(files.length, 1);
  const rawDisk = readFileSync(join(dir, 'secrets', files[0]), 'utf8');
  assert.ok(!rawDisk.includes('p@ss'));
  assert.ok(!rawDisk.includes('中文'));
  assert.equal(await store.get(KEY_PW), NASTY);
  assert.equal(await store.has(KEY_PW), true);
  assert.equal(await store.del(KEY_PW), true);
  assert.equal(await store.get(KEY_PW), null);
});

test('Memory 与 Unavailable 凭据库行为', async () => {
  const mem = createMemorySecretStore();
  assert.equal(mem.available, true);
  await mem.set(KEY_PW, 'abc');
  assert.equal(await mem.has(KEY_PW), true);
  assert.equal(await mem.get(KEY_PW), 'abc');
  assert.equal(await mem.del(KEY_PW), true);
  assert.equal(await mem.get(KEY_PW), null);
  assert.equal(await mem.claim(KEY_ATTEMPT, 'first'), true);
  assert.equal(await mem.claim(KEY_ATTEMPT, 'second'), false);
  assert.equal(await mem.get(KEY_ATTEMPT), 'first');

  const none = createUnavailableSecretStore();
  assert.equal(none.available, false);
  assert.equal(await none.has(KEY_PW), false);
  assert.equal(await none.get(KEY_PW), null);
  await assert.rejects(none.set(KEY_PW, 'abc'), /不支持系统凭据库/);
  await assert.rejects(none.claim(KEY_ATTEMPT, 'first'), /不支持系统凭据库/);

  assert.equal(createSecretStore({ platform: 'linux' }).available, false);
});

test('withFileLock：跨调用互斥串行执行，支持陈旧锁超时回收且隔离于测试临时目录', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'jms-lock-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const trace = [];
  let active = 0;
  let maxConcurrent = 0;
  let releaseFirst;
  const firstEntered = new Promise((r) => { releaseFirst = r; });

  let openGate;
  const holdFirst = new Promise((r) => { openGate = r; });

  const p1 = withFileLock(dir, KEY_SESS, async () => {
    active++;
    maxConcurrent = Math.max(maxConcurrent, active);
    trace.push('first:enter');
    releaseFirst();
    await holdFirst;
    trace.push('first:exit');
    active--;
  });

  await firstEntered;
  const p2 = withFileLock(dir, KEY_SESS, async () => {
    active++;
    maxConcurrent = Math.max(maxConcurrent, active);
    trace.push('second:enter');
    trace.push('second:exit');
    active--;
  });

  await new Promise((r) => setTimeout(r, 30));
  assert.deepEqual(trace, ['first:enter']);
  openGate();
  await Promise.all([p1, p2]);
  assert.equal(maxConcurrent, 1);
  assert.deepEqual(trace, ['first:enter', 'first:exit', 'second:enter', 'second:exit']);

  // 陈旧锁超时回收：模拟已崩溃进程遗留的过期锁文件，新调用可在 staleMs 后自动接管
  const lockFiles = readdirSync(join(dir, 'locks'));
  assert.equal(lockFiles.length, 0);
  const { hash } = secretSlot({ baseUrl: KEY_SESS.baseUrl, user: KEY_SESS.user, kind: 'session-lock' });
  writeFileSync(join(dir, 'locks', `${hash}.lock`), JSON.stringify({ ownerId: 'dead-owner', pid: 999999, createdAt: Date.now() - 5000 }));
  const reclaimed = await withFileLock(dir, KEY_SESS, async () => 'acquired', { staleMs: 40, retryMs: 10, timeoutMs: 2000 });
  assert.equal(reclaimed, 'acquired');
  assert.equal(readdirSync(join(dir, 'locks')).length, 0);
});

test('Windows DPAPI：非敏感标记免 PowerShell 轻量读写，密码与会话强制 DPAPI 且拒绝明文伪造', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'jms-dpapi-marker-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const KEY_FENCE = { ...KEY_PW, kind: 'session-fence' };

  let psCalls = 0;
  const exec = async (_file, args, opts = {}) => {
    psCalls++;
    const cmd = args.join(' ');
    const entropy = String(opts?.env?.JMS_MCP_ENTROPY ?? '');
    if (cmd.includes('::Protect(')) {
      const fakeCipher = Buffer.from(`ENC:${entropy}:${opts.input}`, 'utf8').toString('base64');
      return { ok: true, code: 0, stdout: fakeCipher, stderr: '' };
    }
    if (cmd.includes('::Unprotect(')) {
      const decoded = Buffer.from(String(opts.input).trim(), 'base64').toString('utf8');
      const prefix = `ENC:${entropy}:`;
      if (!decoded.startsWith(prefix)) return { ok: false, code: 1, stdout: '', stderr: 'bad entropy' };
      return { ok: true, code: 0, stdout: decoded.slice(prefix.length), stderr: '' };
    }
    throw new Error('unexpected command');
  };

  const store = createWindowsDpapiStore({ dir, exec });
  const peer = createWindowsDpapiStore({ dir, exec });

  // 1. password-attempt 与 session-fence 写入、排他 claim 与读取均 0 次调用 PowerShell
  await store.set(KEY_FENCE, JSON.stringify({ revokeGen: 2, fenceId: 'f-1' }));
  assert.equal(await store.get(KEY_FENCE), JSON.stringify({ revokeGen: 2, fenceId: 'f-1' }));
  const claims = await Promise.all([store.claim(KEY_ATTEMPT, 'a1'), peer.claim(KEY_ATTEMPT, 'a2')]);
  assert.deepEqual([...claims].sort(), [false, true]);
  assert.equal(await store.get(KEY_ATTEMPT), claims[0] ? 'a1' : 'a2');
  assert.equal(psCalls, 0);

  // 2. 兼容磁盘上旧版 DPAPI 密文格式的标记文件
  const fenceHash = secretSlot(KEY_FENCE).hash;
  const legacyEnc = await exec(null, ['::Protect('], {
    env: { JMS_MCP_ENTROPY: secretSlot(KEY_FENCE).entropy },
    input: Buffer.from('{"revokeGen":1,"fenceId":"legacy"}', 'utf8').toString('base64'),
  });
  writeFileSync(join(dir, 'secrets', `${fenceHash}.dpapi`), legacyEnc.stdout + '\n');
  psCalls = 0;
  assert.equal(await store.get(KEY_FENCE), '{"revokeGen":1,"fenceId":"legacy"}');
  assert.equal(psCalls, 1);

  // 3. password 与 session 始终走 DPAPI，且绝不接受伪造的 plain:v1: 文件
  psCalls = 0;
  await store.set(KEY_PW, 'real-secret');
  await store.set(KEY_SESS, '{"token":"t1"}');
  assert.equal(psCalls, 2);
  assert.equal(await store.get(KEY_PW), 'real-secret');
  assert.equal(await store.get(KEY_SESS), '{"token":"t1"}');
  assert.equal(psCalls, 4);

  for (const k of [KEY_PW, KEY_SESS]) {
    writeFileSync(join(dir, 'secrets', `${secretSlot(k).hash}.dpapi`), `plain:v1:${Buffer.from('forged', 'utf8').toString('base64')}\n`);
    assert.equal(await store.get(k), null);
  }
});
