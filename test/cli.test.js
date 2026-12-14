import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { authIdentityOf, normalizeConfig } from '../src/config.js';
import { endpoint, lineReader } from '../src/ipc.js';
import { createWindowsDpapiStore, secretSlot } from '../src/secret-store.js';

const cli = fileURLToPath(new URL('../src/cli.js', import.meta.url));
const exec = promisify(execFile);
const RAW = {
  user: 'test-user',
  koko: { host: 'cli.example.test', hostKeySha256: 'fixture' },
  assets: { test: { accounts: ['ops'] } },
};
const config = normalizeConfig(RAW);
const authIdentity = authIdentityOf(config);

function setup(t) {
  const dir = mkdtempSync(join(tmpdir(), 'jms-cli-'));
  const path = join(dir, 'config.json');
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const env = { ...process.env, JMS_MCP_CONFIG: path, JMS_MCP_RUNTIME_DIR: dir };
  // CLI 清理只需要 IPC 和文件。禁止子进程调用真实 macOS Keychain。
  const guard = encodeURIComponent(`
    import cp from 'node:child_process';
    import { syncBuiltinESMExports } from 'node:module';
    cp.execFile = () => { throw new Error('测试期间禁止调用系统凭据程序'); };
    syncBuiltinESMExports();
  `);
  const run = (...args) => exec(process.execPath, ['--import', 'data:text/javascript,' + guard, cli, ...args], {
    env, timeout: 5000, windowsHide: true,
  });
  return { dir, path, run };
}

async function serve(t, dir, handle) {
  const messages = [];
  const server = createServer((socket) => {
    socket.on('data', lineReader((line) => {
      const message = JSON.parse(line);
      messages.push(message);
      const reply = handle(message, server);
      socket.end(reply ? JSON.stringify(reply) + '\n' : undefined);
    }));
  });
  server.listen(endpoint(dir));
  await once(server, 'listening');
  t.after(() => server.listening && new Promise((resolve) => server.close(resolve)));
  return messages;
}

test('CLI 离线 stop：无配置时成功，配置损坏时失败', async (t) => {
  const { path, run } = setup(t);
  assert.match((await run('stop')).stdout, /broker 未运行/);
  writeFileSync(path, '{');
  await assert.rejects(run('stop'), { code: 1, stderr: /JSON 格式无效/ });
});

test('CLI 离线 stop：无法删除 DPAPI 登录态时以失败退出', { skip: process.platform !== 'win32' }, async (t) => {
  const { dir, path, run } = setup(t);
  writeFileSync(path, JSON.stringify(RAW));
  const slot = secretSlot({ baseUrl: config.jumpserver.baseUrl, user: config.user, kind: 'session' });
  mkdirSync(join(dir, 'secrets', slot.hash + '.dpapi'), { recursive: true });
  await assert.rejects(run('stop'), { code: 1, stderr: /EPERM|EISDIR|EACCES/, stdout: '' });
});

test('CLI 离线 auth status 与 clear：显示并清除已停用的托管密码', { skip: process.platform !== 'win32' }, async (t) => {
  const { dir, path, run } = setup(t);
  writeFileSync(path, JSON.stringify(RAW));
  const store = createWindowsDpapiStore({ dir });
  const key = { baseUrl: config.jumpserver.baseUrl, user: config.user };
  await store.set({ ...key, kind: 'password' }, 'fixture-only');
  await store.set({ ...key, kind: 'password-attempt' }, 'fixture-attempt');
  const status = await run('auth', 'status');
  assert.doesNotMatch(status.stdout, /fixture-only|fixture-attempt/);
  assert.equal(JSON.parse(status.stdout).savedPasswordBlocked, true);
  const cleared = await run('auth', 'clear');
  assert.deepEqual(JSON.parse(cleared.stdout), { deletedPassword: true, deletedSession: false, brokerLoggedOut: false });
  assert.equal(await store.has({ ...key, kind: 'password-attempt' }), false);
  assert.equal(await store.has({ ...key, kind: 'password' }), false);
});

test('CLI 在线 auth clear：由匹配身份的 broker 删除并返回实际结果', async (t) => {
  const { dir, path, run } = setup(t);
  writeFileSync(path, JSON.stringify(RAW));
  const deleted = { deletedPassword: true, deletedSession: false };
  const messages = await serve(t, dir, ({ op }) => ({
    ok: true, result: op === 'hello' ? { authIdentity } : deleted,
  }));
  const { stdout } = await run('auth', 'clear');
  assert.deepEqual(JSON.parse(stdout), { ...deleted, brokerLoggedOut: true });
  assert.deepEqual(messages.map((m) => m.op), ['hello', 'logout']);
  assert.deepEqual(messages[1].args, { clearPassword: true, authIdentity });
});

for (const [scenario, reply, expected] of [
  ['删除失败', { ok: false, code: 'EBROKER', error: '测试凭据删除失败' }, /测试凭据删除失败/],
  ['注销前身份变化', { ok: false, code: 'ESTALE', error: '测试 broker 身份已变化' }, /测试 broker 身份已变化/],
  ['收到注销请求后断开', null, /broker 意外断开/],
]) {
  test('CLI 在线 auth clear：' + scenario + '时以失败退出', async (t) => {
    const { dir, path, run } = setup(t);
    writeFileSync(path, JSON.stringify(RAW));
    const messages = await serve(t, dir, ({ op }) => op === 'hello' ? { ok: true, result: { authIdentity } } : reply);
    await assert.rejects(run('auth', 'clear'), { code: 1, stderr: expected, stdout: '' });
    assert.deepEqual(messages.map((m) => m.op), ['hello', 'logout']);
  });
}

test('CLI 在线 auth clear：broker 在接受注销连接前退出时以失败退出', async (t) => {
  const { dir, path, run } = setup(t);
  writeFileSync(path, JSON.stringify(RAW));
  await serve(t, dir, (_msg, server) => {
    server.close();
    return { ok: true, result: { authIdentity } };
  });
  await assert.rejects(run('auth', 'clear'), { code: 1, stderr: /ENOENT|ECONNREFUSED|broker/, stdout: '' });
});

test('CLI help 与 auth login 参数校验（无需配置文件）', async (t) => {
  const { run } = setup(t);
  const help = await run('--help');
  assert.match(help.stdout, /auth login \[--force\]/);
  const loginHelp = await run('auth', 'login', '--help');
  assert.match(loginHelp.stdout, /--force/);
  await assert.rejects(run('auth', 'login', '--unknown-flag'), { code: 1, stderr: /未知选项/ });
});

test('CLI auth login：缺托管密码（及 win32 锁冲突）时安全退出并引导 auth save，不触发弹窗', async (t) => {
  const { dir, path, run } = setup(t);
  writeFileSync(path, JSON.stringify(RAW));
  await assert.rejects(run('auth', 'login'), { code: 1, stderr: /未找到.*auth save/, stdout: '' });

  if (process.platform === 'win32') {
    const store = createWindowsDpapiStore({ dir });
    const key = { baseUrl: config.jumpserver.baseUrl, user: config.user };
    await store.set({ ...key, kind: 'password' }, 'fixture-only');
    await store.set({ ...key, kind: 'password-attempt' }, 'fixture-lock');
    await assert.rejects(run('auth', 'login'), { code: 1, stderr: /防重放锁定.*auth save/, stdout: '' });
  }
});

test('CLI auth login：运行中的 mock broker 已有有效登录态时直接输出有效期并退出 0', async (t) => {
  const { dir, path, run } = setup(t);
  writeFileSync(path, JSON.stringify(RAW));
  const expiresAt = new Date(Date.now() + 3600_000).toISOString();
  const messages = await serve(t, dir, ({ op }) => {
    if (op === 'hello') return { ok: true, result: { authIdentity, activeSessions: 1, buildId: 'b1' } };
    if (op === 'list') return { ok: true, result: { activeSessions: [{ expiresAt, remainingMinutes: 60 }] } };
    return { ok: false, error: 'unexpected op' };
  });
  const res = await run('auth', 'login');
  assert.match(res.stdout, /无需重新登录/);
  assert.match(res.stdout, /运行中的 broker/);
  assert.match(res.stdout, new RegExp(expiresAt.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  assert.deepEqual(messages.map((m) => m.op), ['hello', 'list']);
});

test('CLI auth login：win32 下已有有效 DPAPI 登录态时直接短路退出 0（不发网络请求）', { skip: process.platform !== 'win32' }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'jms-cli-dpapi-'));
  const path = join(dir, 'config.json');
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(path, JSON.stringify(RAW));
  const store = createWindowsDpapiStore({ dir });
  const now = Date.now();
  const expiresAt = now + 3600_000;
  await store.set(
    { baseUrl: config.jumpserver.baseUrl, user: config.user, kind: 'session' },
    JSON.stringify({ token: 'fixture-token', user: config.user, baseUrl: config.jumpserver.baseUrl, readyAt: now, expiresAt }),
  );
  const env = { ...process.env, JMS_MCP_CONFIG: path, JMS_MCP_RUNTIME_DIR: dir };
  const res = await exec(process.execPath, [cli, 'auth', 'login'], { env, timeout: 10_000, windowsHide: true });
  assert.match(res.stdout, /无需重新登录/);
  assert.match(res.stdout, /windows-dpapi/);
  assert.doesNotMatch(res.stdout, /fixture-token/);
});
