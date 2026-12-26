import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { createServer as createHttpServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { authIdentityOf, normalizeConfig } from '../src/config.js';
import { JmsService } from '../src/service.js';
import { SessionPool } from '../src/session.js';
import { endpoint, lineReader } from '../src/ipc.js';
import { acquireSessionFenceState, createMacKeychainStore, createWindowsDpapiStore, revokePersistedSession, secretSlot } from '../src/secret-store.js';

const cli = fileURLToPath(new URL('../src/cli.js', import.meta.url));
const exec = promisify(execFile);
const RAW = {
  user: 'test-user',
  koko: { host: 'cli.example.test', hostKeySha256: 'fixture' },
  assets: { test: { accounts: ['ops'] } },
};
const config = normalizeConfig(RAW);
const authIdentity = authIdentityOf(config);

function mockDpapiExec(_file, args, opts = {}) {
  const script = String(args[args.length - 1] ?? '');
  const entropy = String(opts?.env?.JMS_MCP_ENTROPY ?? '');
  const input = String(opts?.input ?? '');
  if (script.includes('ProtectedData]::Protect')) {
    const cipher = Buffer.from(`MOCK_DPAPI:${entropy}:${input}`, 'utf8').toString('base64');
    return Promise.resolve({ ok: true, code: 0, stdout: cipher, stderr: '' });
  }
  if (script.includes('ProtectedData]::Unprotect')) {
    const decoded = Buffer.from(input.trim(), 'base64').toString('utf8');
    const prefix = `MOCK_DPAPI:${entropy}:`;
    if (!decoded.startsWith(prefix)) {
      return Promise.resolve({ ok: false, code: 1, stdout: '', stderr: 'bad entropy' });
    }
    return Promise.resolve({ ok: true, code: 0, stdout: decoded.slice(prefix.length), stderr: '' });
  }
  return Promise.reject(new Error('测试期间禁止调用真实 PowerShell'));
}

function createMockSecurityExec(keychainFile) {
  const readDb = () => {
    if (!existsSync(keychainFile)) return {};
    try { return JSON.parse(readFileSync(keychainFile, 'utf8')); } catch { return {}; }
  };
  const writeDb = (db) => writeFileSync(keychainFile, JSON.stringify(db));
  const unquote = (s) => s.replace(/\\(.)/g, '$1');

  return async (_file, args, opts = {}) => {
    const db = readDb();
    if (args[0] === '-i') {
      const m = /^add-generic-password( -U)? -s "((?:\\.|[^"])*)" -a "((?:\\.|[^"])*)" -w "((?:\\.|[^"])*)"\r?\n?$/.exec(String(opts.input ?? ''));
      if (!m) return { ok: false, code: 1, stdout: '', stderr: 'bad security -i command' };
      const update = Boolean(m[1]);
      const key = `${unquote(m[2])}\0${unquote(m[3])}`;
      if (!update && db[key] !== undefined) {
        return { ok: false, code: 45, stdout: '', stderr: 'add-generic-password: returned -25299\n' };
      }
      db[key] = unquote(m[4]);
      writeDb(db);
      return { ok: true, code: 0, stdout: '', stderr: '' };
    }
    if (args[0] === 'find-generic-password') {
      const key = `${args[2]}\0${args[4]}`;
      if (db[key] === undefined) return { ok: false, code: 44, stdout: '', stderr: 'could not be found' };
      return { ok: true, code: 0, stdout: args.includes('-w') ? `${db[key]}\n` : 'keychain: "mock.keychain-db"\n', stderr: '' };
    }
    if (args[0] === 'delete-generic-password') {
      const key = `${args[2]}\0${args[4]}`;
      if (db[key] === undefined) return { ok: false, code: 44, stdout: '', stderr: 'could not be found' };
      delete db[key];
      writeDb(db);
      return { ok: true, code: 0, stdout: '', stderr: '' };
    }
    throw new Error(`测试期间禁止调用真实 security 参数: ${args.join(' ')}`);
  };
}

function setup(t, { platform = process.platform, transport } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'jc-'));
  const home = join(dir, 'home');
  mkdirSync(home, { recursive: true });
  const path = join(dir, 'config.json');
  const keychainFile = join(dir, 'mock-keychain.json');
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const env = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    JMS_MCP_CONFIG: path,
    JMS_MCP_RUNTIME_DIR: dir,
    JMS_TEST_PLATFORM: platform,
    JMS_TEST_KEYCHAIN_FILE: keychainFile,
  };
  // 纯 mock 隔离：允许模拟平台分支与内存/临时凭据库，严格禁止调用真实 DPAPI/Keychain/弹窗进程。
  const guard = encodeURIComponent(`
    import cp from 'node:child_process';
    import fs from 'node:fs';
    import { syncBuiltinESMExports } from 'node:module';

    const targetPlatform = process.env.JMS_TEST_PLATFORM;
    if (targetPlatform && targetPlatform !== process.platform) {
      Object.defineProperty(process, 'platform', { value: targetPlatform, configurable: true });
    }

    const keychainFile = process.env.JMS_TEST_KEYCHAIN_FILE;
    const unquote = (s) => s.replace(/\\\\(.)/g, '$1');
    const readDb = () => {
      if (!keychainFile || !fs.existsSync(keychainFile)) return {};
      try { return JSON.parse(fs.readFileSync(keychainFile, 'utf8')); } catch { return {}; }
    };
    const writeDb = (db) => fs.writeFileSync(keychainFile, JSON.stringify(db));

    function fakeChild(handler) {
      let input = '';
      return {
        stdin: {
          on() {},
          end(chunk) {
            if (chunk !== undefined) input += String(chunk);
            queueMicrotask(() => handler(input));
          },
        },
      };
    }

    cp.execFile = (file, args = [], opts = {}, cb) => {
      const done = typeof opts === 'function' ? opts : cb;
      const options = typeof opts === 'function' ? {} : opts;
      if (process.platform === 'win32' && /powershell\\.exe$/i.test(String(file))) {
        return fakeChild((input) => {
          const script = String(args[args.length - 1] ?? '');
          const entropy = String(options?.env?.JMS_MCP_ENTROPY ?? '');
          if (script.includes('ProtectedData]::Protect')) {
            const cipher = Buffer.from('MOCK_DPAPI:' + entropy + ':' + input, 'utf8').toString('base64');
            done(null, cipher, '');
            return;
          }
          if (script.includes('ProtectedData]::Unprotect')) {
            const decoded = Buffer.from(input.trim(), 'base64').toString('utf8');
            const prefix = 'MOCK_DPAPI:' + entropy + ':';
            if (!decoded.startsWith(prefix)) {
              done(Object.assign(new Error('bad entropy'), { code: 1 }), '', 'bad entropy');
              return;
            }
            done(null, decoded.slice(prefix.length), '');
            return;
          }
          done(new Error('测试期间禁止调用真实 PowerShell'), '', '');
        });
      }
      if (process.platform === 'darwin' && String(file) === '/usr/bin/security') {
        return fakeChild((input) => {
          const db = readDb();
          if (args[0] === '-i') {
            const m = /^add-generic-password( -U)? -s "((?:\\\\.|[^"])*)" -a "((?:\\\\.|[^"])*)" -w "((?:\\\\.|[^"])*)"\\r?\\n?$/.exec(input);
            if (!m) { done(Object.assign(new Error('bad cmd'), { code: 1 }), '', 'bad cmd'); return; }
            const update = Boolean(m[1]);
            const key = unquote(m[2]) + '\\0' + unquote(m[3]);
            if (!update && db[key] !== undefined) {
              done(Object.assign(new Error('dup'), { code: 45 }), '', 'add-generic-password: returned -25299\\n');
              return;
            }
            db[key] = unquote(m[4]);
            writeDb(db);
            done(null, '', '');
            return;
          }
          if (args[0] === 'find-generic-password') {
            const key = args[2] + '\\0' + args[4];
            if (db[key] === undefined) { done(Object.assign(new Error('not found'), { code: 44 }), '', 'could not be found'); return; }
            done(null, args.includes('-w') ? db[key] + '\\n' : 'keychain: "mock.keychain-db"\\n', '');
            return;
          }
          if (args[0] === 'delete-generic-password') {
            const key = args[2] + '\\0' + args[4];
            if (db[key] === undefined) { done(Object.assign(new Error('not found'), { code: 44 }), '', 'could not be found'); return; }
            delete db[key];
            writeDb(db);
            done(null, '', '');
            return;
          }
          done(new Error('测试期间禁止调用真实 security'), '', '');
        });
      }
      throw new Error('测试期间禁止调用系统凭据程序: ' + file);
    };
    syncBuiltinESMExports();
  `);
  const mockFetch = transport ?? new URL('./fixtures/cli-fetch.js', import.meta.url).href;
  const run = (...args) => exec(process.execPath, ['--import', 'data:text/javascript,' + guard, '--import', mockFetch, cli, ...args], {
    env, timeout: 5000, windowsHide: true,
  });
  const dpapiStore = () => createWindowsDpapiStore({ dir, exec: mockDpapiExec });
  const keychainStore = () => createMacKeychainStore({ dir, exec: createMockSecurityExec(keychainFile) });
  return { dir, path, keychainFile, run, dpapiStore, keychainStore };
}

async function serve(t, dir, handle, platform = process.platform) {
  const messages = [];
  const server = createServer((socket) => {
    socket.on('data', lineReader((line) => {
      const message = JSON.parse(line);
      messages.push(message);
      const reply = handle(message, server);
      socket.end(reply ? JSON.stringify(reply) + '\n' : undefined);
    }));
  });
  server.listen(endpoint(dir, platform));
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

test('CLI 离线 stop：无法删除 DPAPI 登录态时以失败退出（win32 模拟）', async (t) => {
  const { dir, path, run } = setup(t, { platform: 'win32' });
  writeFileSync(path, JSON.stringify(RAW));
  const slot = secretSlot({ baseUrl: config.jumpserver.baseUrl, user: config.user, kind: 'session' });
  mkdirSync(join(dir, 'secrets', slot.hash + '.dpapi'), { recursive: true });
  await assert.rejects(run('stop'), { code: 1, stderr: /EPERM|EISDIR|EACCES/, stdout: '' });
});

test('CLI 离线 auth status 与 clear：win32 与 darwin 模拟下均纯 mock 运行并清除托管密码', async (t) => {
  for (const platform of ['win32', 'darwin']) {
    const { path, run, dpapiStore, keychainStore } = setup(t, { platform });
    writeFileSync(path, JSON.stringify(RAW));
    const store = platform === 'win32' ? dpapiStore() : keychainStore();
    const key = { baseUrl: config.jumpserver.baseUrl, user: config.user };
    await store.set({ ...key, kind: 'password' }, 'fixture-only');
    await store.set({ ...key, kind: 'password-attempt' }, 'fixture-attempt');
    const status = await run('auth', 'status');
    assert.doesNotMatch(status.stdout, /fixture-only|fixture-attempt/);
    const parsedStatus = JSON.parse(status.stdout);
    assert.equal(parsedStatus.secretStore.backend, platform === 'win32' ? 'windows-dpapi' : 'macos-keychain');
    assert.equal(parsedStatus.savedPasswordBlocked, true);
    const cleared = await run('auth', 'clear');
    assert.deepEqual(JSON.parse(cleared.stdout), { deletedPassword: true, deletedSession: false, brokerLoggedOut: false });
    assert.equal(await store.has({ ...key, kind: 'password-attempt' }), false);
    assert.equal(await store.has({ ...key, kind: 'password' }), false);
  }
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
  assert.match(loginHelp.stdout, /--otp-stdin/);
  assert.match(loginHelp.stdout, /--otp <码>/);
  assert.match(loginHelp.stdout, /命令历史.*系统审计/);
  await assert.rejects(run('auth', 'login', '--otp-stdin=fixture-secret'),
    e => e.code === 1 && !e.stderr.includes('fixture-secret'));
  await assert.rejects(run('auth', 'login', '--unknown-flag'), { code: 1, stderr: /未知选项/ });
});

test('CLI auth login：Windows / macOS / Linux 模拟分支下缺密、锁冲突与无凭据库均正确报错且不弹窗', async (t) => {
  for (const platform of ['win32', 'darwin']) {
    const { path, run, dpapiStore, keychainStore } = setup(t, { platform });
    writeFileSync(path, JSON.stringify(RAW));
    await assert.rejects(run('auth', 'login'), { code: 1, stderr: /未找到.*auth save/, stdout: '' });

    const store = platform === 'win32' ? dpapiStore() : keychainStore();
    const key = { baseUrl: config.jumpserver.baseUrl, user: config.user };
    await store.set({ ...key, kind: 'password' }, 'fixture-only');
    await store.set({ ...key, kind: 'password-attempt' }, 'fixture-lock');
    await assert.rejects(run('auth', 'login'), { code: 1, stderr: /防重放锁定.*auth save/, stdout: '' });
  }

  // 非 Windows / 非 macOS（linux）分支：无系统凭据库，auth status 返回 available=false，auth login 直接安全退出
  const { path: linuxPath, run: runLinux } = setup(t, { platform: 'linux' });
  writeFileSync(linuxPath, JSON.stringify(RAW));
  const linuxStatus = JSON.parse((await runLinux('auth', 'status')).stdout);
  assert.deepEqual(linuxStatus.secretStore, { backend: 'none', available: false });
  await assert.rejects(runLinux('auth', 'login'), { code: 1, stderr: /当前平台不支持系统凭据库/, stdout: '' });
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

test('CLI --otp-stdin：新版 broker 一次 hello 命中，不读 stdin 或再次查询 list', async (t) => {
  const { dir, path, run } = setup(t);
  writeFileSync(path, JSON.stringify(RAW));
  const sessionExpiresAt = new Date(Date.now() + 3600_000).toISOString();
  const messages = await serve(t, dir, () => ({
    ok: true, result: { authIdentity, activeSessions: 1, sessionExpiresAt },
  }));
  const res = await run('auth', 'login', '--otp-stdin');
  assert.match(res.stdout, /运行中的 broker/);
  assert.deepEqual(messages.map(m => m.op), ['hello']);
});

test('CLI auth login：win32 与 darwin 模拟下已有有效持久化登录态时直接短路退出 0（纯 mock 隔离）', async (t) => {
  for (const [platform, backend] of [['win32', 'windows-dpapi'], ['darwin', 'macos-keychain']]) {
    const { path, run, dpapiStore, keychainStore } = setup(t, { platform });
    writeFileSync(path, JSON.stringify(RAW));
    const store = platform === 'win32' ? dpapiStore() : keychainStore();
    const now = Date.now();
    const expiresAt = now + 3600_000;
    const keyBase = { baseUrl: config.jumpserver.baseUrl, user: config.user };
    const fence = await acquireSessionFenceState(store, keyBase);
    await store.set(
      { ...keyBase, kind: 'session' },
      JSON.stringify({
        sessionId: 'sess-cli-1',
        sessionVersion: 1,
        fenceId: fence.fenceId,
        revokeGen: fence.revokeGen,
        token: 'fixture-token',
        user: config.user,
        baseUrl: config.jumpserver.baseUrl,
        readyAt: now,
        expiresAt,
      }),
    );
    const res = await run('auth', 'login');
    assert.match(res.stdout, /无需重新登录/);
    assert.match(res.stdout, new RegExp(backend));
    assert.doesNotMatch(res.stdout, /fixture-token/);

    // 已撤销 fence（升级 revokeGen）后，旧代会话即便残留也不被 auth status / auth login 采信
    await revokePersistedSession(store, keyBase);
    await store.set(
      { ...keyBase, kind: 'session' },
      JSON.stringify({
        sessionId: 'sess-cli-1',
        sessionVersion: 1,
        fenceId: fence.fenceId,
        revokeGen: fence.revokeGen,
        token: 'fixture-token',
        user: config.user,
        baseUrl: config.jumpserver.baseUrl,
        readyAt: now,
        expiresAt,
      }),
    );
    const statusRevoked = JSON.parse((await run('auth', 'status')).stdout);
    assert.equal(statusRevoked.savedSession, null);
    await assert.rejects(run('auth', 'login'), { code: 1, stderr: /未找到.*auth save/ });

    // 旧版无 fenceId / revokeGen 的残留会话也严禁被 auth status 或 auth login 接受
    await store.set(
      { ...keyBase, kind: 'session' },
      JSON.stringify({
        token: 'legacy-token',
        user: config.user,
        baseUrl: config.jumpserver.baseUrl,
        readyAt: now,
        expiresAt,
      }),
    );
    const statusLegacy = JSON.parse((await run('auth', 'status')).stdout);
    assert.equal(statusLegacy.savedSession, null);
    await assert.rejects(run('auth', 'login'), { code: 1, stderr: /未找到.*auth save/ });
  }
});

test('CLI --otp-stdin：提前写入、单次提交、MCP 恢复及开管道直接退出', async (t) => {
  const { path, run, dpapiStore } = setup(t, { platform: 'win32' });
  writeFileSync(path, JSON.stringify(RAW));
  const store = dpapiStore();
  const key = { baseUrl: config.jumpserver.baseUrl, user: config.user };
  const login = (line, ...flags) => {
    const proc = run('auth', 'login', '--otp-stdin', ...flags);
    if (line !== undefined) proc.child.stdin.end(line);
    return proc;
  };
  const secrets = /fixture-only|fixture-token|001234|009999|MOCK_DPAPI|TU9DS19EUEFQS/;
  const fails = (pattern) => e => e.code === 1 && pattern.test(e.stderr) && !secrets.test(e.stdout + e.stderr);

  await assert.rejects(login(), fails(/auth save/));
  await store.set({ ...key, kind: 'password' }, 'fixture-only');
  await assert.rejects(login(''), fails(/缺少动态码/));
  await assert.rejects(login('0012345\n'), fails(/格式无效/));
  await assert.rejects(login('009999\n001234\n'), fails(/MFA 验证失败/));
  assert.equal(await store.has({ ...key, kind: 'session' }), false);

  const cold = await login('001234\r\n');
  assert.match(cold.stdout, /登录成功/);
  const pool = new SessionPool(config, { secretStore: store, log: () => {} });
  t.after(() => pool.closeAll('清理', { clearPersisted: false }));
  await pool.init();
  assert.equal(new JmsService(config, pool).list().activeSessions.length, 1);
  const warm = await login(); // 不提供输入也不关闭写端
  assert.match(warm.stdout, /无需重新登录/);
  const open = login(undefined, '--force');
  open.child.stdin.write('001234\n');
  assert.match((await open).stdout, /登录成功/);
  const forced = await login('001234', '-f');
  assert.match(forced.stdout, /登录成功/);
  for (const { stdout, stderr } of [cold, warm, forced]) {
    assert.doesNotMatch(stdout + stderr, secrets);
    assert.doesNotMatch(stdout + stderr, /请输入|挑战（/);
  }
});

test('CLI --otp：在读取配置前拒绝缺值、格式错误、重复和互斥选项，不复述输入', async (t) => {
  const { run } = setup(t);
  for (const args of [
    ['--otp'], ['--otp', '--force'], ['--otp', ''], ['--otp', '12345'], ['--otp', '0012345'],
    ['--otp', '１２３４５６'], ['--otp', ' 001234'], ['--otp', '00123x'], ['--otp=001234'],
    ['--otp', '001234', '--otp', '009999'], ['--otp-stdin', '--otp-stdin'],
    ['--otp', '001234', '--otp-stdin'], ['--otp-stdin', '--otp', '001234'],
    ['--otp', '001234', '--force', '-f'], ['--otp', '001234', '009999'],
  ]) {
    await assert.rejects(run('auth', 'login', ...args), e =>
      e.code === 1 && !e.stdout && /需要 6 位|不可重复|未知选项/.test(e.stderr)
      && !/00123|12345|１２３４|009999/.test(e.stderr));
  }
});

test('CLI --otp：保留前导零，复用时跳过提交，强制登录错码只试一次且保留原会话', async (t) => {
  const { path, run, dpapiStore } = setup(t, { platform: 'win32' });
  writeFileSync(path, JSON.stringify(RAW));
  const key = { baseUrl: config.jumpserver.baseUrl, user: config.user };
  const store = dpapiStore();
  const login = (...args) => run('auth', 'login', ...args);
  const secret = /001234|009999|fixture-only|fixture-token|请输入|挑战（/;
  await assert.rejects(login('--otp', '001234'), { code: 1, stderr: /auth save/ });
  await store.set({ ...key, kind: 'password' }, 'fixture-only');
  const cold = await login('--otp', '001234');
  assert.match(cold.stdout, /登录成功/);
  const session = { ...key, kind: 'session' };
  const original = await store.get(session);
  assert.ok(original);
  const warm = await login('--otp', '009999');
  assert.match(warm.stdout, /无需重新登录/);
  await assert.rejects(login('--otp', '009999', '--force'), e =>
    e.code === 1 && /MFA 验证失败.*HTTP 400.*未重试/.test(e.stderr) && !secret.test(e.stdout + e.stderr));
  assert.ok(await store.get(session) === original);
  const forced = await login('-f', '--otp', '001234');
  assert.match(forced.stdout, /登录成功/);
  for (const { stdout, stderr } of [cold, warm, forced]) assert.doesNotMatch(stdout + stderr, secret);
});

test('CLI 单次 MFA：真实 HTTP 拒绝后不等响应体或 stdin 关闭，网络异常与错码分开报告', async (t) => {
  let scenario;
  let requests;
  let rejectedAt;
  const server = createHttpServer((req, res) => {
    requests.push(req.url);
    req.resume();
    if (req.url.endsWith('/auth/')) return res.end('{"code":"mfa_required"}');
    if (scenario === 'timeout') return;
    if (scenario === 'disconnect') return req.socket.destroy();
    if (scenario === 'malformed') return res.end('not json');
    if (scenario === 'explicit') return res.end('{"code":"mfa_failed","msg":"009999"}');
    rejectedAt = performance.now();
    res.writeHead(scenario, { 'content-type': 'application/json' });
    res.write('{"code":"mfa_failed","msg":"fixture-only 009999"}');
    // 故意不结束分块响应。旧版 res.json() 会在此处等满请求超时。
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { server.close(); server.closeAllConnections(); });

  const transport = 'data:text/javascript,' + encodeURIComponent(`
    const realFetch = globalThis.fetch;
    globalThis.fetch = (url, opts) => {
      if (!url.startsWith('https://cli.example.test/')) throw new Error('unexpected host');
      return realFetch('http://127.0.0.1:${server.address().port}' + new URL(url).pathname, opts);
    };
    const timeout = AbortSignal.timeout;
    AbortSignal.timeout = ms => timeout(ms === 20000 ? 2100 : ms);
  `);
  const { path, run, dpapiStore } = setup(t, { platform: 'win32', transport });
  writeFileSync(path, JSON.stringify(RAW));
  const store = dpapiStore();
  const key = { baseUrl: config.jumpserver.baseUrl, user: config.user };
  await store.set({ ...key, kind: 'password' }, 'fixture-only');

  for (const [mode, expected] of [
    [403, /拒绝动态码验证请求.*HTTP 403/], [400, /拒绝动态码验证请求.*HTTP 400/],
    [502, /服务响应异常.*HTTP 502/], [429, /请求受限/],
    ['explicit', /动态码验证被拒绝/], ['disconnect', /网络连接失败/],
    ['malformed', /响应格式异常/], ['timeout', /正在等待 MFA.*\n.*请求超时/],
  ]) {
    scenario = mode;
    requests = [];
    rejectedAt = null;
    const proc = run('auth', 'login', '--otp', '009999'); // stdin 始终打开
    let errorAt;
    proc.child.stderr.on('data', chunk => {
      if (String(chunk).includes('[jms-mcp]')) errorAt = performance.now();
    });
    await assert.rejects(proc, e => {
      assert.equal(e.code, 1);
      assert.match(e.stderr, expected);
      assert.doesNotMatch(e.stdout + e.stderr, /009999|fixture-only|请输入/);
      return true;
    });
    if (rejectedAt !== null) {
      assert.ok(errorAt - rejectedAt < 1000, '收到拒绝后应立即报错');
      assert.ok(performance.now() - errorAt < 1000, '报错后应及时退出');
    }
    assert.deepEqual(requests, ['/api/v1/authentication/auth/', '/api/v1/authentication/mfa/challenge/']);
    assert.equal(await store.has({ ...key, kind: 'password-attempt' }), false);
    assert.equal(await store.has({ ...key, kind: 'session' }), false);
  }
});
