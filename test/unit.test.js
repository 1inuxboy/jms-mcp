import { test, mock } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { authLogin } from '../src/auth-login.js';
import { normalizeConfig, resolveAccount } from '../src/config.js';
import { parsePinentryOutput, parseOsascriptOutput, parsePinentryPassword, parseOsascriptPassword, headlessReason } from '../src/prompt.js';
import { loginDescription, tokenUsername } from '../src/session.js';
import { acquireSessionFenceState, createMemorySecretStore, createWindowsDpapiStore, parseFenceRecord, secretSlot } from '../src/secret-store.js';
import { ASSET_ID, FP, RAW, makePool } from './helpers.js';

// ---------- config ----------
test('配置规范化：UUID 小写、默认账号取第一个、指纹去前缀、默认 24 小时', () => {
  const raw = structuredClone(RAW);
  delete raw.ttlHours;
  const c = normalizeConfig(raw);
  assert.equal(c.assets['web-1'].id, ASSET_ID);
  assert.equal(c.assets['web-1'].defaultAccount, 'ops');
  assert.deepEqual(c.koko.hostKeySha256, [FP]);
  assert.equal(c.ttlMs, 24 * 3600_000);
  assert.equal(c.jumpserver.baseUrl, 'https://koko.test');
});

test('配置：资产 id 可省略、不再需要私钥，写了就必须是 UUID', () => {
  const noId = structuredClone(RAW);
  delete noId.assets['web-1'].id;
  assert.equal(normalizeConfig(noId).assets['web-1'].id, null);
  const bad = structuredClone(RAW);
  bad.assets['web-1'].id = 'web-1';
  assert.throws(() => normalizeConfig(bad), /UUID/);
});

test('配置：jumpserver.baseUrl 可覆盖，格式不对报错', () => {
  const ok = structuredClone(RAW);
  ok.jumpserver = { baseUrl: 'https://js.example.com:8443/' };
  assert.equal(normalizeConfig(ok).jumpserver.baseUrl, 'https://js.example.com:8443');
  const bad = structuredClone(RAW);
  bad.jumpserver = { baseUrl: 'js.example.com' };
  assert.throws(() => normalizeConfig(bad), /baseUrl/);
});

test('配置：jumpserver.baseUrl 拒绝明文 HTTP（密码和动态码经此提交）', () => {
  const bad = structuredClone(RAW);
  bad.jumpserver = { baseUrl: 'http://js.example.com' };
  assert.throws(() => normalizeConfig(bad), /HTTPS/);
});

test('配置校验：默认账号是特权账号报错', () => {
  const bad = structuredClone(RAW);
  bad.assets['web-1'].defaultAccount = 'admin';
  assert.throws(() => normalizeConfig(bad), /不能是特权账号/);
});

test('配置拒绝嵌套机密字段，允许同名资产与账号', () => {
  const valid = structuredClone(RAW);
  valid.assets.token = { accounts: ['password'] };
  assert.deepEqual(normalizeConfig(valid).assets.token.accounts, ['password']);

  for (const extra of [
    { jumpserver: { password: 'private-value' } },
    { assets: { sample: { accounts: ['ops'], token: 'private-value' } } },
    { custom: [{ settings: { totpSecret: 'private-value' } }] },
  ]) {
    assert.throws(() => normalizeConfig({ ...valid, ...extra }), (error) => {
      assert.match(error.message, /禁止存放/);
      assert.doesNotMatch(error.message, /private-value/);
      return true;
    });
  }
});

test('账号解析：默认非特权，特权需显式 + privileged', () => {
  const a = normalizeConfig(RAW).assets['web-1'];
  assert.equal(resolveAccount(a, undefined), 'ops');
  assert.throws(() => resolveAccount(a, 'admin'), /特权账号/);
  assert.equal(resolveAccount(a, 'admin', true), 'admin');
  assert.throws(() => resolveAccount(a, 'root', true), /未配置账号/);
});

// ---------- prompt ----------
test('弹窗输出解析：OTP 只接受 6-8 位数字', () => {
  assert.equal(parsePinentryOutput('OK Pleased\r\nD 123456\r\nOK\r\n'), '123456');
  assert.equal(parsePinentryOutput('OK\nERR 83886179 Operation cancelled\n'), null);
  assert.equal(parseOsascriptOutput('654321\n'), '654321');
  assert.equal(parseOsascriptOutput('abc\n'), null);
  assert.equal(parseOsascriptOutput(''), null);
});

test('弹窗输出解析：密码保留原样，仅还原 Assuan 的 % 与换行编码', () => {
  assert.equal(parsePinentryPassword('OK\r\nD pa%25ss word\r\nOK\r\n'), 'pa%ss word');
  assert.equal(parsePinentryPassword('ERR 83886179 Operation cancelled\n'), null);
  assert.equal(parseOsascriptPassword(' 密码 with space \n'), ' 密码 with space ');
  assert.equal(parseOsascriptPassword('\n'), null);
  assert.equal(parseOsascriptPassword(''), null);
});

test('SSH 远程会话中拒绝弹窗', () => {
  assert.match(headlessReason({ SSH_CONNECTION: '1 2 3 4' }, 'darwin'), /SSH/);
  assert.equal(headlessReason({}, 'darwin'), null);
  assert.equal(headlessReason({}, 'win32'), null);
  assert.match(headlessReason({}, 'linux'), /linux/);
});

// ---------- 登录态与令牌 ----------
test('KoKo 令牌用户名格式', () => {
  assert.equal(tokenUsername('abc-123'), 'JMS-abc-123');
});

test('登录只弹一次密码和 OTP，之后每条命令各用一次性令牌，不再弹窗', async () => {
  const { pool, config, clients, api, prompts, passwords } = makePool();
  const asset = config.assets['web-1'];
  const r1 = await pool.run(asset, 'ops', 'id', 1000);
  const r2 = await pool.run(asset, 'ops', 'uptime', 1000);
  assert.equal(r1.exitCode, 0);
  assert.equal(r2.stdout, 'ran:uptime\n');
  assert.equal(passwords(), 1);
  assert.equal(prompts(), 1);
  assert.equal(api.logins, 1);
  assert.equal(api.tokens.length, 2);
  assert.equal(api.assetLookups, 0); // 配置里写了 id，不用再查
  assert.equal(api.accountLookups, 1); // 账号别名只查一次
  assert.deepEqual(api.tokens.map((t) => t.alias), ['alias-ops', 'alias-ops']);
  assert.equal(clients.length, 2); // 每条命令一条短连接
  assert.equal(clients[0].opts.username, 'JMS-tok-1');
  assert.equal(clients[1].opts.username, 'JMS-tok-2');
  assert.equal(clients[0].opts.password, 'secret-1');
  assert.ok(clients.every((c) => c.ended)); // 执行完即断开
  assert.equal(r1.sessionExpiresAt, pool.sessions.get('login').expiresAt);
  pool.closeAll();
});

test('密码只用于登录，不被登录态保留', async () => {
  const { pool, config, api } = makePool();
  await pool.run(config.assets['web-1'], 'ops', 'id', 1000);
  assert.equal(api.lastLogin.passwordLength, 'pw-secret-1'.length);
  assert.ok(!JSON.stringify([...pool.sessions.values()].map(({ timer, ...rest }) => rest)).includes('pw-secret-1'));
  pool.closeAll();
});

test('并发调用共用一次登录', async () => {
  const { pool, config, api, prompts, passwords } = makePool();
  const asset = config.assets['web-1'];
  await Promise.all([pool.run(asset, 'ops', 'a', 1000), pool.run(asset, 'ops', 'b', 1000)]);
  assert.equal(api.logins, 1);
  assert.equal(passwords(), 1);
  assert.equal(prompts(), 1);
  pool.closeAll();
});

test('换账号不再要 MFA，各自用对应账号别名申请令牌', async () => {
  const { pool, config, api, prompts } = makePool();
  const asset = config.assets['web-1'];
  await pool.run(asset, 'ops', 'id', 1000);
  await pool.run(asset, 'admin', 'id', 1000);
  assert.equal(prompts(), 1);
  assert.deepEqual(api.tokens.map((t) => t.alias), ['alias-ops', 'alias-admin']);
  pool.closeAll();
});

test('资产没写 id 时按名称查，查不到给出可读原因', async () => {
  const raw = structuredClone(RAW);
  delete raw.assets['web-1'].id;
  const { pool, config, api } = makePool({}, {}, raw);
  await pool.run(config.assets['web-1'], 'ops', 'id', 1000);
  assert.equal(api.assetLookups, 1);
  assert.equal(api.tokens[0].assetId, ASSET_ID);

  const ghost = structuredClone(RAW);
  ghost.assets['ghost-1'] = { accounts: ['ops'] };
  const g = makePool({}, {}, ghost);
  await assert.rejects(g.pool.run(g.config.assets['ghost-1'], 'ops', 'id', 1000), /没有授权给你的资产 ghost-1/);
  pool.closeAll();
  g.pool.closeAll();
});

test('JumpServer 没授权这个账号时给出已授权列表', async () => {
  const { pool, config } = makePool();
  await assert.rejects(pool.run(config.assets['web-1'], 'ghost', 'id', 1000), /没有授权给你的账号 ghost，已授权: ops, admin/);
  pool.closeAll();
});

test('取消密码时不发起登录，也不留下登录态', async () => {
  const { pool, config, api, prompts } = makePool({ password: null });
  await assert.rejects(pool.run(config.assets['web-1'], 'ops', 'id', 1000), /未输入密码/);
  assert.equal(api.logins, 0);
  assert.equal(prompts(), 0);
  assert.equal(pool.sessions.size, 0);
});

test('取消 OTP 时登录失败且不缓存', async () => {
  const { pool, config } = makePool({ otp: null });
  await assert.rejects(pool.run(config.assets['web-1'], 'ops', 'id', 1000), /未输入 OTP/);
  assert.equal(pool.sessions.size, 0);
  assert.equal(pool.pending.size, 0);
});

test('OTP 被拒绝时给出可读原因，且不缓存登录态', async () => {
  const { pool, config } = makePool({ otp: '000000' });
  await assert.rejects(pool.run(config.assets['web-1'], 'ops', 'id', 1000), /MFA 验证失败/);
  assert.equal(pool.sessions.size, 0);
});

test('主机指纹不符时拒绝连接', async () => {
  const { pool, config } = makePool({ hostKey: Buffer.from('evil') });
  await assert.rejects(pool.run(config.assets['web-1'], 'ops', 'id', 1000), /指纹/);
  pool.closeAll();
});

test('KoKo 仍要求 MFA 时不回答，直接报错', async () => {
  const { pool, config, clients } = makePool({ mfa: true });
  await assert.rejects(pool.run(config.assets['web-1'], 'ops', 'id', 1000), /仍要求 MFA/);
  assert.deepEqual(clients[0].answers, ['']); // 只给空答案让握手结束，不提交任何动态码
  assert.equal(clients[0].ended, true);
  pool.closeAll();
});

test('到达有效期后再执行，重新登录', async () => {
  let now = 1_000_000;
  const { pool, config, api, prompts } = makePool({}, { now: () => now });
  const asset = config.assets['web-1'];
  await pool.run(asset, 'ops', 'id', 1000);
  now += config.ttlMs + 1;
  await pool.run(asset, 'ops', 'id', 1000);
  assert.equal(api.logins, 2);
  assert.equal(prompts(), 2);
  pool.closeAll();
});

test('TTL 定时器到点自动结束登录态', async () => {
  mock.timers.enable({ apis: ['setTimeout'] });
  try {
    const { pool, config } = makePool();
    await pool.ensureLogin();
    assert.equal(pool.sessions.size, 1);
    mock.timers.tick(config.ttlMs);
    assert.equal(pool.sessions.size, 0);
  } finally {
    mock.timers.reset();
  }
});

test('有效期取本地上限与服务端过期时间中较早者', async () => {
  const now = 1_000_000;
  const { pool, config } = makePool({ loginExpiresAt: now + 10 * 60_000 }, { now: () => now });
  await pool.ensureLogin();
  assert.equal(pool.status()[0].remainingMinutes, 10);
  assert.ok(config.ttlMs > 10 * 60_000);
  pool.closeAll();
});

test('登录态被服务端判失效时重新登录一次再重试', async () => {
  const { pool, config, api, prompts, passwords } = makePool({ unauthorizedOnce: true });
  const r = await pool.run(config.assets['web-1'], 'ops', 'id', 1000);
  assert.equal(r.exitCode, 0);
  assert.equal(api.logins, 2);
  assert.equal(passwords(), 2);
  assert.equal(prompts(), 2);
  pool.closeAll();
});

test('账号别名失效时刷新一次资产信息，仍失败则报错', async () => {
  const { JmsApiError } = await import('../src/jumpserver.js');
  const { pool, config, api } = makePool({ tokenError: new JmsApiError('申请连接令牌失败: Account not found', { code: 'perm_account_invalid', status: 400 }) });
  await assert.rejects(pool.run(config.assets['web-1'], 'ops', 'id', 1000), /Account not found/);
  assert.equal(api.accountLookups, 2); // 刷新了一次，没有死循环
  pool.closeAll();
});

test('命令超时只关这条通道，登录态保留，下一条命令不受影响', async () => {
  const { pool, config, clients } = makePool({ exec: (cmd) => (cmd === 'sleep 999' ? 'hang' : undefined) });
  const asset = config.assets['web-1'];
  const r = await pool.run(asset, 'ops', 'sleep 999', 50);
  assert.equal(r.timedOut, true);
  assert.equal(clients[0].ended, true);
  assert.equal(pool.sessions.size, 1);
  assert.equal((await pool.run(asset, 'ops', 'id', 1000)).exitCode, 0);
  pool.closeAll();
});

test('输出超过上限时截断', async () => {
  const big = 'x'.repeat(300 * 1024);
  const { pool, config } = makePool({ exec: () => big });
  const r = await pool.run(config.assets['web-1'], 'ops', 'cat big', 1000);
  assert.equal(r.truncated, true);
  assert.equal(r.stdout.length, 256 * 1024);
  pool.closeAll();
});

test('status 只给元数据，closeAll 后清空', async () => {
  const { pool } = makePool();
  await pool.ensureLogin();
  const s = pool.status();
  assert.equal(s.length, 1);
  assert.deepEqual(Object.keys(s[0]).sort(), ['account', 'asset', 'connectedAt', 'expiresAt', 'remainingMinutes']);
  assert.equal(pool.closeAll('test'), 1);
  assert.equal(pool.status().length, 0);
});

// ---------- 健壮性 ----------
test('多字节字符被分块切开时不乱码', async () => {
  const zh = Buffer.from('中文输出\n');
  const { pool, config } = makePool({ exec: () => [zh.subarray(0, 4), zh.subarray(4)] });
  const r = await pool.run(config.assets['web-1'], 'ops', 'echo', 1000);
  assert.equal(r.stdout, '中文输出\n');
  pool.closeAll();
});

test('超时后通道迟迟不关也能返回', async () => {
  const { pool, config, clients } = makePool({ exec: (cmd) => (cmd === 'stuck' ? 'stuck' : undefined) }, { killGraceMs: 30 });
  const asset = config.assets['web-1'];
  const r = await pool.run(asset, 'ops', 'stuck', 20);
  assert.equal(r.timedOut, true);
  assert.equal(clients[0].lastStream.destroyed, true);
  assert.equal((await pool.run(asset, 'ops', 'id', 1000)).exitCode, 0);
  pool.closeAll();
});

test('通道打不开时报错并断开这条连接，登录态保留', async () => {
  const { pool, config, clients } = makePool({ exec: () => 'openfail' });
  await assert.rejects(pool.run(config.assets['web-1'], 'ops', 'id', 1000), /打开执行通道失败/);
  assert.equal(clients[0].ended, true);
  assert.equal(pool.sessions.size, 1);
  pool.closeAll();
});

// ---------- 远端超时包装与主机名核对 ----------
test('远端 timeout 包装：引号安全；主机名核对不包装，且只核对一次', async () => {
  const { JmsService, shQuote } = await import('../src/service.js');
  assert.equal(shQuote("echo 'a b'"), `'echo '\\''a b'\\'''`);
  const { pool, config, allExecs } = makePool();
  const svc = new JmsService(config, pool);
  const r = await svc.exec({ asset: 'web-1', command: "echo 'hi' && sleep 1", timeout_sec: 7 });
  assert.equal(r.exitCode, 0);
  assert.equal(r.timedOut, undefined);
  await svc.exec({ asset: 'web-1', command: 'uptime' });
  assert.deepEqual(allExecs(), ['hostname', `timeout -k 5 7 bash -c 'echo '\\''hi'\\'' && sleep 1'`, `timeout -k 5 60 bash -c 'uptime'`]);
  pool.closeAll();
});

test('主机名对不上时不执行命令', async () => {
  const { JmsService } = await import('../src/service.js');
  const { pool, config, allExecs } = makePool({ exec: (cmd) => (cmd === 'hostname' ? 'other-host\n' : undefined) });
  await assert.rejects(new JmsService(config, pool).exec({ asset: 'web-1', command: 'rm -rf /tmp/x' }), /主机名核对失败：期望 web-1，实际 other-host/);
  assert.deepEqual(allExecs(), ['hostname']);
  pool.closeAll();
});

test('远端 timeout 退出码 124/137 视为超时并说明', async () => {
  const { JmsService } = await import('../src/service.js');
  for (const code of [124, 137]) {
    const { pool, config } = makePool({ exitCode: (cmd) => (cmd.startsWith('timeout') ? code : 0) });
    const r = await new JmsService(config, pool).exec({ asset: 'web-1', command: 'sleep 99', timeout_sec: 1 });
    assert.equal(r.timedOut, true);
    assert.match(r.note, /远端 timeout 已结束/);
    pool.closeAll();
  }
});

test('资产关闭 remoteTimeout 时原样执行', async () => {
  const { JmsService } = await import('../src/service.js');
  const raw = structuredClone(RAW);
  raw.assets['web-1'].remoteTimeout = false;
  const { pool, config, allExecs } = makePool({}, {}, raw);
  const r = await new JmsService(config, pool).exec({ asset: 'web-1', command: 'uptime' });
  assert.equal(r.exitCode, 0);
  assert.equal(allExecs()[1], 'uptime');
  pool.closeAll();
});

test('jms_logout 结束登录态并清空主机名核对记录，之后重新登录', async () => {
  const { JmsService } = await import('../src/service.js');
  const { pool, config, api, allExecs } = makePool();
  const svc = new JmsService(config, pool);
  await svc.exec({ asset: 'web-1', command: 'id' });
  assert.deepEqual(await svc.logout(), { closed: 1 });
  assert.equal(svc.list().activeSessions.length, 0);
  await svc.exec({ asset: 'web-1', command: 'id' });
  assert.equal(api.logins, 2);
  assert.equal(allExecs().filter((c) => c === 'hostname').length, 2);
  pool.closeAll();
});

// ---------- 弹窗文案 ----------
test('登录弹窗：说明为什么要密码、谁触发的、密码怎么处理、多久自动关闭，并分密码与动态码两步', async () => {
  const { pool, config, seen } = makePool();
  await pool.run(config.assets['web-1'], 'ops', 'id', 1000);
  const pw = seen.password[0];
  assert.equal(pw.title, 'JumpServer 登录 - alice');
  assert.equal(pw.headline, '输入 JumpServer 登录密码');
  assert.equal(pw.okLabel, '登录');
  assert.equal(pw.timeoutSec, 300);
  assert.match(pw.detail, /AI 助手请求在 web-1 上以 ops 执行命令，需要先登录 JumpServer/);
  assert.match(pw.detail, /用户：alice（koko\.test）/);
  assert.match(pw.detail, /为什么要输入密码：/);
  assert.match(pw.detail, /不会保存、不写入日志，也不会交给 AI/);
  assert.match(pw.detail, /最长 1 小时/);
  assert.match(pw.detail, /第 1 步 \/ 共 2 步 · 5 分钟内未输入，窗口将自动关闭/);
  const otp = seen.otp[0];
  assert.equal(otp.headline, '输入 MFA 动态码');
  assert.equal(otp.okLabel, '验证');
  assert.equal(otp.timeoutSec, 120);
  assert.match(otp.detail, /密码已通过/);
  assert.match(otp.detail, /第 2 步 \/ 共 2 步 · 2 分钟内未输入，窗口将自动关闭/);
  assert.equal(pw.error, null);
  assert.ok(!pw.description.includes('⚠️'));
  assert.ok(pw.description.startsWith('输入 JumpServer 登录密码')); // 整段文字给 pinentry 与兜底样式用
  pool.closeAll();
});

test('登录弹窗：特权账号明确标注；没有触发信息时不写', async () => {
  const { pool, config, seen } = makePool();
  await pool.run(config.assets['web-1'], 'admin', 'id', 1000);
  assert.match(seen.password[0].detail, /以 admin（特权账号） 执行命令/);
  pool.closeAll();
  assert.ok(!loginDescription({ user: 'u', host: 'h', ttlMs: 24 * 3600_000, step: 'password' }).includes('AI 助手请求'));
  assert.ok(loginDescription({ user: 'u', host: 'h', ttlMs: 24 * 3600_000, step: 'password' }).includes('最长 24 小时'));
});

// ---------- 输错时的提示与重输 ----------
test('密码输错且剩余次数充足：弹窗里写明原因并让用户重输，不打扰 AI', async () => {
  const { pool, api, seen, shown, passwords, prompts } = makePool({ correctPassword: 'right-pw', password: ['wrong-pw', 'right-pw'], remaining: 6 });
  await pool.ensureLogin();
  assert.equal(passwords(), 2);
  assert.equal(api.logins, 2);
  assert.equal(prompts(), 1); // 第一次密码就没过，动态码只问了一次
  assert.match(seen.password[1].description, /^⚠️ 密码不正确，还剩 6 次机会。请重新输入。/);
  assert.deepEqual(shown.errors, []);
  assert.equal(pool.sessions.size, 1);
  pool.closeAll();
});

test('密码输错且剩余次数不足：不再让用户当场重输，弹出提示框说明剩余次数与锁定风险', async () => {
  const { pool, shown, passwords } = makePool({ correctPassword: 'right-pw', password: 'wrong-pw', remaining: 2 });
  await assert.rejects(pool.ensureLogin(), /用户名或密码错误/);
  assert.equal(passwords(), 1);
  assert.equal(shown.errors.length, 1);
  assert.equal(shown.errors[0].title, 'JumpServer 登录失败 - alice');
  assert.match(shown.errors[0].message, /密码不正确，还剩 2 次机会/);
  assert.match(shown.errors[0].message, /锁定账号 30 分钟/);
  assert.equal(pool.sessions.size, 0);
});

test('密码连续输错最多重输 2 次（共 3 次），之后弹出失败提示', async () => {
  const { pool, shown, passwords } = makePool({ correctPassword: 'right-pw', password: 'wrong-pw', remaining: 6 });
  await assert.rejects(pool.ensureLogin(), /用户名或密码错误/);
  assert.equal(passwords(), 3);
  assert.equal(shown.errors.length, 1);
});

test('动态码输错：弹窗里写明原因并让用户重输，密码不用再输', async () => {
  const { pool, seen, shown, passwords, prompts } = makePool({ otp: ['000000', '123456'] });
  await pool.ensureLogin();
  assert.equal(passwords(), 1);
  assert.equal(prompts(), 2);
  assert.match(seen.otp[1].description, /^⚠️ 动态码不正确/);
  assert.deepEqual(shown.errors, []);
  pool.closeAll();
});

test('动态码连续输错 3 次：提示用户等新动态码，不再继续', async () => {
  const { pool, shown, prompts } = makePool({ otp: '000000' });
  await assert.rejects(pool.ensureLogin(), /MFA 验证失败/);
  assert.equal(prompts(), 3);
  assert.equal(shown.errors.length, 1);
  assert.match(shown.errors[0].message, /动态码验证失败.*新的动态码/);
});

test('用户主动取消不算失败，不弹错误提示', async () => {
  const a = makePool({ password: null });
  await assert.rejects(a.pool.ensureLogin(), /未输入密码/);
  const b = makePool({ otp: null });
  await assert.rejects(b.pool.ensureLogin(), /未输入 OTP/);
  assert.deepEqual([...a.shown.errors, ...b.shown.errors], []);
});

test('网络不通时提示检查 JumpServer 地址是否可达', async () => {
  const { JmsApiError } = await import('../src/jumpserver.js');
  const { failureMessage } = await import('../src/session.js');
  assert.match(failureMessage(new JmsApiError('无法连接 JumpServer https://x: ECONNRESET', { code: 'network' })), /本机可以访问配置的 JumpServer 地址/);
  assert.match(failureMessage(new JmsApiError('登录失败: boom')), /^登录失败：登录失败: boom/);
});

test('登录成功后发非打断式通知，写明用户与有效期', async () => {
  const { pool, shown } = makePool();
  await pool.ensureLogin();
  assert.equal(shown.notices.length, 1);
  assert.equal(shown.notices[0].title, 'JumpServer 已登录');
  assert.match(shown.notices[0].message, /alice 登录成功，有效期至 .+期间 AI 连接各服务器不再需要输入/);
  pool.closeAll();
});

// ---------- 特殊字符 ----------
const NASTY = 'p@ss"w\\o\'rd%&;$`!#中文 空格 ';

test('含引号、反斜杠、%、$、反引号、中文和首尾空格的密码，原样交给登录接口', async () => {
  const { pool, api } = makePool({ password: NASTY });
  await pool.ensureLogin();
  assert.deepEqual(api.passwordsSeen, [NASTY]);
  pool.closeAll();
});

test('弹窗输出解析：特殊字符密码经 osascript 与 pinentry 都能原样还原', () => {
  assert.equal(parseOsascriptPassword(`${NASTY}\n`), NASTY);
  const assuan = `OK\nD ${NASTY.replace(/%/g, '%25')}\nOK\n`;
  assert.equal(parsePinentryPassword(assuan), NASTY);
  // 密码里本来就含 "%0A" 字样时，不能被误还原成换行
  assert.equal(parsePinentryPassword('D a%250Ab\n'), 'a%0Ab');
});

test('提示框文本含引号、反斜杠、换行时 AppleScript 与 Assuan 转义正确', async () => {
  const { escAppleScript, escAssuan } = await import('../src/prompt.js');
  assert.equal(escAppleScript('密码 "x"\\y\n第二行'), '密码 \\"x\\"\\\\y\\n第二行');
  assert.equal(escAssuan('a%b\r\nc'), 'a%25b%0D%0Ac');
});

test('弹窗文本转义：AppleScript 换行与引号、Assuan 百分号编码', async () => {
  const { escAppleScript, escAssuan } = await import('../src/prompt.js');
  assert.equal(escAppleScript('a "b"\nc\\d'), 'a \\"b\\"\\nc\\\\d');
  assert.equal(escAssuan('50%\n下一行'), '50%25%0A下一行');
});

// ---------- 弹窗超时 ----------
test('弹窗超时：通知用户窗口已关闭，给 AI 明确原因，不再弹错误提示框', async () => {
  const a = makePool({ password: 'TIMEOUT' });
  await assert.rejects(a.pool.ensureLogin(), (e) => e.code === 'prompt_timeout' && /密码窗口等待 5 分钟无人输入，已自动关闭/.test(e.message));
  assert.equal(a.api.logins, 0);
  assert.deepEqual(a.shown.errors, []);
  assert.equal(a.shown.notices[0].title, 'JumpServer 登录窗口已超时');
  assert.match(a.shown.notices[0].message, /5 分钟内没有输入.*让 AI 重新发起/);

  const b = makePool({ otp: 'TIMEOUT' });
  await assert.rejects(b.pool.ensureLogin(), (e) => e.code === 'prompt_timeout' && /动态码窗口等待 2 分钟/.test(e.message));
  assert.deepEqual(b.shown.errors, []);
  assert.equal(b.pool.sessions.size, 0);
});

test('等待预算：覆盖密码 3 次与动态码 3 次的最长弹窗时间', async () => {
  const { LOGIN_BUDGET_MS } = await import('../src/session.js');
  assert.equal(LOGIN_BUDGET_MS, (3 * 300 + 3 * 120 + 60) * 1000);
});

test('弹窗整段文字：错误提示置顶，标题与说明依次排开', async () => {
  const { composeDescription, PromptTimeoutError } = await import('../src/prompt.js');
  assert.equal(composeDescription({ headline: 'H', detail: 'D', error: null }), 'H\n\nD');
  assert.equal(composeDescription({ headline: 'H', detail: 'D', error: 'E' }), '⚠️ E\n\nH\n\nD');
  const e = new PromptTimeoutError(300);
  assert.equal(e.code, 'prompt_timeout');
  assert.match(e.message, /5 分钟/);
});

// ---------- 注销与在途登录 ----------
const gate = () => { let open; const p = new Promise((r) => { open = r; }); return { p, open }; };

test('注销发生在等待密码期间：不再提交密码，登录作废，不写入登录态', async () => {
  const g = gate();
  const { pool, config, api } = makePool({}, { passwordPrompt: async () => { await g.p; return 'pw-secret-1'; } });
  const run = pool.run(config.assets['web-1'], 'ops', 'id', 1000);
  await new Promise((r) => setImmediate(r));
  pool.closeAll('手动注销');
  g.open();
  await assert.rejects(run, /已执行注销/);
  assert.equal(api.logins, 0);
  assert.equal(pool.sessions.size, 0);
});

test('注销发生在等待动态码期间：认证结果被丢弃，登录态不被写入', async () => {
  const g = gate();
  const { pool, config, api } = makePool({}, { otpPrompt: async () => { await g.p; return '123456'; } });
  const run = pool.run(config.assets['web-1'], 'ops', 'id', 1000);
  await new Promise((r) => setImmediate(r));
  pool.closeAll('手动注销');
  g.open();
  await assert.rejects(run, /已执行注销/);
  assert.equal(api.logins, 1);
  assert.equal(pool.sessions.size, 0);
  assert.equal(pool.pending.size, 0);
});

test('注销之后的新调用另起一次登录，不复用已作废的登录', async () => {
  const g = gate();
  let n = 0;
  const { pool, config, api } = makePool({}, { passwordPrompt: async () => { if (++n === 1) await g.p; return 'pw-secret-1'; } });
  const first = pool.run(config.assets['web-1'], 'ops', 'id', 1000);
  await new Promise((r) => setImmediate(r));
  pool.closeAll('手动注销');
  const second = await pool.run(config.assets['web-1'], 'ops', 'id', 1000);
  assert.equal(second.exitCode, 0);
  g.open();
  await assert.rejects(first, /已执行注销/);
  assert.equal(api.logins, 1);
  assert.equal(pool.sessions.size, 1); // 第二次登录的登录态没有被第一次的收尾清掉
  pool.closeAll();
});

// ---------- 账号重名 ----------
test('账号名同时匹配多个授权账号：拒绝，不取第一个', async () => {
  const { pool, config, api } = makePool();
  api.assetAccounts = async () => [
    { alias: 'alias-1', name: 'ops', username: 'x1' },
    { alias: 'alias-2', name: 'y', username: 'ops' },
  ];
  await assert.rejects(pool.run(config.assets['web-1'], 'ops', 'id', 1000), /匹配到多个授权账号/);
  assert.equal(api.tokens.length, 0);
  pool.closeAll();
});

test('普通账号名撞到特权账号：拒绝，不申请令牌', async () => {
  const { pool, config, api } = makePool();
  api.assetAccounts = async () => [{ alias: 'alias-admin', name: 'ops', username: 'admin' }];
  await assert.rejects(pool.run(config.assets['web-1'], 'ops', 'id', 1000), /实际对应特权账号/);
  assert.equal(api.tokens.length, 0);
  pool.closeAll();
});

// ---------- P2 ----------
test('IPC 逐行解析：多字节中文被切在两个数据块之间也不损坏', async () => {
  const { lineReader } = await import('../src/ipc.js');
  const got = [];
  const feed = lineReader((l) => got.push(l));
  const b = Buffer.from(`${JSON.stringify({ s: '中文命令' })}\n`);
  feed(b.subarray(0, 7)); // 切在“中”的中间
  feed(b.subarray(7, 11));
  feed(b.subarray(11));
  assert.deepEqual(got.map((l) => JSON.parse(l)), [{ s: '中文命令' }]);
});

test('登录过期后重新登录，主机名重新核对', async () => {
  const { JmsService } = await import('../src/service.js');
  let now = 1_000_000;
  const { pool, config, allExecs } = makePool({}, { now: () => now });
  const svc = new JmsService(config, pool);
  await svc.exec({ asset: 'web-1', command: 'id' });
  await svc.exec({ asset: 'web-1', command: 'id' });
  assert.equal(allExecs().filter((c) => c === 'hostname').length, 1); // 同一登录态内只核对一次
  now += config.ttlMs + 1;
  await svc.exec({ asset: 'web-1', command: 'id' });
  assert.equal(allExecs().filter((c) => c === 'hostname').length, 2);
  pool.closeAll();
});

test('KoKo 不确认执行通道时，到时报错而不是一直等', async () => {
  const { pool, config } = makePool({ exec: () => 'noopen' });
  const t0 = Date.now();
  await assert.rejects(pool.run(config.assets['web-1'], 'ops', 'id', 50), /打开执行通道超时/);
  assert.ok(Date.now() - t0 < 2000);
  pool.closeAll();
});

test('登录期内新增授权账号：缓存未命中时自动重拉一次账号列表，仍无则只查两次报错', async () => {
  const raw = structuredClone(RAW);
  raw.assets['web-1'].accounts = ['ops', 'readonly', 'admin'];
  const { pool, config, api } = makePool({}, {}, raw);
  let calls = 0;
  api.assetAccounts = async () => {
    calls++;
    if (calls === 1) return [{ alias: 'alias-ops', name: 'ops', username: 'ops' }];
    return [
      { alias: 'alias-ops', name: 'ops', username: 'ops' },
      { alias: 'alias-ro', name: 'readonly', username: 'readonly' },
    ];
  };
  await pool.run(config.assets['web-1'], 'ops', 'id', 1000);
  assert.equal(calls, 1);
  // 期间服务端新增了 readonly 授权，缓存未命中应自动重拉一次并成功
  const r = await pool.run(config.assets['web-1'], 'readonly', 'id', 1000);
  assert.equal(r.exitCode, 0);
  assert.equal(calls, 2);
  // 请求确实未授权的 admin 时：重拉一次仍无，报错且不死循环
  await assert.rejects(pool.run(config.assets['web-1'], 'admin', 'id', 1000), /没有授权给你的账号 admin/);
  assert.equal(calls, 3);
  pool.closeAll();
});

// ---------- P0：系统凭据库托管密码（仅 TOTP）与登录态持久化 ----------
test('配置 auth 选项：默认 keychain-totp + persistSession=true，interactive 默认不持久化，禁止放机密', () => {
  const def = normalizeConfig(RAW);
  assert.deepEqual(def.auth, { mode: 'keychain-totp', persistSession: true, otpChannel: 'auto' });

  const inter = structuredClone(RAW);
  inter.auth = { mode: 'interactive' };
  assert.deepEqual(normalizeConfig(inter).auth, { mode: 'interactive', persistSession: false, otpChannel: 'prompt' });

  const interPersist = structuredClone(RAW);
  interPersist.auth = { mode: 'interactive', persistSession: true };
  assert.deepEqual(normalizeConfig(interPersist).auth, { mode: 'interactive', persistSession: true, otpChannel: 'prompt' });

  const badMode = structuredClone(RAW);
  badMode.auth = { mode: 'magic' };
  assert.throws(() => normalizeConfig(badMode), /auth\.mode/);

  const badPersist = structuredClone(RAW);
  badPersist.auth = { persistSession: 'yes' };
  assert.throws(() => normalizeConfig(badPersist), /persistSession/);

  const withSecret = structuredClone(RAW);
  withSecret.auth = { mode: 'keychain-totp', password: 'leak' };
  assert.throws(() => normalizeConfig(withSecret), /禁止存放/);
});

test('keychain-totp：首次登录保存密码到系统凭据库，过期后再登仅弹 1 个 TOTP 窗口', async () => {
  const { createMemorySecretStore } = await import('../src/secret-store.js');
  const secretStore = createMemorySecretStore();
  let now = 1_000_000;
  const { pool, config, api, seen, passwords, prompts } = makePool({}, { secretStore, now: () => now });
  const asset = config.assets['web-1'];

  // 第一次：凭据库无密码，需输密码 + OTP，弹窗明确说明密码将加密保存
  await pool.run(asset, 'ops', 'id', 1000);
  assert.equal(passwords(), 1);
  assert.equal(prompts(), 1);
  assert.match(seen.password[0].detail, /加密保存到本机系统凭据库/);
  assert.equal(pool.authStatus().savedPassword, true);

  // 到期后再执行：直接用系统凭据库密码，只弹 1 个 TOTP 窗口，且带上触发上下文
  now += config.ttlMs + 1;
  await pool.run(asset, 'admin', 'id', 1000);
  assert.equal(passwords(), 1);
  assert.equal(prompts(), 2);
  assert.equal(api.logins, 2);
  assert.match(seen.otp[1].detail, /AI 助手请求在 web-1 上以 admin（特权账号） 执行命令/);
  assert.match(seen.otp[1].detail, /已自动使用系统凭据库中的登录密码/);
  assert.match(seen.otp[1].detail, /仅 1 步/);
  pool.closeAll();
});

test('keychain-totp 防锁号熔断：已保存密码失效（改密）时立即清库并降级手输，成功后更新新密码', async () => {
  const { createMemorySecretStore } = await import('../src/secret-store.js');
  const secretStore = createMemorySecretStore();
  const pwKey = { baseUrl: 'https://koko.test', user: 'alice', kind: 'password' };
  await secretStore.set(pwKey, 'old-pw');

  let now = 1_000_000;
  const { pool, config, api, seen, passwords, prompts } = makePool(
    { correctPassword: 'new-pw', password: 'new-pw', remaining: 6 },
    { secretStore, now: () => now },
  );
  const asset = config.assets['web-1'];

  await pool.run(asset, 'ops', 'id', 1000);
  assert.deepEqual(api.passwordsSeen, ['old-pw', 'new-pw']);
  assert.equal(passwords(), 1);
  assert.equal(prompts(), 1);
  assert.match(seen.password[0].description, /^⚠️ 系统凭据库中保存的密码已失效（可能已改密），已自动清除，还剩 6 次机会。请输入新密码。/);
  assert.equal(await secretStore.get(pwKey), 'new-pw');

  // 下次到期后使用已更新的新密码，仅弹 TOTP
  now += config.ttlMs + 1;
  await pool.run(asset, 'ops', 'id', 1000);
  assert.equal(passwords(), 1);
  assert.equal(prompts(), 2);
  pool.closeAll();
});

test('keychain-totp 防锁号：已保存密码失效且剩余次数不足 3 次时，清库并立即停止不重输', async () => {
  const { createMemorySecretStore } = await import('../src/secret-store.js');
  const secretStore = createMemorySecretStore();
  const pwKey = { baseUrl: 'https://koko.test', user: 'alice', kind: 'password' };
  await secretStore.set(pwKey, 'old-pw');

  const { pool, config, shown, passwords } = makePool(
    { correctPassword: 'new-pw', remaining: 2 },
    { secretStore },
  );
  await assert.rejects(pool.run(config.assets['web-1'], 'ops', 'id', 1000), /用户名或密码错误/);
  assert.equal(passwords(), 0);
  assert.equal(await secretStore.has(pwKey), false); // 旧密码已被清除
  assert.equal(shown.errors.length, 1);
  assert.match(shown.errors[0].message, /还剩 2 次机会/);
});

test('keychain-totp：仅取消或输错 OTP 时不清除已保存的密码', async () => {
  const { createMemorySecretStore } = await import('../src/secret-store.js');
  const secretStore = createMemorySecretStore();
  const pwKey = { baseUrl: 'https://koko.test', user: 'alice', kind: 'password' };
  await secretStore.set(pwKey, 'pw-secret-1');

  const { pool, config, passwords } = makePool({ otp: null }, { secretStore });
  await assert.rejects(pool.run(config.assets['web-1'], 'ops', 'id', 1000), /未输入 OTP/);
  assert.equal(passwords(), 0);
  assert.equal(await secretStore.get(pwKey), 'pw-secret-1');
  assert.equal(await secretStore.has({ ...pwKey, kind: 'password-attempt' }), false);
});

test('persistSession：新 SessionPool（模拟重启或换新 broker）自动恢复未过期登录态，0 弹窗', async () => {
  const { createMemorySecretStore } = await import('../src/secret-store.js');
  const secretStore = createMemorySecretStore();
  const now = 1_000_000;

  const first = makePool({}, { secretStore, now: () => now });
  await first.pool.run(first.config.assets['web-1'], 'ops', 'id', 1000);
  assert.equal(first.api.logins, 1);
  // 模拟进程退出（保留持久化登录态）
  first.pool.closeAll('SIGINT', { clearPersisted: false });

  // 模拟重启后的新实例
  const second = makePool({}, { secretStore, now: () => now + 60_000 });
  await second.pool.init();
  assert.equal(second.pool.status().length, 1);
  const r = await second.pool.run(second.config.assets['web-1'], 'ops', 'uptime', 1000);
  assert.equal(r.exitCode, 0);
  assert.equal(second.api.logins, 0);
  assert.equal(second.passwords(), 0);
  assert.equal(second.prompts(), 0);

  // 手动注销会同步清除持久化登录态，但保留已托管的密码
  second.pool.closeAll('手动注销');
  await second.pool.clearPersistedSession();

  const third = makePool({}, { secretStore, now: () => now + 120_000 });
  await third.pool.init();
  assert.equal(third.pool.status().length, 0);
  assert.equal(third.pool.authStatus().savedPassword, true);
  await third.pool.run(third.config.assets['web-1'], 'ops', 'id', 1000);
  assert.equal(third.passwords(), 0); // 仍保留密码，仅需输一次 TOTP
  assert.equal(third.prompts(), 1);
  third.pool.closeAll();
});

test('persistSession：已恢复的登录态被服务端判 401 时，自动清掉旧持久化态并用已存密码仅弹 TOTP 重登', async () => {
  const { createMemorySecretStore } = await import('../src/secret-store.js');
  const secretStore = createMemorySecretStore();
  const now = 1_000_000;

  const first = makePool({}, { secretStore, now: () => now });
  await first.pool.ensureLogin();
  first.pool.closeAll('重启', { clearPersisted: false });

  const second = makePool({ unauthorizedOnce: true }, { secretStore, now: () => now + 10_000 });
  const r = await second.pool.run(second.config.assets['web-1'], 'ops', 'id', 1000);
  assert.equal(r.exitCode, 0);
  assert.equal(second.api.logins, 1);
  assert.equal(second.passwords(), 0);
  assert.equal(second.prompts(), 1);
  second.pool.closeAll();
});

test('interactive 模式：绝不读取也不写入系统凭据库', async () => {
  const { createMemorySecretStore } = await import('../src/secret-store.js');
  const secretStore = createMemorySecretStore();
  const raw = structuredClone(RAW);
  raw.auth = { mode: 'interactive' };
  const { pool, config, passwords, prompts } = makePool({}, { secretStore }, raw);
  await pool.run(config.assets['web-1'], 'ops', 'id', 1000);
  assert.equal(passwords(), 1);
  assert.equal(prompts(), 1);
  assert.equal(secretStore.size(), 0);
  pool.closeAll();
});

const storedKey = (kind) => ({ baseUrl: 'https://koko.test', user: 'alice', kind });

test('keychain-totp：首次和已托管密码登录都需要服务端进行本次 OTP 验证', async () => {
  for (const saved of [false, true]) {
    const store = createMemorySecretStore();
    if (saved) await store.set(storedKey('password'), 'previous');
    const api = { login: async () => ({ token: 'no-challenge' }) };
    const { pool, passwords } = makePool({}, { secretStore: store, api });
    await assert.rejects(pool.ensureLogin(), /OTP/);
    assert.equal(passwords(), saved ? 0 : 1);
    assert.equal(pool.status().length, 0);
    assert.equal(await store.has(storedKey('session')), false);
    assert.equal(await store.has(storedKey('password')), saved);
  }
});

test('剩余尝试次数未知时立即停止并删除失效密码', async () => {
  const store = createMemorySecretStore();
  await store.set(storedKey('password'), 'old');
  const api = { login: async () => { throw Object.assign(new Error('用户名或密码错误'), { code: 'password_failed', remaining: null }); } };
  const { pool, passwords } = makePool({}, { api, secretStore: store });
  await assert.rejects(pool.ensureLogin(), /用户名或密码错误/);
  assert.equal(passwords(), 0);
  assert.equal(await store.has(storedKey('password')), false);
});

test('失效密码删不掉时，重启后仍须手输，成功后才能恢复托管', async () => {
  const store = createMemorySecretStore();
  await store.set(storedKey('password'), 'old');
  const remove = store.del;
  store.del = async (key) => {
    if (key.kind === 'password') throw new Error('删除被拒绝');
    return remove(key);
  };
  const first = makePool({ correctPassword: 'new' }, { secretStore: store });
  await assert.rejects(first.pool.ensureLogin(), /删除被拒绝/);
  assert.deepEqual(first.api.passwordsSeen, ['old']);
  const next = makePool({ correctPassword: 'new', password: 'new' }, { secretStore: store });
  await next.pool.init();
  await next.pool.syncAuthStatus();
  assert.equal(next.pool.authStatus().savedPassword, false);
  await next.pool.ensureLogin();
  assert.deepEqual(next.api.passwordsSeen, ['new']);
  assert.equal(next.passwords(), 1);
  assert.equal(next.pool.authStatus().savedPassword, true);
  await next.pool.logout();
  await next.pool.ensureLogin();
  assert.equal(next.passwords(), 1);
  await next.pool.logout();
});

test('注销等待在途令牌写完并删除，再启动不能恢复旧令牌', async () => {
  const store = createMemorySecretStore();
  const started = gate();
  const resume = gate();
  const put = store.set;
  store.set = async (key, value) => {
    if (key.kind === 'session') { started.open(); await resume.p; }
    return put(key, value);
  };
  const { pool } = makePool({}, { secretStore: store });
  const login = pool.ensureLogin();
  await started.p;
  const logout = pool.logout();
  resume.open();
  await assert.rejects(login, /已执行注销/);
  await logout;
  const next = makePool({}, { secretStore: store });
  await next.pool.init();
  assert.equal(next.pool.status().length, 0);
  assert.equal(await store.has(storedKey('password')), true);
});

test('清凭据等待在途密码写完，撤销期间的登录不能再写入', async () => {
  const store = createMemorySecretStore();
  const started = gate();
  const resume = gate();
  const put = store.set;
  store.set = async (key, value) => {
    if (key.kind === 'password') { started.open(); await resume.p; }
    return put(key, value);
  };
  const { pool } = makePool({}, { secretStore: store });
  const login = pool.ensureLogin();
  await started.p;
  const logout = pool.logout({ clearPassword: true });
  resume.open();
  await assert.rejects(login, /已执行注销/);
  const result = await logout;
  assert.equal(result.deletedPassword, true);
  assert.equal(store.size(), 0);
});

test('持久化成功才可接管，删除出错时注销返回错误', async () => {
  const store = createMemorySecretStore();
  const put = store.set;
  store.set = async (key, value) => {
    if (key.kind === 'session') throw new Error('不可写');
    return put(key, value);
  };
  const { pool } = makePool({}, { secretStore: store });
  await pool.ensureLogin();
  assert.equal(pool.canResumeSession, false);
  await pool.logout();
  store.set = put;
  await pool.ensureLogin();
  assert.equal(pool.canResumeSession, true);
  store.del = async () => { throw new Error('删除被拒绝'); };
  await assert.rejects(pool.logout(), /删除被拒绝/);
  assert.equal(pool.canResumeSession, false);
  assert.equal(pool.status().length, 0);
});

test('并行登录共用凭据库时只有一次自动提交', async () => {
  const store = createMemorySecretStore();
  await store.set(storedKey('password'), 'saved');
  const claim = store.claim.bind(store);
  const bothReady = gate();
  let attempts = 0;
  store.claim = async (...args) => {
    if (++attempts === 2) bothReady.open();
    await bothReady.p;
    return claim(...args);
  };
  const first = makePool({ password: null }, { secretStore: store });
  const second = makePool({ password: null }, { secretStore: store });
  const results = await Promise.allSettled([first.pool.ensureLogin(), second.pool.ensureLogin()]);
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 1);
  assert.equal(first.api.logins + second.api.logins, 1);
  assert.equal(first.passwords() + second.passwords(), 1);
  await first.pool.logout();
  await second.pool.logout();
});

test('令牌恢复期间注销不能重新装入旧令牌', async () => {
  const store = createMemorySecretStore();
  const first = makePool({}, { secretStore: store });
  await first.pool.ensureLogin();
  first.pool.closeAll('重启', { clearPersisted: false });
  const get = store.get;
  const started = gate();
  const resume = gate();
  store.get = async (key) => {
    const value = await get(key);
    if (key.kind === 'session') { started.open(); await resume.p; }
    return value;
  };
  const next = makePool({}, { secretStore: store });
  const login = next.pool.ensureLogin();
  await started.p;
  await next.pool.logout();
  resume.open();
  await assert.rejects(login, /已执行注销/);
  assert.equal(next.pool.status().length, 0);
  assert.equal(next.api.logins, 0);
});

test('手输成功但新密码写入失败时保留旧密码的防重放标记', async () => {
  const store = createMemorySecretStore();
  await store.set(storedKey('password'), 'old');
  await store.set(storedKey('password-attempt'), 'interrupted');
  const put = store.set;
  store.set = async (key, value) => {
    if (key.kind === 'password') throw new Error('不可写');
    return put(key, value);
  };
  const { pool, passwords, api } = makePool({ correctPassword: 'new', password: 'new' }, { secretStore: store });
  await pool.ensureLogin();
  assert.equal(passwords(), 1);
  assert.deepEqual(api.passwordsSeen, ['new']);
  assert.equal(await store.get(storedKey('password-attempt')), 'interrupted');
  assert.equal(await store.get(storedKey('password')), 'old');
  assert.equal(pool.authStatus().savedPassword, false);
  await pool.logout();
});

test('重登后再次收到 401 也清除持久化令牌，且不进行第三次登录', async () => {
  const store = createMemorySecretStore();
  const invalid = Object.assign(new Error('令牌无效'), { code: 'unauthorized' });
  const { pool, config, api } = makePool({ tokenError: invalid }, { secretStore: store });
  await assert.rejects(pool.run(config.assets['web-1'], 'ops', 'id', 1000), /令牌无效/);
  assert.equal(api.logins, 2);
  assert.equal(await store.has(storedKey('session')), false);
  assert.equal(pool.status().length, 0);
});

test('P1-1：注销进行中（持久化删除尚未完成）并发 exec 与 restoreSession 严禁恢复旧令牌', async () => {
  const { JmsService } = await import('../src/service.js');
  const store = createMemorySecretStore();
  const first = makePool({}, { secretStore: store });
  await first.pool.ensureLogin();
  first.pool.closeAll('重启', { clearPersisted: false });

  const delStarted = gate();
  const delResume = gate();
  const origDel = store.del.bind(store);
  store.del = async (key) => {
    if (key.kind === 'session') {
      delStarted.open();
      await delResume.p;
    }
    return origDel(key);
  };

  const poolEnv = makePool({}, { secretStore: store });
  await poolEnv.pool.init();
  assert.equal(poolEnv.pool.hasValidSession(), true);

  // 启动注销，在持久化删除完成前拦截（store 中旧 session 尚未被删）
  const pLogout = poolEnv.pool.logout();
  await delStarted.p;
  assert.equal(await store.has(storedKey('session')), true);

  // 注销进行中并发 restoreSession 与 challenge 模式 run/exec 均不得恢复旧令牌
  assert.equal(await poolEnv.pool.restoreSession(), false);
  assert.equal(poolEnv.pool.hasValidSession(), false);
  await assert.rejects(
    poolEnv.pool.run(poolEnv.config.assets['web-1'], 'ops', 'id', 1000, { otpMode: 'challenge' }),
    (e) => e.code === 'unauthorized',
  );
  const svcExecPromise = new JmsService(poolEnv.config, poolEnv.pool).exec({ asset: 'web-1', command: 'id' }, { otpMode: 'challenge' });

  delResume.open();
  await pLogout;

  const svcRes = await svcExecPromise;
  assert.equal(svcRes.status, 'otp_required');
  assert.deepEqual(poolEnv.allExecs(), []);
  assert.equal(poolEnv.pool.hasValidSession(), false);
  assert.equal(await store.has(storedKey('session')), false);

  const afterLogout = makePool({}, { secretStore: store });
  assert.equal(await afterLogout.pool.restoreSession(), false);
  assert.equal(afterLogout.pool.hasValidSession(), false);
});

test('P1-1：外部 CLI 注销前发起登录、注销后迟到保存被围栏拒绝且不覆盖已注销态', async () => {
  const store = createMemorySecretStore();
  await store.set(storedKey('password'), 'pw-saved');

  // 1. broker 已登录，外部 CLI 发起挑战（获取当前 fence），随后 broker 注销，再迟到完成 OTP 提交
  const brokerEnv = makePool({}, { secretStore: store });
  await brokerEnv.pool.ensureLogin();
  const cliEnv = makePool({}, { secretStore: store });
  const ch = await cliEnv.pool.beginOtpChallenge({ source: 'cli' }, { force: true });
  assert.equal(ch.status, 'otp_required');

  await brokerEnv.pool.logout();
  assert.equal(await store.has(storedKey('session')), false);
  assert.ok((parseFenceRecord(await store.get(storedKey('session-fence')))?.revokeGen ?? 0) >= 2);

  await assert.rejects(
    cliEnv.pool.completeOtpChallenge({ challengeId: ch.challengeId, code: '123456' }),
    (e) => e.code === 'revoked' && /已执行注销/.test(e.message),
  );
  assert.equal(cliEnv.pool.hasValidSession(), false);
  assert.equal(await store.has(storedKey('session')), false);

  // 2. 即使写入过程中并发发生了注销（写后复核围栏），也会自清理并拒绝覆盖已注销态
  const cliEnv2 = makePool({}, { secretStore: store });
  const ch2 = await cliEnv2.pool.beginOtpChallenge({ source: 'cli' }, { force: true });
  const setStarted = gate();
  const setResume = gate();
  const origSet = store.set.bind(store);
  store.set = async (key, value) => {
    if (key.kind === 'session') {
      setStarted.open();
      await setResume.p;
    }
    return origSet(key, value);
  };
  const lateCommit = cliEnv2.pool.completeOtpChallenge({ challengeId: ch2.challengeId, code: '123456' });
  await setStarted.p;
  // 模拟另一进程在 set 落盘期间执行了注销
  await origSet(storedKey('session-fence'), 'other-fence-after-relogin');
  setResume.open();
  await assert.rejects(lateCommit, (e) => e.code === 'revoked' && /已执行注销/.test(e.message));
  assert.equal(await store.has(storedKey('session')), false);
  assert.equal(cliEnv2.pool.hasValidSession(), false);
});

test('P1-2：真实定时回调到期仅清内存会话，绝不删除外部 --force 写入的新持久化会话', async () => {
  const store = createMemorySecretStore();
  await store.set(storedKey('password'), 'pw-saved');

  // 使用真实 wall-clock 定时器（不使用 mock.timers），35ms 后真实触发过期回调
  const oldEnv = makePool({ loginExpiresAt: Date.now() + 35 }, { secretStore: store });
  await oldEnv.pool.ensureLogin();
  assert.equal(oldEnv.pool.sessions.size, 1);

  // 定时器触发前，外部 auth login --force 写入了新的持久化会话
  const extEnv = makePool({ loginExpiresAt: Date.now() + 3600_000 }, { secretStore: store });
  const ch = await extEnv.pool.beginOtpChallenge({ source: 'cli' }, { force: true });
  await extEnv.pool.completeOtpChallenge({ challengeId: ch.challengeId, code: '123456' });
  extEnv.pool.closeAll('cli-exit', { clearPersisted: false });
  const expectedNewRaw = await store.get(storedKey('session'));
  assert.ok(expectedNewRaw);

  // 真实等待旧定时器回调执行完毕
  await new Promise((r) => setTimeout(r, 90));
  assert.equal(oldEnv.pool.sessions.size, 0);
  assert.equal(await store.get(storedKey('session')), expectedNewRaw);

  // 旧 broker 内存清空后，下次命令可零弹窗懒加载新会话
  const execRes = await oldEnv.pool.run(oldEnv.config.assets['web-1'], 'ops', 'id', 1000, { otpMode: 'challenge' });
  assert.equal(execRes.exitCode, 0);
  assert.equal(oldEnv.passwords(), 0);
  assert.equal(oldEnv.prompts(), 1); // 仅初始登录时问过 1 次 OTP，懒加载新会话未再弹窗
  oldEnv.pool.closeAll('清理', { clearPersisted: false });
});

test('P1-2：迟到 401 不误删外部 --force 新写入的持久化会话（challenge 与 prompt 双路径）', async () => {
  const { JmsApiError } = await import('../src/jumpserver.js');
  const store = createMemorySecretStore();
  await store.set(storedKey('password'), 'pw-saved');

  // 1. challenge 模式：旧会话在途申请 connectionToken 期间，外部 --force 写入新会话，随后旧请求收到 401
  const oldEnv = makePool({}, { secretStore: store });
  await oldEnv.pool.ensureLogin();
  const tokStarted = gate();
  const tokResume = gate();
  let rejectNext401 = true;
  const origTok = oldEnv.api.connectionToken.bind(oldEnv.api);
  oldEnv.api.connectionToken = async (...args) => {
    if (rejectNext401) {
      rejectNext401 = false;
      tokStarted.open();
      await tokResume.p;
      throw new JmsApiError('JumpServer 登录态已失效', { code: 'unauthorized', status: 401 });
    }
    return origTok(...args);
  };

  const pendingRun = oldEnv.pool.run(oldEnv.config.assets['web-1'], 'ops', 'id', 1000, { otpMode: 'challenge' });
  await tokStarted.p;

  const extEnv = makePool({}, { secretStore: store });
  const ch = await extEnv.pool.beginOtpChallenge({ source: 'cli' }, { force: true });
  await extEnv.pool.completeOtpChallenge({ challengeId: ch.challengeId, code: '123456' });
  const newToken = extEnv.pool.sessions.get('login').token;
  extEnv.pool.closeAll('cli-exit', { clearPersisted: false });
  const newRaw = await store.get(storedKey('session'));

  tokResume.open();
  await assert.rejects(pendingRun, (e) => e.code === 'unauthorized');
  assert.equal(oldEnv.pool.sessions.size, 0);
  assert.equal(await store.get(storedKey('session')), newRaw);

  // 下次 challenge 调用懒加载新会话并执行成功（零弹窗）
  const nextRes = await oldEnv.pool.run(oldEnv.config.assets['web-1'], 'ops', 'uptime', 1000, { otpMode: 'challenge' });
  assert.equal(nextRes.exitCode, 0);
  assert.equal(oldEnv.api.tokens.at(-1).token, newToken);
  assert.equal(oldEnv.prompts(), 1); // 仅初次登录 1 次，未再次弹窗

  // 2. prompt 模式：旧会话遇到 401 时只清内存，不删新持久化会话，重试直接懒加载新会话（0 弹窗）
  const promptEnv = makePool({ skipMfa: false }, { secretStore: store });
  await promptEnv.pool.init();
  const staleSession = promptEnv.pool.sessions.get('login');
  assert.ok(staleSession);
  const extEnv2 = makePool({}, { secretStore: store });
  const ch2 = await extEnv2.pool.beginOtpChallenge({ source: 'cli' }, { force: true });
  await extEnv2.pool.completeOtpChallenge({ challengeId: ch2.challengeId, code: '123456' });
  const newerToken = extEnv2.pool.sessions.get('login').token;
  extEnv2.pool.closeAll('cli-exit', { clearPersisted: false });
  const newerRaw = await store.get(storedKey('session'));

  let p401 = true;
  const origPromptTok = promptEnv.api.connectionToken.bind(promptEnv.api);
  promptEnv.api.connectionToken = async (...args) => {
    if (p401) {
      p401 = false;
      throw new JmsApiError('JumpServer 登录态已失效', { code: 'unauthorized', status: 401 });
    }
    return origPromptTok(...args);
  };
  const promptRes = await promptEnv.pool.run(promptEnv.config.assets['web-1'], 'ops', 'id', 1000, { otpMode: 'prompt' });
  assert.equal(promptRes.exitCode, 0);
  assert.equal(await store.get(storedKey('session')), newerRaw);
  assert.equal(promptEnv.api.tokens.at(-1).token, newerToken);
  assert.equal(promptEnv.passwords(), 0);
  assert.equal(promptEnv.prompts(), 0);
  oldEnv.pool.closeAll('清理', { clearPersisted: false });
  promptEnv.pool.closeAll('清理', { clearPersisted: false });
});

function createMockDpapiExec({ onUnprotect } = {}) {
  return async (_file, args, opts = {}) => {
    const script = String(args[args.length - 1] ?? '');
    const entropy = String(opts?.env?.JMS_MCP_ENTROPY ?? '');
    const input = String(opts?.input ?? '');
    if (script.includes('ProtectedData]::Protect')) {
      const cipher = Buffer.from(`MOCK_DPAPI:${entropy}:${input}`, 'utf8').toString('base64');
      return { ok: true, code: 0, stdout: cipher, stderr: '' };
    }
    if (script.includes('ProtectedData]::Unprotect')) {
      if (onUnprotect) await onUnprotect({ entropy, input });
      const decoded = Buffer.from(input.trim(), 'base64').toString('utf8');
      const prefix = `MOCK_DPAPI:${entropy}:`;
      if (!decoded.startsWith(prefix)) return { ok: false, code: 1, stdout: '', stderr: 'bad entropy' };
      return { ok: true, code: 0, stdout: decoded.slice(prefix.length), stderr: '' };
    }
    throw new Error('测试期间禁止调用真实 PowerShell');
  };
}

test('P1-1（R2）：拒绝恢复旧版无 fenceId / 无 revokeGen 会话，且外部注销后旧代会话不可恢复', async () => {
  const store = createMemorySecretStore();
  const now = 1_000_000;

  // 1. 旧版无 fenceId / 无 revokeGen 会话：严禁恢复，且自动清理
  await store.set(storedKey('session'), JSON.stringify({
    token: 'legacy-unfenced-token',
    user: 'alice',
    baseUrl: 'https://koko.test',
    readyAt: now,
    expiresAt: now + 3600_000,
  }));
  const envLegacy = makePool({}, { secretStore: store, now: () => now + 1000 });
  assert.equal(await envLegacy.pool.restoreSession(), false);
  assert.equal(envLegacy.pool.hasValidSession(), false);
  assert.equal(await store.has(storedKey('session')), false);

  // 2. 仅有 R1 fenceId 但无正整数 revokeGen / sessionId 的旧会话：同样严禁恢复
  await store.set(storedKey('session-fence'), 'r1-plain-fence');
  await store.set(storedKey('session'), JSON.stringify({
    sessionId: 'r1-sess',
    fenceId: 'r1-plain-fence',
    token: 'r1-token',
    user: 'alice',
    baseUrl: 'https://koko.test',
    readyAt: now,
    expiresAt: now + 3600_000,
  }));
  const envR1 = makePool({}, { secretStore: store, now: () => now + 1000 });
  assert.equal(await envR1.pool.restoreSession(), false);
  assert.equal(envR1.pool.hasValidSession(), false);
  assert.equal(await store.has(storedKey('session')), false);

  // 3. 发生注销升级 revokeGen 后，即便旧代完整会话残留在存储中，也不可恢复
  const validEnv = makePool({}, { secretStore: store, now: () => now + 2000 });
  await validEnv.pool.ensureLogin();
  const oldGenRaw = await store.get(storedKey('session'));
  const oldFenceRaw = await store.get(storedKey('session-fence'));
  assert.ok(parseFenceRecord(oldFenceRaw)?.revokeGen >= 1);

  await validEnv.pool.logout();
  const afterFence = parseFenceRecord(await store.get(storedKey('session-fence')));
  assert.ok(afterFence.revokeGen > parseFenceRecord(oldFenceRaw).revokeGen);

  await store.set(storedKey('session'), oldGenRaw);
  const envAfterRevoke = makePool({}, { secretStore: store, now: () => now + 3000 });
  assert.equal(await envAfterRevoke.pool.restoreSession(), false);
  assert.equal(envAfterRevoke.pool.hasValidSession(), false);
  assert.equal(await store.has(storedKey('session')), false);
});

test('P1-2（R2）：跨进程互斥锁与原始密文比对彻底消除 401 读密文与删除之间的 TOCTOU 窗口', async (t) => {
  const { JmsApiError } = await import('../src/jumpserver.js');
  const dir = mkdtempSync(join(tmpdir(), 'jms-p12-toctou-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const cliStore = createWindowsDpapiStore({ dir, exec: createMockDpapiExec() });
  await cliStore.set(storedKey('password'), 'pw-saved');

  // 1. 建立初始持久化会话 S_old
  const initEnv = makePool({}, { secretStore: cliStore });
  await initEnv.pool.ensureLogin();
  initEnv.pool.closeAll('cli-exit', { clearPersisted: false });

  // 2. brokerStore 恢复 S_old 后遇到 401；在 PS_UNPROTECT 解密旧密文时精确拦截，同时发起外部 --force 登录写入 S_new
  let interceptUnprotect = false;
  const unprotectEntered = gate();
  const unprotectRelease = gate();
  const brokerStore = createWindowsDpapiStore({
    dir,
    exec: createMockDpapiExec({
      onUnprotect: async () => {
        if (!interceptUnprotect) return;
        interceptUnprotect = false;
        unprotectEntered.open();
        await unprotectRelease.p;
      },
    }),
  });

  const brokerEnv = makePool({}, { secretStore: brokerStore });
  await brokerEnv.pool.init();
  const oldSessionId = brokerEnv.pool.sessions.get('login').sessionId;

  let rejectOnce = true;
  const origTok = brokerEnv.api.connectionToken.bind(brokerEnv.api);
  brokerEnv.api.connectionToken = async (...args) => {
    if (rejectOnce) {
      rejectOnce = false;
      interceptUnprotect = true;
      throw new JmsApiError('JumpServer 登录态已失效', { code: 'unauthorized', status: 401 });
    }
    return origTok(...args);
  };

  const failingRun = brokerEnv.pool.run(brokerEnv.config.assets['web-1'], 'ops', 'id', 1000, { otpMode: 'challenge' });
  await unprotectEntered.p;

  // 在读旧密文与删除之间的窗口发起外部 --force 登录（受跨进程锁串行保护，等待 401 清理结束后安全写入 S_new）
  let cliFinished = false;
  const cliEnv = makePool({}, { secretStore: cliStore });
  const cliInput = new (await import('node:stream')).PassThrough();
  cliInput.end('123456\n');
  const forceLoginPromise = authLogin({
    config: cliEnv.config,
    secretStore: cliStore,
    pool: cliEnv.pool,
    probeBroker: async () => null,
    input: cliInput,
    output: { write() { return true; } },
    errOutput: { write() { return true; } },
    force: true,
  }).then((res) => {
    cliFinished = true;
    return res;
  });

  await new Promise((r) => setTimeout(r, 35));
  assert.equal(cliFinished, false); // 跨进程互斥锁阻止 --force 写盘与 401 解密/删除并发交错

  unprotectRelease.open();
  await assert.rejects(failingRun, (e) => e.code === 'unauthorized');
  const loginRes = await forceLoginPromise;
  assert.equal(loginRes.status, 'authenticated');
  const newSessionId = cliEnv.pool.sessions.get('login').sessionId;
  const newToken = cliEnv.pool.sessions.get('login').token;
  assert.notEqual(newSessionId, oldSessionId);
  cliEnv.pool.closeAll('cli-exit', { clearPersisted: false });

  // S_new 完好保留在磁盘，broker 下次调用零弹窗懒加载 S_new 并成功执行
  const persistedAfterForce = JSON.parse(await cliStore.get(storedKey('session')));
  assert.equal(persistedAfterForce.sessionId, newSessionId);
  const nextRes = await brokerEnv.pool.run(brokerEnv.config.assets['web-1'], 'ops', 'uptime', 1000, { otpMode: 'challenge' });
  assert.equal(nextRes.exitCode, 0);
  assert.equal(brokerEnv.api.tokens.at(-1).token, newToken);

  // 3. 纵深防御：即使绕过锁在 PS_UNPROTECT 读旧密文之后直接替换磁盘 .dpapi 文件，delIfRawMatches 也绝不误删新文件
  let injectRawSwap = false;
  const swapEntered = gate();
  const swapRelease = gate();
  const outOfBandStore = createWindowsDpapiStore({
    dir,
    exec: createMockDpapiExec({
      onUnprotect: async () => {
        if (!injectRawSwap) return;
        injectRawSwap = false;
        swapEntered.open();
        await swapRelease.p;
      },
    }),
  });
  const oobEnv = makePool({}, { secretStore: outOfBandStore });
  await oobEnv.pool.init();
  const oobOldId = oobEnv.pool.sessions.get('login').sessionId;
  let oobReject = true;
  const origOobTok = oobEnv.api.connectionToken.bind(oobEnv.api);
  oobEnv.api.connectionToken = async (...args) => {
    if (oobReject) {
      oobReject = false;
      injectRawSwap = true;
      throw new JmsApiError('JumpServer 登录态已失效', { code: 'unauthorized', status: 401 });
    }
    return origOobTok(...args);
  };
  const oobRun = oobEnv.pool.run(oobEnv.config.assets['web-1'], 'ops', 'id', 1000, { otpMode: 'challenge' });
  await swapEntered.p;

  // 在读旧密文之后、unlink 之前，直接覆盖磁盘上的密文文件为 S_newer
  const secretsDir = join(dir, 'secrets');
  const pwHash = secretSlot(storedKey('password')).hash;
  const fenceHash = secretSlot(storedKey('session-fence')).hash;
  const [sessFile] = readdirSync(secretsDir).filter((n) => n !== `${pwHash}.dpapi` && n !== `${fenceHash}.dpapi`);
  const fenceNow = parseFenceRecord(await cliStore.get(storedKey('session-fence')));
  const newerPayload = JSON.stringify({
    sessionId: 'sess-newer-oob',
    sessionVersion: 99,
    fenceId: fenceNow.fenceId,
    revokeGen: fenceNow.revokeGen,
    token: 'newer-oob-token',
    user: 'alice',
    baseUrl: 'https://koko.test',
    readyAt: Date.now(),
    expiresAt: Date.now() + 3600_000,
  });
  const protectedRes = await createMockDpapiExec()(null, ['ProtectedData]::Protect'], {
    env: { JMS_MCP_ENTROPY: secretSlot(storedKey('session')).entropy },
    input: Buffer.from(newerPayload, 'utf8').toString('base64'),
  });
  writeFileSync(join(secretsDir, sessFile), protectedRes.stdout + '\n');
  assert.notEqual(oobOldId, 'sess-newer-oob');

  swapRelease.open();
  await assert.rejects(oobRun, (e) => e.code === 'unauthorized');
  const diskAfterOob = JSON.parse(await cliStore.get(storedKey('session')));
  assert.equal(diskAfterOob.sessionId, 'sess-newer-oob');
  assert.equal(diskAfterOob.token, 'newer-oob-token');

  brokerEnv.pool.closeAll('清理', { clearPersisted: false });
  oobEnv.pool.closeAll('清理', { clearPersisted: false });
});
