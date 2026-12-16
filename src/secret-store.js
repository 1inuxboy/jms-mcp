// 本机安全凭据库抽象：将 JumpServer 登录密码与未过期登录态加密存放于操作系统原生机制，
// 不落明文文件、不写入 config.json、不经命令行参数传递敏感内容。
//  - Windows：DPAPI（ProtectedData，绑定当前 Windows 登录用户），密文存于 ~/.jms-mcp/secrets/
//  - macOS：系统 Keychain（/usr/bin/security，写入通过 -i 标准输入传值，不暴露在进程参数）
//  - 其他平台：返回不可用实现，上层自动退回交互式弹窗
import { execFile } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { accessSync, closeSync, existsSync, linkSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, statSync, unlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { join, win32 } from 'node:path';
import { runtimeDir as defaultRuntimeDir } from './ipc.js';

const CMD_TIMEOUT_MS = 15_000;
const ENCODED_PREFIX = 'v1:';
// 非敏感防重放标记与撤销围栏（仅含随机 UUID 与单调整数代次，不含密码或令牌）
const NON_SECRET_KINDS = new Set(['password-attempt', 'session-fence']);
const PLAIN_MARKER_PREFIX = 'plain:v1:';
// security -i 使用 4096 字节的缓冲区。给结尾的 NUL 留一个字节。
const KEYCHAIN_MAX_LINE_BYTES = 4095;
const DEFAULT_LOCK_STALE_MS = 30_000;
const DEFAULT_LOCK_TIMEOUT_MS = 20_000;
const DEFAULT_LOCK_RETRY_MS = 15;
const FALLBACK_LOCKS = new WeakMap();
const FALLBACK_METAS = new WeakMap();

function lockSlot({ baseUrl, user }) {
  return secretSlot({ baseUrl, user, kind: 'session-lock' });
}

function metaFilePath(dir, { baseUrl, user }) {
  const { hash } = secretSlot({ baseUrl, user, kind: 'session-meta' });
  return join(dir, 'locks', `${hash}.meta.json`);
}

function normalizeMeta(raw) {
  return {
    revokeGen: Number.isInteger(raw?.revokeGen) && raw.revokeGen >= 0 ? raw.revokeGen : 0,
    sessionVersion: Number.isInteger(raw?.sessionVersion) && raw.sessionVersion >= 0 ? raw.sessionVersion : 0,
  };
}

function readFileMeta(dir, key) {
  const fp = metaFilePath(dir, key);
  if (!existsSync(fp)) return { revokeGen: 0, sessionVersion: 0 };
  try {
    return normalizeMeta(JSON.parse(readFileSync(fp, 'utf8')));
  } catch {
    return { revokeGen: 0, sessionVersion: 0 };
  }
}

function writeFileMeta(dir, key, meta) {
  const locksDir = join(dir, 'locks');
  mkdirSync(locksDir, { recursive: true, mode: 0o700 });
  const fp = metaFilePath(dir, key);
  const tmp = `${fp}.tmp.${randomUUID()}`;
  const fd = openSync(tmp, 'wx', 0o600);
  try {
    try {
      writeFileSync(fd, JSON.stringify(normalizeMeta(meta)) + '\n');
    } finally {
      closeSync(fd);
    }
    renameSync(tmp, fp);
  } finally {
    rmSync(tmp, { force: true });
  }
}

function inspectLockFile(fp, staleMs, now) {
  let st;
  try {
    st = statSync(fp);
  } catch (error) {
    if (error.code === 'ENOENT') return { exists: false, stale: false, ownerId: null };
    throw error;
  }
  let parsed = null;
  try {
    parsed = JSON.parse(readFileSync(fp, 'utf8'));
  } catch { /* 空文件或截断文件仅按 mtime 判断 */ }
  const current = now();
  const mtimeAge = Math.max(0, current - st.mtimeMs);
  const createdAge = Number.isFinite(parsed?.createdAt) ? Math.max(0, current - parsed.createdAt) : mtimeAge;
  return {
    exists: true,
    stale: mtimeAge >= staleMs && createdAge >= staleMs,
    ownerId: typeof parsed?.ownerId === 'string' ? parsed.ownerId : null,
  };
}

function tryBreakStaleLock(lockPath, expectedInfo, staleMs, now) {
  const breakPath = `${lockPath}.break`;
  try {
    const br = inspectLockFile(breakPath, staleMs, now);
    if (br.exists && br.stale) {
      try { unlinkSync(breakPath); } catch { /* ignore */ }
    }
  } catch { /* ignore */ }
  let bfd;
  try {
    bfd = openSync(breakPath, 'wx', 0o600);
  } catch {
    return false;
  }
  try {
    try {
      writeFileSync(bfd, JSON.stringify({ pid: process.pid, createdAt: now() }) + '\n');
    } finally {
      closeSync(bfd);
    }
    const latest = inspectLockFile(lockPath, staleMs, now);
    if (latest.exists && latest.stale && latest.ownerId === expectedInfo.ownerId) {
      try {
        unlinkSync(lockPath);
        return true;
      } catch {
        return false;
      }
    }
    return false;
  } finally {
    try { unlinkSync(breakPath); } catch { /* ignore */ }
  }
}

/**
 * 基于 runtime/locks 目录的跨进程文件互斥锁：支持陈旧锁超时回收、重试等待与心跳续期。
 * 锁文件独立存放在 <dir>/locks/，不污染 secrets/ 目录。
 */
export async function withFileLock(dir, key, fn, opts = {}) {
  const {
    staleMs = DEFAULT_LOCK_STALE_MS,
    timeoutMs = DEFAULT_LOCK_TIMEOUT_MS,
    retryMs = DEFAULT_LOCK_RETRY_MS,
    now = Date.now,
  } = opts;
  const locksDir = join(dir, 'locks');
  const lockPath = join(locksDir, `${lockSlot(key).hash}.lock`);
  const ownerId = randomUUID();
  const deadline = now() + timeoutMs;

  for (;;) {
    mkdirSync(locksDir, { recursive: true, mode: 0o700 });
    let fd = null;
    try {
      fd = openSync(lockPath, 'wx', 0o600);
      try {
        writeFileSync(fd, JSON.stringify({ ownerId, pid: process.pid, createdAt: now() }) + '\n');
      } finally {
        closeSync(fd);
      }
      break;
    } catch (error) {
      if (fd !== null) {
        try { unlinkSync(lockPath); } catch { /* ignore */ }
        throw error;
      }
      if (error.code === 'ENOENT') continue;
      if (!['EEXIST', 'EPERM', 'EACCES'].includes(error.code)) throw error;
      let info;
      try {
        info = inspectLockFile(lockPath, staleMs, now);
      } catch {
        info = { exists: true, stale: false, ownerId: null };
      }
      if (info.exists && info.stale && tryBreakStaleLock(lockPath, info, staleMs, now)) {
        continue;
      }
      if (now() >= deadline) {
        throw Object.assign(new Error('获取系统凭据库跨进程互斥锁超时'), { code: 'ELOCKTIMEOUT' });
      }
      const jitter = Math.floor(Math.random() * Math.max(1, Math.floor(retryMs / 2)));
      await new Promise((r) => setTimeout(r, retryMs + jitter));
    }
  }

  const beatMs = Math.max(10, Math.floor(staleMs / 3));
  const heartbeat = setInterval(() => {
    try {
      const t = new Date(now());
      utimesSync(lockPath, t, t);
    } catch { /* ignore */ }
  }, beatMs);
  if (typeof heartbeat.unref === 'function') heartbeat.unref();

  try {
    return await fn();
  } finally {
    clearInterval(heartbeat);
    try {
      const cur = JSON.parse(readFileSync(lockPath, 'utf8'));
      if (cur?.ownerId === ownerId) unlinkSync(lockPath);
    } catch { /* ignore */ }
  }
}

export async function withStoreLock(store, key, fn, opts = {}) {
  if (typeof store?.withLock === 'function') {
    return store.withLock(key, fn, opts);
  }
  let queues = FALLBACK_LOCKS.get(store);
  if (!queues) {
    queues = new Map();
    FALLBACK_LOCKS.set(store, queues);
  }
  const slot = lockSlot(key).hash;
  const prev = queues.get(slot) ?? Promise.resolve();
  const run = prev.then(() => fn());
  const tail = run.catch(() => {});
  queues.set(slot, tail);
  try {
    return await run;
  } finally {
    if (queues.get(slot) === tail) queues.delete(slot);
  }
}

export async function readStoreMeta(store, key) {
  if (typeof store?.getMeta === 'function') {
    return normalizeMeta(await store.getMeta(key));
  }
  const metas = FALLBACK_METAS.get(store);
  const slot = secretSlot({ baseUrl: key.baseUrl, user: key.user, kind: 'session-meta' }).hash;
  return normalizeMeta(metas?.get(slot));
}

export async function writeStoreMeta(store, key, meta) {
  const normalized = normalizeMeta(meta);
  if (typeof store?.setMeta === 'function') {
    await store.setMeta(key, normalized);
    return;
  }
  let metas = FALLBACK_METAS.get(store);
  if (!metas) {
    metas = new Map();
    FALLBACK_METAS.set(store, metas);
  }
  const slot = secretSlot({ baseUrl: key.baseUrl, user: key.user, kind: 'session-meta' }).hash;
  metas.set(slot, normalized);
}

/** 解析持久化围栏记录：仅接受含正整数 revokeGen 与非空 fenceId 的结构化记录 */
export function parseFenceRecord(raw) {
  if (!raw) return null;
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (
    !parsed
    || typeof parsed !== 'object'
    || !Number.isInteger(parsed.revokeGen)
    || parsed.revokeGen < 1
    || typeof parsed.fenceId !== 'string'
    || !parsed.fenceId
  ) {
    return null;
  }
  return { revokeGen: parsed.revokeGen, fenceId: parsed.fenceId };
}

/** 解析持久化会话记录：严格拒绝缺少 sessionId、fenceId 或正整数 revokeGen 的旧版残留会话 */
export function parsePersistedSession(raw, { user, baseUrl } = {}) {
  if (!raw) return null;
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (
    !parsed
    || typeof parsed !== 'object'
    || typeof parsed.sessionId !== 'string'
    || !parsed.sessionId
    || typeof parsed.fenceId !== 'string'
    || !parsed.fenceId
    || !Number.isInteger(parsed.revokeGen)
    || parsed.revokeGen < 1
    || typeof parsed.token !== 'string'
    || !parsed.token
    || (user !== undefined && parsed.user !== user)
    || (baseUrl !== undefined && parsed.baseUrl !== baseUrl)
    || !Number.isFinite(parsed.expiresAt)
  ) {
    return null;
  }
  return parsed;
}

export async function getCurrentFenceStateUnlocked(store, { baseUrl, user }) {
  const [rawFence, meta] = await Promise.all([
    store.get({ baseUrl, user, kind: 'session-fence' }).catch(() => null),
    readStoreMeta(store, { baseUrl, user }).catch(() => ({ revokeGen: 0, sessionVersion: 0 })),
  ]);
  const parsedFence = parseFenceRecord(rawFence);
  const fence = parsedFence && parsedFence.revokeGen >= (meta.revokeGen || 0) ? parsedFence : null;
  return { fence, meta };
}

export async function acquireSessionFenceState(store, { baseUrl, user }, { locked = false } = {}) {
  const run = async () => {
    const key = { baseUrl, user };
    const fenceKey = { ...key, kind: 'session-fence' };
    const [rawFence, meta] = await Promise.all([
      store.get(fenceKey),
      readStoreMeta(store, key),
    ]);
    const parsed = parseFenceRecord(rawFence);
    if (parsed && parsed.revokeGen >= Math.max(1, meta.revokeGen || 0)) {
      if ((meta.revokeGen || 0) < parsed.revokeGen) {
        await writeStoreMeta(store, key, { ...meta, revokeGen: parsed.revokeGen });
      }
      return parsed;
    }
    const nextGen = Math.max(1, meta.revokeGen || 0, parsed?.revokeGen ?? 0);
    const nextFence = { revokeGen: nextGen, fenceId: randomUUID() };
    await store.set(fenceKey, JSON.stringify(nextFence));
    await writeStoreMeta(store, key, { ...meta, revokeGen: nextGen });
    return nextFence;
  };
  return locked ? run() : withStoreLock(store, { baseUrl, user, kind: 'session-lock' }, run);
}

/** 原子吊销持久化登录态并单调递增撤销代数，确保任何旧代会话不可恢复或回滚 */
export async function revokePersistedSession(store, { baseUrl, user }, { locked = false } = {}) {
  if (!store?.available) return false;
  const run = async () => {
    const key = { baseUrl, user };
    const fenceKey = { ...key, kind: 'session-fence' };
    const sessKey = { ...key, kind: 'session' };
    const [rawFence, meta] = await Promise.all([
      store.get(fenceKey).catch(() => null),
      readStoreMeta(store, key).catch(() => ({ revokeGen: 0, sessionVersion: 0 })),
    ]);
    const curFence = parseFenceRecord(rawFence);
    const nextGen = Math.max(1, meta.revokeGen || 0, curFence?.revokeGen ?? 0) + 1;
    const nextVersion = (meta.sessionVersion || 0) + 1;
    await writeStoreMeta(store, key, { revokeGen: nextGen, sessionVersion: nextVersion });
    const nextFence = JSON.stringify({ revokeGen: nextGen, fenceId: randomUUID() });
    const [sessionRes, fenceRes] = await Promise.allSettled([
      store.del(sessKey),
      store.set(fenceKey, nextFence),
    ]);
    if (sessionRes.status === 'rejected') throw sessionRes.reason;
    if (fenceRes.status === 'rejected') throw fenceRes.reason;
    return sessionRes.value;
  };
  return locked ? run() : withStoreLock(store, { baseUrl, user, kind: 'session-lock' }, run);
}

export async function readValidPersistedSession(store, { baseUrl, user }, { locked = false, readOnly = false } = {}) {
  if (!store?.available) return null;
  const run = async () => {
    const key = { baseUrl, user };
    const raw = await store.get({ ...key, kind: 'session' }).catch(() => null);
    const parsed = parsePersistedSession(raw, { user, baseUrl });
    if (!parsed) return null;
    const { fence, meta } = await getCurrentFenceStateUnlocked(store, key);
    if (
      !fence
      || fence.fenceId !== parsed.fenceId
      || fence.revokeGen !== parsed.revokeGen
      || (meta.revokeGen || 0) > parsed.revokeGen
    ) {
      return null;
    }
    return { raw, parsed, fence, meta };
  };
  if (readOnly || locked) return run();
  return withStoreLock(store, { baseUrl, user, kind: 'session-lock' }, run);
}

const PS_PROTECT = [
  "$ErrorActionPreference = 'Stop'",
  'Add-Type -AssemblyName System.Security',
  '$raw = [Convert]::FromBase64String(([Console]::In.ReadToEnd()).Trim())',
  '$ent = [Convert]::FromBase64String($env:JMS_MCP_ENTROPY)',
  '$enc = [System.Security.Cryptography.ProtectedData]::Protect($raw, $ent, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)',
  '[Console]::Out.Write([Convert]::ToBase64String($enc))',
].join('; ');

const PS_UNPROTECT = [
  "$ErrorActionPreference = 'Stop'",
  'Add-Type -AssemblyName System.Security',
  '$enc = [Convert]::FromBase64String(([Console]::In.ReadToEnd()).Trim())',
  '$ent = [Convert]::FromBase64String($env:JMS_MCP_ENTROPY)',
  '$raw = [System.Security.Cryptography.ProtectedData]::Unprotect($enc, $ent, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)',
  '[Console]::Out.Write([Convert]::ToBase64String($raw))',
].join('; ');

/** 按 (kind, baseUrl, user) 生成稳定的隔离标识，避免不同环境或用户串用 */
export function secretSlot({ baseUrl, user, kind }) {
  const normUrl = String(baseUrl ?? '').replace(/\/+$/, '');
  const normUser = String(user ?? '');
  const normKind = String(kind ?? '');
  if (!normUrl || !normUser || !normKind) throw new Error('secret key 缺少 baseUrl、user 或 kind');
  const raw = `${normKind}\0${normUrl}\0${normUser}`;
  const hash = createHash('sha256').update(raw).digest('hex').slice(0, 24);
  const entropy = createHash('sha256').update(`jms-mcp:v1:${raw}`).digest('base64');
  return {
    hash,
    entropy,
    service: `jms-mcp:${normKind}`,
    account: `${normUser}@${normUrl}`,
  };
}

/** 编码为纯 ASCII，规避命令行/终端编码与特殊字符转义问题 */
export function encodeSecretValue(value) {
  return ENCODED_PREFIX + Buffer.from(String(value), 'utf8').toString('base64');
}

export function decodeSecretValue(encoded) {
  const s = String(encoded ?? '').trim();
  if (!s) return null;
  if (s.startsWith(ENCODED_PREFIX)) {
    return Buffer.from(s.slice(ENCODED_PREFIX.length), 'base64').toString('utf8');
  }
  return s;
}

/** security -i 行内参数双引号转义 */
export function quoteSecurityArg(s) {
  return `"${String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

function defaultExec(file, args, { input = '', env = process.env, timeoutMs = CMD_TIMEOUT_MS } = {}) {
  return new Promise((resolve) => {
    const child = execFile(file, args, { encoding: 'utf8', timeout: timeoutMs, maxBuffer: 256 * 1024, windowsHide: true, env },
      (err, stdout, stderr) => {
        resolve({
          ok: !err,
          code: err?.code ?? 0,
          stdout: String(stdout ?? ''),
          stderr: String(stderr ?? ''),
        });
      });
    child.stdin.on('error', () => {});
    child.stdin.end(input);
  });
}

/** Windows DPAPI 实现：密文落盘于 <dir>/secrets/<hash>.dpapi，仅当前 Windows 用户可解 */
export function createWindowsDpapiStore({ dir = defaultRuntimeDir(), exec = defaultExec, log = () => {}, lockOpts = {} } = {}) {
  const systemRoot = process.env.SystemRoot || 'C:\\Windows';
  if (!/^[a-z]:[\\/]/i.test(systemRoot)) throw new Error('Windows 系统目录必须是绝对路径');
  const powershell = win32.join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const secretsDir = join(dir, 'secrets');
  const fileOf = (key) => join(secretsDir, `${secretSlot(key).hash}.dpapi`);
  const runPs = (script, input, entropy) => exec(
    powershell,
    ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
    { input, env: { ...process.env, JMS_MCP_ENTROPY: entropy } },
  );

  async function write(key, value, createOnly) {
    mkdirSync(secretsDir, { recursive: true, mode: 0o700 });
    const { entropy } = secretSlot(key);
    const b64 = Buffer.from(String(value), 'utf8').toString('base64');
    let diskContent;
    if (NON_SECRET_KINDS.has(key.kind)) {
      diskContent = PLAIN_MARKER_PREFIX + b64;
    } else {
      const r = await runPs(PS_PROTECT, b64, entropy);
      if (!r.ok || !r.stdout.trim()) throw new Error('写入 Windows DPAPI 凭据失败');
      diskContent = r.stdout.trim();
    }
    const fp = fileOf(key);
    const tmp = fp + '.tmp.' + randomUUID();
    const fd = openSync(tmp, 'wx', 0o600);
    try {
      try {
        writeFileSync(fd, diskContent + '\n');
      } finally {
        closeSync(fd);
      }
      // 硬链接只发布完整密文，并在同名记录存在时保留原记录。
      if (createOnly) linkSync(tmp, fp);
      else renameSync(tmp, fp);
      return true;
    } catch (error) {
      if (createOnly && error.code === 'EEXIST') return false;
      throw error;
    } finally {
      rmSync(tmp, { force: true });
    }
  }

  return {
    available: true,
    backend: 'windows-dpapi',
    withLock(key, fn, opts = {}) {
      return withFileLock(dir, key, fn, { ...lockOpts, ...opts });
    },
    async getMeta(key) {
      return readFileMeta(dir, key);
    },
    async setMeta(key, meta) {
      writeFileMeta(dir, key, meta);
    },
    readRawBlob(key) {
      const fp = fileOf(key);
      try {
        return readFileSync(fp, 'utf8').trim() || null;
      } catch (error) {
        if (error.code === 'ENOENT') return null;
        throw error;
      }
    },
    async delIfRawMatches(key, expectedBlob) {
      const fp = fileOf(key);
      let curBlob;
      try {
        curBlob = readFileSync(fp, 'utf8').trim() || null;
      } catch (error) {
        if (error.code === 'ENOENT') return false;
        throw error;
      }
      if (!expectedBlob || curBlob !== expectedBlob) return false;
      try {
        unlinkSync(fp);
      } catch (error) {
        if (error.code === 'ENOENT') return false;
        throw error;
      }
      return true;
    },
    async has(key) {
      try {
        accessSync(fileOf(key));
        return true;
      } catch (error) {
        if (error.code === 'ENOENT') return false;
        throw error;
      }
    },
    async get(key) {
      const fp = fileOf(key);
      if (!existsSync(fp)) return null;
      let blob;
      try {
        blob = readFileSync(fp, 'utf8').trim();
      } catch {
        return null;
      }
      if (!blob) return null;
      if (NON_SECRET_KINDS.has(key.kind) && blob.startsWith(PLAIN_MARKER_PREFIX)) {
        const b64 = blob.slice(PLAIN_MARKER_PREFIX.length);
        if (!/^[A-Za-z0-9+/=]*$/.test(b64)) return null;
        return Buffer.from(b64, 'base64').toString('utf8');
      }
      const { entropy } = secretSlot(key);
      const r = await runPs(PS_UNPROTECT, blob, entropy);
      if (!r.ok) {
        log(`读取 Windows DPAPI 凭据失败(${key.kind})，将忽略旧记录`);
        return null;
      }
      try {
        return Buffer.from(r.stdout.trim(), 'base64').toString('utf8');
      } catch {
        return null;
      }
    },
    async set(key, value) { await write(key, value, false); },
    claim(key, value) { return write(key, value, true); },
    async del(key) {
      try {
        unlinkSync(fileOf(key));
      } catch (error) {
        if (error.code === 'ENOENT') return false;
        throw error;
      }
      return true;
    },
  };
}

/** macOS Keychain 实现：通过 security -i 标准输入写入，敏感内容不出现在命令行参数中 */
export function createMacKeychainStore({ dir = defaultRuntimeDir(), exec = defaultExec, log = () => {}, lockOpts = {} } = {}) {
  const securityBin = '/usr/bin/security';
  const isNotFound = (r) => r.code === 44; // errSecItemNotFound 在进程退出码中的低八位

  async function write(key, value, createOnly) {
    const { service, account } = secretSlot(key);
    const encoded = encodeSecretValue(value);
    const update = createOnly ? '' : ' -U';
    const cmd = `add-generic-password${update} -s ${quoteSecurityArg(service)} -a ${quoteSecurityArg(account)} -w ${quoteSecurityArg(encoded)}\n`;
    if (Buffer.byteLength(cmd) > KEYCHAIN_MAX_LINE_BYTES) {
      throw new Error('写入 macOS Keychain 凭据失败，命令超过系统允许的长度');
    }
    const r = await exec(securityBin, ['-i'], { input: cmd });
    if (r.ok) return true;
    // security -i 输出完整的 OSStatus，退出码仅保留低八位。
    if (createOnly && r.code === 45 && /^add-generic-password: returned -25299\r?$/m.test(r.stderr)) return false;
    throw new Error('写入 macOS Keychain 凭据失败');
  }

  return {
    available: true,
    backend: 'macos-keychain',
    withLock(key, fn, opts = {}) {
      return withFileLock(dir, key, fn, { ...lockOpts, ...opts });
    },
    async getMeta(key) {
      return readFileMeta(dir, key);
    },
    async setMeta(key, meta) {
      writeFileMeta(dir, key, meta);
    },
    async has(key) {
      const { service, account } = secretSlot(key);
      const r = await exec(securityBin, ['find-generic-password', '-s', service, '-a', account]);
      if (r.ok) return true;
      if (isNotFound(r)) return false;
      throw new Error('查询 macOS Keychain 凭据失败');
    },
    async get(key) {
      const { service, account } = secretSlot(key);
      const r = await exec(securityBin, ['find-generic-password', '-s', service, '-a', account, '-w']);
      if (!r.ok) {
        if (!isNotFound(r)) log(`读取 macOS Keychain 凭据失败(${key.kind})，将忽略旧记录`);
        return null;
      }
      return decodeSecretValue(r.stdout);
    },
    async set(key, value) { await write(key, value, false); },
    claim(key, value) { return write(key, value, true); },
    async del(key) {
      const { service, account } = secretSlot(key);
      const r = await exec(securityBin, ['delete-generic-password', '-s', service, '-a', account]);
      if (r.ok) return true;
      if (isNotFound(r)) return false;
      throw new Error('删除 macOS Keychain 凭据失败');
    },
  };
}

/** 测试或无持久化场景使用的内存实现 */
export function createMemorySecretStore(initial = {}, { lockDir = null, lockOpts = {} } = {}) {
  const map = new Map(Object.entries(initial));
  const metaMap = new Map();
  const lockQueues = new Map();
  const id = (key) => secretSlot(key).hash;
  const metaSlot = (key) => secretSlot({ baseUrl: key.baseUrl, user: key.user, kind: 'session-meta' }).hash;
  return {
    available: true,
    backend: 'memory',
    async withLock(key, fn, opts = {}) {
      if (lockDir) return withFileLock(lockDir, key, fn, { ...lockOpts, ...opts });
      const slot = lockSlot(key).hash;
      const prev = lockQueues.get(slot) ?? Promise.resolve();
      const run = prev.then(() => fn());
      const tail = run.catch(() => {});
      lockQueues.set(slot, tail);
      try {
        return await run;
      } finally {
        if (lockQueues.get(slot) === tail) lockQueues.delete(slot);
      }
    },
    async getMeta(key) {
      if (lockDir) return readFileMeta(lockDir, key);
      return normalizeMeta(metaMap.get(metaSlot(key)));
    },
    async setMeta(key, meta) {
      if (lockDir) {
        writeFileMeta(lockDir, key, meta);
        return;
      }
      metaMap.set(metaSlot(key), normalizeMeta(meta));
    },
    async has(key) { return map.has(id(key)); },
    async get(key) { return map.has(id(key)) ? map.get(id(key)) : null; },
    async set(key, value) { map.set(id(key), String(value)); },
    async claim(key, value) {
      const slot = id(key);
      if (map.has(slot)) return false;
      map.set(slot, String(value));
      return true;
    },
    async del(key) { return map.delete(id(key)); },
    size: () => map.size,
  };
}

/** 不可用兜底实现 */
export function createUnavailableSecretStore() {
  return {
    available: false,
    backend: 'none',
    async withLock(_key, fn) { return fn(); },
    async getMeta() { return { revokeGen: 0, sessionVersion: 0 }; },
    async setMeta() {},
    async has() { return false; },
    async get() { return null; },
    async set() { throw new Error('当前平台不支持系统凭据库'); },
    async claim() { throw new Error('当前平台不支持系统凭据库'); },
    async del() { return false; },
  };
}

/** 即使一种凭据删除失败，也完成另一种的清理。保留尚未删除密码的防重放标记。 */
export async function clearStoredCredentials(store, { baseUrl, user }, { locked = false } = {}) {
  const key = { baseUrl, user };
  const run = async () => {
    const [rawFence, meta] = await Promise.all([
      store.get({ ...key, kind: 'session-fence' }).catch(() => null),
      readStoreMeta(store, key).catch(() => ({ revokeGen: 0, sessionVersion: 0 })),
    ]);
    const curFence = parseFenceRecord(rawFence);
    const nextGen = Math.max(1, meta.revokeGen || 0, curFence?.revokeGen ?? 0) + 1;
    await writeStoreMeta(store, key, { revokeGen: nextGen, sessionVersion: (meta.sessionVersion || 0) + 1 });
    const removePassword = async () => {
      const deleted = await store.del({ ...key, kind: 'password' });
      await store.del({ ...key, kind: 'password-attempt' });
      return deleted;
    };
    const [session, fence, password] = await Promise.allSettled([
      store.del({ ...key, kind: 'session' }),
      store.del({ ...key, kind: 'session-fence' }),
      removePassword(),
    ]);
    if (session.status === 'rejected') throw session.reason;
    if (fence.status === 'rejected') throw fence.reason;
    if (password.status === 'rejected') throw password.reason;
    return { deletedPassword: password.value, deletedSession: session.value };
  };
  return locked ? run() : withStoreLock(store, { ...key, kind: 'session-lock' }, run);
}

/** 按当前平台自动创建本机安全凭据库 */
export function createSecretStore({ platform = process.platform, dir = defaultRuntimeDir(), exec = defaultExec, log = () => {} } = {}) {
  if (platform === 'win32') return createWindowsDpapiStore({ dir, exec, log });
  if (platform === 'darwin') return createMacKeychainStore({ dir, exec, log });
  return createUnavailableSecretStore();
}
