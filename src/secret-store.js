// 本机安全凭据库抽象：将 JumpServer 登录密码与未过期登录态加密存放于操作系统原生机制，
// 不落明文文件、不写入 config.json、不经命令行参数传递敏感内容。
//  - Windows：DPAPI（ProtectedData，绑定当前 Windows 登录用户），密文存于 ~/.jms-mcp/secrets/
//  - macOS：系统 Keychain（/usr/bin/security，写入通过 -i 标准输入传值，不暴露在进程参数）
//  - 其他平台：返回不可用实现，上层自动退回交互式弹窗
import { execFile } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { accessSync, closeSync, existsSync, linkSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { join, win32 } from 'node:path';
import { runtimeDir as defaultRuntimeDir } from './ipc.js';

const CMD_TIMEOUT_MS = 15_000;
const ENCODED_PREFIX = 'v1:';
// security -i 使用 4096 字节的缓冲区。给结尾的 NUL 留一个字节。
const KEYCHAIN_MAX_LINE_BYTES = 4095;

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
export function createWindowsDpapiStore({ dir = defaultRuntimeDir(), exec = defaultExec, log = () => {} } = {}) {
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
    const r = await runPs(PS_PROTECT, b64, entropy);
    if (!r.ok || !r.stdout.trim()) throw new Error('写入 Windows DPAPI 凭据失败');
    const fp = fileOf(key);
    const tmp = fp + '.tmp.' + randomUUID();
    const fd = openSync(tmp, 'wx', 0o600);
    try {
      try {
        writeFileSync(fd, r.stdout.trim() + '\n');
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
export function createMacKeychainStore({ exec = defaultExec, log = () => {} } = {}) {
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
export function createMemorySecretStore(initial = {}) {
  const map = new Map(Object.entries(initial));
  const id = (key) => secretSlot(key).hash;
  return {
    available: true,
    backend: 'memory',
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
    async has() { return false; },
    async get() { return null; },
    async set() { throw new Error('当前平台不支持系统凭据库'); },
    async claim() { throw new Error('当前平台不支持系统凭据库'); },
    async del() { return false; },
  };
}

/** 即使一种凭据删除失败，也完成另一种的清理。保留尚未删除密码的防重放标记。 */
export async function clearStoredCredentials(store, { baseUrl, user }) {
  const key = { baseUrl, user };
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
}

/** 按当前平台自动创建本机安全凭据库 */
export function createSecretStore({ platform = process.platform, dir = defaultRuntimeDir(), exec = defaultExec, log = () => {} } = {}) {
  if (platform === 'win32') return createWindowsDpapiStore({ dir, exec, log });
  if (platform === 'darwin') return createMacKeychainStore({ exec, log });
  return createUnavailableSecretStore();
}
