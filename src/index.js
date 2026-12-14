// jms-mcp：经 JumpServer KoKo 在纳管资产上执行命令的 MCP 服务（stdio）。
// 登录（已存密码时仅需 MFA 动态码，首次或改密后为密码 + MFA）由人在本机弹窗输入。
// 默认把登录态交给常驻 broker 持有并加密持久化到系统凭据库，所有 AI 会话共享，有效期内连接任何资产都不再输入；
// JMS_MCP_MODE=inprocess 时退回进程内登录态。
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { configPath, loadConfig } from './config.js';
import { ensureBroker, formatUncertainExecMessage, request } from './ipc.js';
import { DEFAULT_TIMEOUT_SEC, JmsService, MAX_TIMEOUT_SEC } from './service.js';
import { LOGIN_BUDGET_MS, SessionPool } from './session.js';


const AUTO_DECLINE_THRESHOLD_MS = 500;
const OTP_CODE_RE = /^[0-9]{6,8}$/;
/** challenge 模式下 IPC 额外预算（网络 + 发起挑战，不叠加 22 分钟桌面弹窗等待） */
export const CHALLENGE_IPC_OVERHEAD_MS = 30_000;

function text(obj) {
  return { content: [{ type: 'text', text: typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2) }] };
}

function errorText(msg) {
  return { isError: true, content: [{ type: 'text', text: msg }] };
}

/** 探测客户端是否支持 MCP Form Elicitation（兼容 2025-06 空对象与 2025-11 { form: {} }） */
export function supportsFormElicitation(server) {
  const caps = server?.server?.getClientCapabilities?.();
  return Boolean(caps?.elicitation && (caps.elicitation.form !== undefined || caps.elicitation.url === undefined));
}

function elicitationMessage(challenge, error = null) {
  const t = challenge.trigger;
  const target = t ? `${t.asset} / ${t.account}${t.privileged ? '（特权）' : ''}` : challenge.host;
  const line = `JumpServer MFA · ${target} · ${challenge.user}（${challenge.expiresInSec}s 内有效）`;
  return error ? `⚠️ ${error}\n${line}` : line;
}

/**
 * 若客户端支持 MCP Form Elicitation，优先以原生表单收集 6 位动态码（不经过大模型上下文）。
 * 遇到不支持或瞬时自动拒绝（如部分 Codex 版本默认 auto-decline），自动退回聊天 Challenge。
 * 返回：{ outcome: 'verified' | 'fallback' | 'cancelled' | 'error', message?: string }
 */
export async function tryElicitOtp(server, backend, challenge, { now = Date.now, autoDeclineMs = AUTO_DECLINE_THRESHOLD_MS } = {}) {
  if (!supportsFormElicitation(server) || typeof server?.server?.elicitInput !== 'function') {
    return { outcome: 'fallback' };
  }
  let error = null;
  for (let round = 0; round < 3; round++) {
    const t0 = now();
    let res;
    try {
      res = await server.server.elicitInput({
        mode: 'form',
        message: elicitationMessage(challenge, error),
        requestedSchema: {
          type: 'object',
          properties: {
            otp_code: {
              type: 'string',
              title: '6 位 MFA 动态码',
              description: '输入 6 位动态码（已自动使用本机保存的密码）',
              minLength: 6,
              maxLength: 8,
            },
          },
          required: ['otp_code'],
        },
      });
    } catch {
      return { outcome: 'fallback' };
    }
    const elapsed = now() - t0;
    if (res?.action !== 'accept' && elapsed < autoDeclineMs) {
      if (process.env.JMS_MCP_DEBUG) process.stderr.write(`[jms-mcp] elicitation 瞬时返回 ${res?.action}（${elapsed}ms），退回聊天 Challenge\n`);
      return { outcome: 'fallback' };
    }
    if (res?.action !== 'accept') {
      await backend.cancelOtp?.({ challenge_id: challenge.challengeId }).catch(() => {});
      return { outcome: 'cancelled', message: '已取消 MFA 动态码验证，未执行命令' };
    }
    const code = String(res.content?.otp_code ?? '').trim();
    if (!OTP_CODE_RE.test(code)) {
      error = '动态码格式无效，请输入 6-8 位纯数字。';
      continue;
    }
    let verified;
    try {
      verified = await backend.verifyOtp({ challenge_id: challenge.challengeId, code });
    } catch (e) {
      return { outcome: 'error', message: e.message };
    }
    if (verified?.authenticated) return { outcome: 'verified' };
    if (verified?.retryable) {
      error = verified.message;
      continue;
    }
    return { outcome: 'error', message: verified?.message || 'MFA 验证失败' };
  }
  await backend.cancelOtp?.({ challenge_id: challenge.challengeId }).catch(() => {});
  return { outcome: 'error', message: '动态码连续输入无效，已取消本次验证' };
}

/** 进程内后端：可托管密码，但登录态仅限本进程。 */
export function inprocessBackend(config, deps) {
  const localConfig = { ...config, auth: { ...config.auth, persistSession: false } };
  const svc = new JmsService(localConfig, new SessionPool(localConfig, deps));
  const defaultOtpMode = localConfig.auth?.otpChannel === 'prompt' ? 'prompt' : 'challenge';
  return {
    list: async () => { await svc.pool.init(); await svc.pool.syncAuthStatus(); return svc.list(); },
    exec: (args, opts = {}) => svc.exec(args, { otpMode: opts.otpMode ?? defaultOtpMode }),
    verifyOtp: (args) => svc.verifyOtp(args),
    cancelOtp: (args) => svc.cancelOtp(args),
    logout: async () => ({ closed: svc.pool.closeAll('手动注销', { clearPersisted: false }) }),
    shutdown: () => svc.pool.closeAll('MCP 进程退出', { clearPersisted: false }),
  };
}

/** broker 后端：每次调用前确认 broker 在跑（必要时拉起或平滑换新） */
export function brokerBackend({ cfgPath = configPath(), ensure = ensureBroker, call = request, now = Date.now } = {}) {
  const ready = () => ensure({ configPath: cfgPath });
  return {
    list: async () => {
      const hello = await ready();
      const r = await call('list', {}, { expectedBuildId: hello.buildId });
      return hello.stale ? { ...r, warning: 'broker 运行的是旧代码或旧配置；当前没有登录态（或执行 jms_logout）后会自动换新' } : r;
    },
    exec: async (args, opts = {}) => {
      const hello = await ready();
      // broker 指纹与当前代码/配置不符且仍有登录态：命令可能发往旧配置的环境，拒绝执行
      if (hello.stale) throw new Error('broker 运行的是旧代码或旧配置，且仍有登录态；为避免命令发往错误环境，已拒绝执行。请先执行 jms_logout，再重试');
      const otpMode = opts.otpMode ?? (hello.otpChannel && hello.otpChannel !== 'prompt' ? 'challenge' : 'prompt');
      const timeoutMs = (args.timeout_sec ?? DEFAULT_TIMEOUT_SEC) * 1000 + (otpMode === 'prompt' ? LOGIN_BUDGET_MS : CHALLENGE_IPC_OVERHEAD_MS);
      const callOpts = {
        expectedBuildId: hello.buildId,
        timeoutMs,
        deadlineAt: opts.deadlineAt ?? (now() + timeoutMs),
        ...(otpMode !== 'prompt' ? { options: { otpMode } } : {}),
      };
      try {
        return await call('exec', args, callOpts);
      } catch (e) {
        if (e?.dispatched !== false && !['ENOENT', 'ECONNREFUSED'].includes(e?.code)) {
          throw Object.assign(new Error(formatUncertainExecMessage(e?.message)), {
            ...(e?.code ? { code: e.code } : {}),
            ...(e?.cause ? { cause: e.cause } : {}),
            dispatched: true,
            uncertain: true,
          });
        }
        throw e;
      }
    },
    verifyOtp: async (args) => {
      const hello = await ready();
      if (hello.stale) throw new Error('broker 运行的是旧代码或旧配置，且仍有登录态；请先执行 jms_logout，再重试');
      return call('verify_otp', args, { expectedBuildId: hello.buildId });
    },
    cancelOtp: async (args) => {
      const hello = await ready();
      if (hello.stale) return { cancelled: false };
      return call('cancel_otp', args, { expectedBuildId: hello.buildId });
    },
    logout: async () => { const hello = await ready(); return call('logout', {}, { expectedBuildId: hello.buildId }); },
    shutdown: () => {},
  };
}

export function buildServer(backend, { now = Date.now, autoDeclineMs = AUTO_DECLINE_THRESHOLD_MS } = {}) {
  const server = new McpServer({ name: 'jms-mcp', version: '0.4.0' });

  server.registerTool('jms_list', {
    title: '列出 JumpServer 资产与授权状态',
    description: '列出可通过 JumpServer 访问的资产、可用账号、认证模式（含 otpChannel 与是否已托管密码到系统凭据库），以及当前登录态（已通过 MFA）的剩余有效期。只读，不会触发登录或 MFA。',
    inputSchema: {},
  }, async () => {
    try { return text(await backend.list()); } catch (e) { return errorText(e.message); }
  });

  server.registerTool('jms_exec', {
    title: '经 JumpServer 在资产上执行命令',
    description: [
      '经 JumpServer KoKo 在指定资产上执行一条非交互 shell 命令，返回 stdout/stderr/退出码。',
      '每条命令都会被 JumpServer 审计。若本机尚无有效登录态：',
      '在 challenge 模式（otpChannel="auto" 或 "chat"，默认）下且系统凭据库已保存密码时，支持原生表单（MCP Elicitation）的客户端会直接弹出 6 位动态码填空卡片，其余客户端（如手机端、Antigravity、Codex）会立即返回 status="otp_required" 与 challengeId，此时请向用户展示触发信息并请用户回复 6 位一次性动态码，再调用 jms_verify_otp 后重新执行本命令；',
      '若 challenge 模式下尚未托管密码、防重放锁已触发或遇到 401 失效，会直接报错并指引在终端执行 auth save / auth login，绝不静默弹窗；仅当配置为纯桌面弹窗（otpChannel="prompt" 或 auth.mode="interactive"）时才在电脑桌面弹窗输入。严禁通过聊天索要 JumpServer 登录密码或 TOTP 种子。',
      '登录态有效期内（最长 24 小时），所有已授权资产与账号（含特权账号）均可直接使用，无需再次验证。',
      '命令之间不保留 cwd 和环境变量；不支持 vim/top 等交互程序。',
      '默认使用非特权账号；特权账号需显式传 account 并设 privileged=true，仅在用户明确要求时使用。',
    ].join(''),
    inputSchema: {
      asset: z.string().describe('资产名，见 jms_list'),
      command: z.string().min(1).describe('要执行的 shell 命令'),
      account: z.string().optional().describe('账号名，默认用资产的非特权默认账号'),
      privileged: z.boolean().optional().describe('使用特权账号时必须为 true'),
      timeout_sec: z.number().int().min(1).max(MAX_TIMEOUT_SEC).optional().describe(`命令超时秒数，默认 ${DEFAULT_TIMEOUT_SEC}`),
    },
  }, async (args) => {
    try {
      const first = await backend.exec(args);
      if (first?.status === 'otp_required') {
        const elicited = await tryElicitOtp(server, backend, first, { now, autoDeclineMs });
        if (elicited.outcome === 'verified') {
          return text(await backend.exec(args));
        }
        if (elicited.outcome === 'cancelled' || elicited.outcome === 'error') {
          return errorText(elicited.message);
        }
      }
      return text(first);
    } catch (e) {
      const msg = (e?.uncertain || e?.dispatched === true)
        ? formatUncertainExecMessage(e?.message)
        : e.message;
      return errorText(msg);
    }
  });

  server.registerTool('jms_verify_otp', {
    title: '提交 6 位 MFA 动态码完成 JumpServer 登录',
    description: [
      '当 jms_exec 返回 status="otp_required" 时，把用户在聊天中提供的 6-8 位一次性 MFA 动态码与 challenge_id 提交给本机 broker 完成登录。',
      '仅用于一次性动态码；严禁通过本工具或聊天索要、传输 JumpServer 登录密码或 TOTP 种子。',
      '验证通过后即可重新调用 jms_exec（普通账号与特权账号均适用）。若动态码输错且 retryable=true，可提示用户等待新动态码后用同一 challenge_id 重试。',
    ].join(''),
    inputSchema: {
      challenge_id: z.string().min(1).describe('jms_exec 返回的 challengeId'),
      code: z.string().regex(OTP_CODE_RE, '必须是 6-8 位数字动态码').describe('用户提供的 6-8 位一次性 MFA 动态码'),
    },
  }, async (args) => {
    try { return text(await backend.verifyOtp(args)); } catch (e) { return errorText(e.message); }
  });

  server.registerTool('jms_logout', {
    title: '结束 JumpServer 登录态',
    description: '注销使用同一 broker 的所有 AI 会话，并清除持久化登录令牌与未完成的 OTP 挑战。进程内模式仅注销当前 MCP 进程。已托管的密码会保留。之后执行命令需要重新认证。仅在用户明确要求收回授权时调用。',
    inputSchema: {},
  }, async () => {
    try { return text(await backend.logout()); } catch (e) { return errorText(e.message); }
  });

  return server;
}

export async function main() {
  const cfgPath = configPath();
  const config = loadConfig(cfgPath); // 启动即校验配置，配置错误直接报给客户端
  const backend = process.env.JMS_MCP_MODE === 'inprocess'
    ? inprocessBackend(config)
    : brokerBackend({ cfgPath });
  const server = buildServer(backend);
  const shutdown = () => { backend.shutdown(); process.exit(0); };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  process.stdin.on('close', shutdown);
  await server.connect(new StdioServerTransport());
}
