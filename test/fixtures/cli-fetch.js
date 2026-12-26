// 子进程跑真实 API 客户端，只替换 HTTP 传输。禁止访问外部服务。
let step = 0;
globalThis.fetch = async (url, { body }) => {
  if (!url.startsWith('https://cli.example.test/')) throw new Error('unexpected host');
  const { password, code } = JSON.parse(body);
  const reply = (status, data) => ({ status, headers: {}, json: async () => data });
  step++;
  if (step > 2 && code !== undefined) process.exit(77); // 重复试码必须让子进程测试失败
  if (step === 2) {
    if (code !== '001234') return reply(400, { msg: 'fixture-only ' + code });
    return reply(200, {});
  }
  if (password !== 'fixture-only') throw new Error('unexpected password');
  if (step === 1) return reply(400, { code: 'mfa_required' });
  if (step === 3) return reply(200, { token: 'fixture-token' });
  throw new Error('unexpected retry');
};
