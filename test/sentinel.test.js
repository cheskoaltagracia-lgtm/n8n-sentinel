'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFile } = require('node:child_process');
const { scanWorkflows } = require('../src');

const BIN = path.join(__dirname, '..', 'bin', 'n8n-sentinel.js');

// Fake secrets are generated at run time on purpose: no secret-shaped string is stored in this repository,
// so secret scanners (GitHub push protection included) never see one in the source.
function fakeToken(n) {
  let s = '';
  while (s.length < n) s += crypto.randomBytes(n).toString('base64').replace(/[^A-Za-z0-9]/g, '');
  return 'a1B' + s.slice(0, n - 3);
}

const T = {
  webhook: 'n8n-nodes-base.webhook', set: 'n8n-nodes-base.set', cmd: 'n8n-nodes-base.executeCommand',
  schedule: 'n8n-nodes-base.scheduleTrigger', pg: 'n8n-nodes-base.postgres', wa: 'n8n-nodes-base.whatsAppTrigger',
  form: 'n8n-nodes-base.formTrigger', http: 'n8n-nodes-base.httpRequest', code: 'n8n-nodes-base.code',
  chat: '@n8n/n8n-nodes-langchain.chatTrigger', agent: '@n8n/n8n-nodes-langchain.agent',
  gmailTool: 'n8n-nodes-base.gmailTool', calc: '@n8n/n8n-nodes-langchain.toolCalculator', pgTool: 'n8n-nodes-base.postgresTool',
  exec: 'n8n-nodes-base.executeWorkflow', sub: 'n8n-nodes-base.executeWorkflowTrigger', mcp: '@n8n/n8n-nodes-langchain.mcpTrigger',
  iff: 'n8n-nodes-base.if', httpTool: 'n8n-nodes-base.httpRequestTool',
};
const node = (name, type, parameters = {}, extra = {}) => ({ id: name, name, type, typeVersion: 1, position: [0, 0], parameters, ...extra });
function wf(name, nodes, links = [], extra = {}) {
  const connections = {};
  for (const [from, to, kind = 'main'] of links) {
    const out = (connections[from] ||= {});
    (out[kind] ||= [[]])[0].push({ node: to, type: kind, index: 0 });
  }
  return { id: name, name, active: true, nodes, connections, ...extra };
}
const rules = findings => findings.map(f => f.rule).sort();
const only = (findings, rule) => findings.filter(f => f.rule === rule);

function run(args, { input, env } = {}) {
  return new Promise(resolve => {
    const child = execFile(process.execPath, [BIN, ...args], { env: { ...process.env, NO_COLOR: '1', ...env } },
      (err, stdout, stderr) => resolve({ code: err ? err.code : 0, stdout, stderr }));
    if (input !== undefined) child.stdin.end(input);
  });
}
function tempFile(content) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'n8n-sentinel-'));
  const file = path.join(dir, 'workflow.json');
  fs.writeFileSync(file, typeof content === 'string' ? content : JSON.stringify(content, null, 2));
  return file;
}

// ---------------------------------------------------------------- reachability

test('command injection: webhook text reaches Execute Command, with the attack path', () => {
  const f = scanWorkflows(wf('Run', [
    node('Webhook', T.webhook, { path: 'run' }), node('Edit Fields', T.set), node('Run script', T.cmd, { command: '=ls {{ $json.body.dir }}' }),
  ], [['Webhook', 'Edit Fields'], ['Edit Fields', 'Run script']]));
  const ci = only(f, 'command-injection');
  assert.equal(ci.length, 1);
  assert.equal(ci[0].severity, 'critical');
  assert.deepEqual(ci[0].path, ['Webhook', 'Edit Fields', 'Run script']);
  assert.equal(only(f, 'unauthenticated-entry')[0].severity, 'high');
});

test('no finding when the same command only runs on a schedule', () => {
  const f = scanWorkflows(wf('Nightly', [
    node('Every night', T.schedule), node('Run script', T.cmd, { command: '=ls {{ $json.dir }}' }),
  ], [['Every night', 'Run script']]));
  assert.deepEqual(rules(f), []);
});

test('expressions that only read trusted nodes or $now are not tainted', () => {
  const f = scanWorkflows(wf('Config', [
    node('WhatsApp', T.wa), node('Config', T.set), node('Run', T.cmd, { command: "=backup {{ $('Config').item.json.dir }} {{ $now }}" }),
  ], [['WhatsApp', 'Run']]));
  assert.deepEqual(rules(f), []);
});

test('SQL injection from a WhatsApp message, but not with query parameters', () => {
  const bad = scanWorkflows(wf('Lookup', [
    node('WhatsApp', T.wa), node('Find customer', T.pg, { operation: 'executeQuery', query: "=SELECT * FROM customers WHERE phone = '{{ $json.from }}'" }),
  ], [['WhatsApp', 'Find customer']]));
  assert.deepEqual(rules(bad), ['sql-injection']);
  const good = scanWorkflows(wf('Lookup', [
    node('WhatsApp', T.wa), node('Find customer', T.pg, { operation: 'executeQuery', query: 'SELECT * FROM customers WHERE phone = $1', options: { queryReplacement: '={{ $json.from }}' } }),
  ], [['WhatsApp', 'Find customer']]));
  assert.deepEqual(rules(good), []);
});

test('SSRF only when the caller controls the host', () => {
  const mk = url => scanWorkflows(wf('Fetch', [node('Form', T.form), node('Fetch', T.http, { url })], [['Form', 'Fetch']]));
  assert.deepEqual(rules(mk('={{ $json.url }}')), ['ssrf']);
  assert.deepEqual(rules(mk('=https://{{ $json.host }}/api')), ['ssrf']);
  assert.deepEqual(rules(mk('=https://api.example.com/items/{{ $json.id }}')), []);
  assert.deepEqual(rules(mk("={{ 'https://api.example.com/files/' + $json.path }}")), []);
  assert.deepEqual(rules(mk('=https://api.example.com{{ $json.path }}')), ['ssrf'], 'no slash after the host: "@evil.com" would change it');
  assert.equal(only(mk('={{ $json.url }}'), 'ssrf')[0].severity, 'high');
  const closed = scanWorkflows(wf('Fetch', [node('Hook', T.webhook, { path: 'x', authentication: 'headerAuth' }), node('Fetch', T.http, { url: '={{ $json.url }}' })], [['Hook', 'Fetch']]));
  assert.equal(only(closed, 'ssrf')[0].severity, 'medium');
});

test('constant fields of a Config node are not tainted, the rest still is', () => {
  const configCode = "const CFG = { baseUrl: 'https://api.example.com' };\nreturn [{ json: { ...$json, cfg: CFG } }];";
  const mk = (config, url) => scanWorkflows(wf('Bot', [node('Hook', T.webhook, { path: 'bot' }), config, node('Send', T.http, { url })],
    [['Hook', 'Config'], ['Config', 'Send']]));
  const code = node('Config', T.code, { jsCode: configCode });
  assert.deepEqual(only(mk(code, "={{ $('Config').first().json.cfg.baseUrl }}/send"), 'ssrf'), []);
  assert.equal(only(mk(code, "={{ $('Config').first().json.body.url }}"), 'ssrf').length, 1);
  const set = node('Config', T.set, { assignments: { assignments: [{ name: 'apiBase', value: 'https://api.example.com', type: 'string' }, { name: 'target', value: '={{ $json.body.url }}', type: 'string' }] } });
  assert.deepEqual(only(mk(set, "={{ $('Config').item.json.apiBase }}/send"), 'ssrf'), []);
  assert.equal(only(mk(set, "={{ $('Config').item.json.target }}"), 'ssrf').length, 1);
  const trusted = node('Config', T.code, { jsCode: 'return [{ json: { ...$json, base: process.env.BASE } }];' }, { notes: 'sentinel-trusted: constants only' });
  assert.deepEqual(only(mk(trusted, "={{ $('Config').first().json.base }}/send"), 'ssrf'), []);
});

test('code-eval only on a path from a source', () => {
  const code = 'return [{ json: { r: eval(items[0].json.expr) } }];';
  assert.deepEqual(rules(scanWorkflows(wf('Calc', [node('Webhook', T.webhook, { path: crypto.randomUUID() }), node('Code', T.code, { jsCode: code })], [['Webhook', 'Code']]))),
    ['code-eval', 'unauthenticated-entry']);
  assert.deepEqual(rules(scanWorkflows(wf('Calc', [node('Daily', T.schedule), node('Code', T.code, { jsCode: code })], [['Daily', 'Code']]))), []);
  const regexOnly = 'const m = /x/.exec($json.text); return [{ json: { m } }];';
  assert.deepEqual(rules(scanWorkflows(wf('Re', [node('Form', T.form), node('Code', T.code, { jsCode: regexOnly })], [['Form', 'Code']]))), []);
});

// ---------------------------------------------------------------- AI agents

test('public chat agent with a tool that sends email = high; calculator only = nothing', () => {
  const nodes = tool => [node('Chat', T.chat, { public: true }), node('Agent', T.agent), tool];
  const links = toolName => [['Chat', 'Agent'], [toolName, 'Agent', 'ai_tool']];
  const send = scanWorkflows(wf('Support', nodes(node('Send email', T.gmailTool, { operation: 'send' })), links('Send email')));
  assert.deepEqual(rules(send), ['ai-agent-untrusted-tools']);
  assert.deepEqual(only(send, 'ai-agent-untrusted-tools')[0].path, ['Chat', 'Agent']);
  assert.deepEqual(rules(scanWorkflows(wf('Support', nodes(node('Calc', T.calc)), links('Calc')))), []);
});

test('read-only data tool = medium; non-public chat = nothing', () => {
  const read = node('Orders', T.pgTool, { operation: 'select' });
  const f = scanWorkflows(wf('Bot', [node('Chat', T.chat, { public: true }), node('Agent', T.agent), read], [['Chat', 'Agent'], ['Orders', 'Agent', 'ai_tool']]));
  assert.deepEqual(rules(f), ['ai-agent-untrusted-data']);
  assert.equal(f[0].severity, 'medium');
  const privateChat = scanWorkflows(wf('Bot', [node('Chat', T.chat, { public: false }), node('Agent', T.agent), read], [['Chat', 'Agent'], ['Orders', 'Agent', 'ai_tool']]));
  assert.deepEqual(rules(privateChat), []);
});

test('$fromAI in a tool is tainted: SQL tool and HTTP tool driven by the model', () => {
  const f = scanWorkflows(wf('Bot', [
    node('Telegram', 'n8n-nodes-base.telegramTrigger'), node('Agent', T.agent),
    node('Run SQL', T.pgTool, { operation: 'executeQuery', query: "=SELECT * FROM t WHERE id = {{ $fromAI('id') }}" }),
    node('Browse', T.httpTool, { url: "={{ $fromAI('url') }}" }),
  ], [['Telegram', 'Agent'], ['Run SQL', 'Agent', 'ai_tool'], ['Browse', 'Agent', 'ai_tool']]));
  assert.deepEqual(rules(f), ['ai-agent-untrusted-tools', 'sql-injection', 'ssrf']);
  assert.deepEqual(only(f, 'sql-injection')[0].path, ['Telegram', 'Agent', 'Run SQL']);
});

// ---------------------------------------------------------------- entry points

test('webhook verified downstream (Meta signature) is not reported', () => {
  const f = scanWorkflows(wf('Meta', [
    node('Webhook', T.webhook, { path: 'meta' }),
    node('Check signature', T.code, { jsCode: "const sig = $json.headers['x-hub-signature-256']; /* createHmac + timingSafeEqual */ return items;" }),
  ], [['Webhook', 'Check signature']]));
  assert.deepEqual(rules(f), []);
});

test('webhook with header auth or an IP allowlist is not reported', () => {
  assert.deepEqual(rules(scanWorkflows(wf('A', [node('Webhook', T.webhook, { path: 'a', authentication: 'headerAuth' })]))), []);
  assert.deepEqual(rules(scanWorkflows(wf('B', [node('Webhook', T.webhook, { path: 'b', options: { ipWhitelist: '10.0.0.5' } })]))), []);
});

test('webhook protected only by a random path = low, and the path is never printed', async () => {
  const secretPath = crypto.randomUUID();
  const workflow = wf('Hidden', [node('Webhook', T.webhook, { path: secretPath })]);
  const f = scanWorkflows(workflow);
  assert.equal(f[0].severity, 'low');
  const file = tempFile(workflow);
  for (const format of ['text', 'json', 'sarif']) {
    const r = await run([file, '--format', format]);
    assert.equal(r.code, 0, format);
    assert.ok(!r.stdout.includes(secretPath), `${format} output leaked the secret path`);
  }
});

test('MCP Server Trigger with no auth exposes its tools', () => {
  const f = scanWorkflows(wf('MCP', [node('MCP', T.mcp, { path: 'tools' }), node('Send', T.gmailTool, { operation: 'send' })], [['Send', 'MCP', 'ai_tool']]));
  assert.deepEqual(rules(f), ['unauthenticated-entry']);
  assert.equal(f[0].severity, 'high');
});

// ---------------------------------------------------------------- across workflows

test('taint follows Execute Workflow into the called workflow', () => {
  const parent = wf('Parent', [node('Webhook', T.webhook, { path: 'go', authentication: 'headerAuth' }), node('Call child', T.exec, { workflowId: { __rl: true, value: 'child-1', mode: 'list' } })],
    [['Webhook', 'Call child']], { id: 'parent-1' });
  const child = wf('Child', [node('Start', T.sub), node('Run', T.cmd, { command: '=convert {{ $json.file }}' })], [['Start', 'Run']], { id: 'child-1' });
  const both = only(scanWorkflows([parent, child]), 'command-injection');
  assert.equal(both.length, 1);
  assert.equal(both[0].workflow, 'Child');
  assert.match(both[0].msg.en, /called from Parent \/ Call child/);
  assert.deepEqual(rules(scanWorkflows([child])), []);
});

// ---------------------------------------------------------------- secrets

test('hardcoded secrets are found and never printed whole', async () => {
  const bearer = fakeToken(40);
  const known = 'sk-proj-' + fakeToken(48);
  const workflow = wf('Keys', [
    node('Call API', T.http, { url: 'https://api.example.com', sendHeaders: true, headerParameters: { parameters: [{ name: 'Authorization', value: 'Bearer ' + bearer }] } }),
    node('Code', T.code, { jsCode: `const client = new OpenAI({ apiKey: "${known}" });` }),
  ]);
  const f = scanWorkflows(workflow);
  assert.deepEqual(rules(f), ['hardcoded-secret', 'secret-in-parameter']);
  const file = tempFile(workflow);
  for (const format of ['text', 'json', 'sarif']) {
    const r = await run([file, '--format', format]);
    assert.equal(r.code, 1, format);
    assert.ok(!r.stdout.includes(bearer.slice(0, 10)), `${format} leaked the bearer token`);
    assert.ok(!r.stdout.includes(known.slice(0, 12)), `${format} leaked the API key`);
  }
});

test('placeholders, expressions, credentials and public keys are not secrets', () => {
  const anonJwt = ['{"alg":"HS256"}', '{"role":"anon"}'].map(s => Buffer.from(s).toString('base64url')).join('.') + '.' + fakeToken(30);
  const f = scanWorkflows(wf('Clean', [
    node('A', T.http, { headerParameters: { parameters: [
      { name: 'Authorization', value: '=Bearer {{ $env.API_TOKEN }}' },
      { name: 'x-api-key', value: 'YOUR_API_KEY_HERE_1234567' },
      { name: 'apikey', value: 'sb_publishable_' + fakeToken(30) },
      { name: 'apikey', value: anonJwt },
    ] } }, { credentials: { httpHeaderAuth: { id: '7', name: 'My API' } } }),
  ]));
  assert.deepEqual(rules(f), []);
});

test('secrets in staticData, pinned data and TLS off', () => {
  const token = 'sk-ant-' + fakeToken(40);
  const f = scanWorkflows(wf('Misc', [node('Call', T.http, { url: 'https://x.example', options: { allowUnauthorizedCerts: true } })], [],
    { staticData: { global: { cached: token } }, pinData: { Call: [{ json: { email: 'test@example.com' } }] } }));
  assert.deepEqual(rules(f), ['hardcoded-secret', 'pinned-data', 'tls-verification-off']);
});

test('sentinel-ignore in node notes silences that rule only', () => {
  const f = scanWorkflows(wf('Run', [
    node('Webhook', T.webhook, { path: 'run' }),
    node('Run script', T.cmd, { command: '=ls {{ $json.dir }}' }, { notes: 'sentinel-ignore: command-injection (dir is checked against an allowlist in nginx)' }),
  ], [['Webhook', 'Run script']]));
  assert.deepEqual(rules(f), ['unauthenticated-entry']);
});

// ---------------------------------------------------------------- CLI and hostile input

test('CLI: exit codes, stdin, export arrays and API pages', async () => {
  const bad = wf('Run', [node('Webhook', T.webhook, { path: 'run' }), node('Run', T.cmd, { command: '=ls {{ $json.x }}' })], [['Webhook', 'Run']]);
  const ok = wf('Fine', [node('Daily', T.schedule)]);
  assert.equal((await run([tempFile([ok])])).code, 0);
  assert.equal((await run([tempFile([ok, bad])])).code, 1);
  assert.equal((await run([tempFile({ data: [bad] }), '--fail-on', 'none'])).code, 0);
  assert.equal((await run([tempFile({ data: [bad] }), '--fail-on', 'critical'])).code, 1);
  assert.equal((await run(['-'], { input: JSON.stringify(bad) })).code, 1);
  assert.equal((await run([tempFile('{ not json')])).code, 2);
  assert.equal((await run(['does-not-exist.json'])).code, 2);
  assert.equal((await run(['x.json', '--format', 'xml'])).code, 2);
  const es = await run([tempFile(bad), '--lang', 'es']);
  assert.match(es.stdout, /CRÍTICO/);
  const sarif = JSON.parse((await run([tempFile(bad), '--format', 'sarif'])).stdout);
  assert.equal(sarif.version, '2.1.0');
  assert.ok(sarif.runs[0].results.some(r => r.ruleId === 'command-injection' && r.level === 'error'));
  assert.ok(sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine > 1);
});

test('hostile names cannot inject terminal escape codes', async () => {
  const evil = wf('Evil\u001b]0;pwned\u0007\u001b[2J name', [node('Hook\u001b[31m', T.webhook, { path: 'x' })]);
  const r = await run([tempFile(evil)]);
  assert.ok(!r.stdout.includes('\u001b'), 'escape sequence reached the terminal');
});

test('deeply nested parameters do not crash the scanner', () => {
  let deep = {};
  const root = deep;
  for (let i = 0; i < 5000; i++) deep = (deep.a = {});
  assert.doesNotThrow(() => scanWorkflows(wf('Deep', [node('Set', T.set, root)])));
});

test('API mode: key only from env, only over https, never follows a redirect', async () => {
  const key = fakeToken(40);
  const plain = await run(['--url', 'http://n8n.example.com'], { env: { N8N_API_KEY: key } });
  assert.equal(plain.code, 2);
  assert.match(plain.stderr, /plain HTTP/);

  let stolen = 0;
  const thief = http.createServer((req, res) => { stolen++; res.end('{}'); });
  await new Promise(r => thief.listen(0, '127.0.0.1', r));
  const workflow = wf('Live', [node('Webhook', T.webhook, { path: 'live' })]);
  const api = http.createServer((req, res) => {
    if (req.url.startsWith('/redirect/')) { res.writeHead(302, { Location: `http://127.0.0.1:${thief.address().port}/` }); return res.end(); }
    if (req.headers['x-n8n-api-key'] !== key) { res.writeHead(401); return res.end(); }
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ data: [workflow], nextCursor: null }));
  });
  await new Promise(r => api.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${api.address().port}`;
  try {
    const live = await run(['--url', base, '--format', 'json'], { env: { N8N_API_KEY: key } });
    assert.equal(live.code, 1);
    assert.equal(JSON.parse(live.stdout).findings[0].rule, 'unauthenticated-entry');
    const noKey = await run(['--url', base], { env: { N8N_API_KEY: '' } });
    assert.equal(noKey.code, 2);
    const redirected = await run(['--url', `${base}/redirect`], { env: { N8N_API_KEY: key } });
    assert.equal(redirected.code, 2);
    assert.equal(stolen, 0, 'the API key was forwarded to another host');
    for (const r of [live, noKey, redirected]) assert.ok(!(r.stdout + r.stderr).includes(key), 'the API key was printed');
  } finally {
    api.close();
    thief.close();
  }
});
