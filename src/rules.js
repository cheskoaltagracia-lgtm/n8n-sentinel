'use strict';
const S = require('./secrets');
const G = require('./graph');

const RULES = {
  'unauthenticated-entry': {
    severity: 'high',
    title: { en: 'Public entry point with no caller check', es: 'Entrada pública sin comprobar quién llama' },
    why: {
      en: 'Anyone who finds this URL can start the workflow and send it any data: fake payment events, fake messages, or a flood of calls.',
      es: 'Cualquiera que encuentre esta URL puede arrancar el flujo y mandarle lo que quiera: pagos falsos, mensajes falsos o una avalancha de llamadas.',
    },
    fix: {
      en: 'Turn on Header Auth, Basic Auth or JWT in the node, or verify the provider signature (Meta x-hub-signature-256, Stripe-Signature...) in the first nodes.',
      es: 'Activa Header Auth, Basic Auth o JWT en el nodo, o verifica la firma del proveedor (x-hub-signature-256 de Meta, Stripe-Signature...) en los primeros nodos.',
    },
  },
  'command-injection': {
    severity: 'critical',
    title: { en: 'Outside text reaches a shell command', es: 'Texto de afuera llega a un comando del servidor' },
    why: {
      en: 'Whoever sends data to the entry point can run commands on your n8n server.',
      es: 'Quien le mande datos a la entrada puede ejecutar comandos en tu servidor de n8n.',
    },
    fix: {
      en: 'Never build commands from input. Use a fixed command and only pass values that match an allowlist.',
      es: 'Nunca armes comandos con lo que llega. Usa un comando fijo y pasa solo valores que estén en una lista permitida.',
    },
  },
  'sql-injection': {
    severity: 'high',
    title: { en: 'Outside text is pasted into a SQL query', es: 'Texto de afuera se pega dentro de una consulta SQL' },
    why: {
      en: 'A crafted value can read, change or delete other rows and tables.',
      es: 'Un valor armado a propósito puede leer, cambiar o borrar otras filas y tablas.',
    },
    fix: {
      en: 'Use query parameters ($1, $2... with the node option "Query Parameters") instead of {{ }} inside the query text.',
      es: 'Usa parámetros ($1, $2... con la opción "Query Parameters" del nodo) en vez de {{ }} dentro del texto de la consulta.',
    },
  },
  'ssrf': {
    severity: 'high',
    title: { en: 'The caller chooses where your server connects', es: 'El que llama decide a dónde se conecta tu servidor' },
    why: {
      en: 'An attacker can aim the request at internal services (databases, cloud metadata, admin panels) or send your data anywhere.',
      es: 'Un atacante puede apuntar la petición a servicios internos (bases de datos, metadatos de la nube, paneles) o mandar tus datos a cualquier parte.',
    },
    fix: {
      en: 'Keep the host fixed in the URL and only put validated values in the path or query, or check the host against an allowlist first.',
      es: 'Deja el dominio fijo en la URL y pon solo valores validados en la ruta o la consulta, o compara el dominio con una lista permitida antes.',
    },
  },
  'code-eval': {
    severity: 'high',
    title: { en: 'Outside data reaches dynamic code execution', es: 'Datos de afuera llegan a código que se ejecuta en caliente' },
    why: {
      en: 'eval, new Function, child_process and friends can turn input into code running on your server.',
      es: 'eval, new Function, child_process y parecidos pueden convertir lo que llega en código corriendo en tu servidor.',
    },
    fix: {
      en: 'Remove dynamic execution. Parse data with JSON.parse and handle each expected case explicitly.',
      es: 'Quita la ejecución dinámica. Lee los datos con JSON.parse y maneja cada caso esperado de forma explícita.',
    },
  },
  'ai-agent-untrusted-tools': {
    severity: 'high',
    title: { en: 'AI agent steered by outsiders can take actions', es: 'Un agente de IA que manejan desconocidos puede hacer acciones' },
    why: {
      en: 'Anyone who writes to the entry point can tell the model to use these tools (prompt injection). A model cannot reliably tell instructions from data.',
      es: 'Cualquiera que le escriba a la entrada puede pedirle al modelo que use estas herramientas (inyección de instrucciones). Un modelo no distingue con seguridad una orden de un dato.',
    },
    fix: {
      en: 'Let code decide sensitive actions: fixed parameters instead of $fromAI, an IF or a human approval before sending, paying or deleting, and only the tools this conversation needs.',
      es: 'Que lo sensible lo decida el código: parámetros fijos en vez de $fromAI, un IF o una aprobación humana antes de enviar, cobrar o borrar, y solo las herramientas que esta conversación necesita.',
    },
  },
  'ai-agent-untrusted-data': {
    severity: 'medium',
    title: { en: 'AI agent steered by outsiders can read private data', es: 'Un agente de IA que manejan desconocidos puede leer datos privados' },
    why: {
      en: 'A crafted message can make the model reveal what these tools return, such as other customers\' records.',
      es: 'Un mensaje armado puede hacer que el modelo revele lo que devuelven estas herramientas, como los datos de otros clientes.',
    },
    fix: {
      en: 'Limit in code what each tool can return (for example only the caller\'s own rows) instead of trusting the prompt.',
      es: 'Limita en código lo que cada herramienta puede devolver (por ejemplo solo las filas del mismo cliente) en vez de confiar en el prompt.',
    },
  },
  'hardcoded-secret': {
    severity: 'critical',
    title: { en: 'Secret written inside the workflow', es: 'Llave escrita dentro del flujo' },
    why: {
      en: 'Anyone with the export, a backup, a screenshot or the git history gets the key.',
      es: 'Cualquiera con la exportación, un respaldo, una captura o el historial de git se queda con la llave.',
    },
    fix: {
      en: 'Move it to an n8n credential (or an environment variable) and rotate it: assume it already leaked.',
      es: 'Pásala a una credencial de n8n (o a una variable de entorno) y cámbiala: da por hecho que ya se filtró.',
    },
  },
  'secret-in-parameter': {
    severity: 'high',
    title: { en: 'Sensitive field holds a literal value', es: 'Campo sensible con el valor escrito a mano' },
    why: {
      en: 'Tokens and passwords typed into node fields travel with every export and copy of the workflow.',
      es: 'Los tokens y contraseñas escritos en los campos del nodo viajan con cada exportación y copia del flujo.',
    },
    fix: {
      en: 'Use an n8n credential (Header Auth, Basic Auth, the service credential) and rotate the value.',
      es: 'Usa una credencial de n8n (Header Auth, Basic Auth o la del servicio) y cambia el valor.',
    },
  },
  'tls-verification-off': {
    severity: 'medium',
    title: { en: 'TLS certificate check is turned off', es: 'La verificación del certificado TLS está apagada' },
    why: {
      en: 'Anyone on the network path can impersonate the server and read or change the traffic, credentials included.',
      es: 'Cualquiera en el camino de la red puede hacerse pasar por el servidor y leer o cambiar el tráfico, credenciales incluidas.',
    },
    fix: {
      en: 'Turn off "Ignore SSL Issues". Fix the certificate or trust your internal CA instead.',
      es: 'Apaga "Ignore SSL Issues". Arregla el certificado o confía en tu CA interna.',
    },
  },
  'pinned-data': {
    severity: 'low',
    title: { en: 'Pinned data travels with the workflow', es: 'Datos fijados viajan con el flujo' },
    why: {
      en: 'Pinned test data often holds real customer data or tokens, and it ends up in exports and git.',
      es: 'Los datos fijados de prueba suelen tener datos reales de clientes o tokens, y terminan en exportaciones y en git.',
    },
    fix: {
      en: 'Unpin the data before exporting or committing, or replace it with fake data.',
      es: 'Quita los datos fijados antes de exportar o subir a git, o cámbialos por datos falsos.',
    },
  },
};

const COMMAND_NODES = new Set(['executeCommand', 'ssh']);
const SQL_NODES = /^(?:postgres|mySql|microsoftSql|oracleDatabase|snowflake|crateDb|questDb|timescaleDb)(?:Tool)?$/;
const HTTP_NODES = new Set(['httpRequest', 'httpRequestTool', 'toolHttpRequest']);
const CODE_NODES = new Set(['code', 'function', 'functionItem', 'toolCode', 'codeTool']);
const AGENT_NODES = new Set(['agent', 'agentTool', 'openAiAssistant']);
const HARMLESS_TOOLS = new Set(['toolCalculator', 'toolThink', 'toolWikipedia', 'toolWolframAlpha', 'toolSerpApi', 'toolSearXng']);
const ACTING_TOOLS = new Set(['toolCode', 'codeTool', 'toolHttpRequest', 'httpRequestTool', 'toolWorkflow', 'mcpClientTool',
  'agentTool', 'executeCommandTool']);
const READ_OPS = /^(?:get|getAll|getMany|search|read|list|lookup|find|select|retrieve|download)$/i;
const DANGEROUS_CODE = [
  ['eval()', /\beval\s*\(/], ['new Function()', /\bnew\s+Function\s*\(/], ['child_process', /child_process/],
  ['execSync', /\bexecSync\b/], ['spawn()', /\bspawn(?:Sync)?\s*\(/], ['vm', /\bvm\.(?:run\w*|compile\w*|Script)\b/],
  ['subprocess', /\bsubprocess\b/], ['os.system()', /\bos\.system\s*\(/], ['exec()', /(?<![.\w])exec\s*\(/],
];
const VERIFIER_NODES = new Set(['if', 'switch', 'filter', 'code', 'function', 'functionItem']);
const VERIFY = /signature|hmac|timingSafeEqual|verify_token|secret[_-]?token|x-api-key|authorization|\bheaders?\b[\s\S]{0,120}?(?:token|key|secret|auth|clave|firma)/i;

function ignored(node, rule) {
  const m = /sentinel-ignore(?:\s*:\s*([\w\s,-]+))?/i.exec(String((node && node.notes) || ''));
  if (!m) return false;
  return !m[1] || m[1].split(/[\s,]+/).includes(rule);
}

// A check in the first three nodes after a webhook (IF / Code comparing a header, a signature, a token...).
function verifiedDownstream(g, start) {
  let frontier = [start];
  const seen = new Set(frontier);
  for (let hop = 0; hop < 3; hop++) {
    frontier = frontier.flatMap(n => g.next.get(n) || []).filter(n => !seen.has(n) && seen.add(n));
    for (const name of frontier) {
      const n = g.byName.get(name);
      if (!n.disabled && VERIFIER_NODES.has(G.shortType(n)) && VERIFY.test(JSON.stringify(n.parameters || {}))) return true;
    }
  }
  return false;
}

const isRandomPath = p => typeof p === 'string' && p.length >= 32 && /\d/.test(p) && /[a-z]/i.test(p) && /^[\w-]+$/.test(p);

// How exposed is a source?
//   'open'     anyone can call it        'random'   only a long random URL protects it
//   'closed'   authenticated or verified 'platform' a provider's trigger (WhatsApp, Telegram, email...): the caller is
//              the platform, but the content still comes from its users
function entryStatus(g, node) {
  if (!node || !G.isSource(node)) return null;
  const t = G.shortType(node);
  const p = node.parameters || {};
  const noAuth = !p.authentication || p.authentication === 'none';
  if (t === 'webhook' || t === 'mcpTrigger') {
    const ipList = p.options && typeof p.options.ipWhitelist === 'string' && p.options.ipWhitelist.trim();
    if (!noAuth || ipList || (t === 'webhook' && verifiedDownstream(g, node.name))) return 'closed';
    return isRandomPath(webhookPath(node)) ? 'random' : 'open';
  }
  if (t === 'formTrigger' || t === 'chatTrigger') return noAuth ? 'open' : 'closed';
  return 'platform';
}
const webhookPath = node => {
  const p = (node.parameters || {}).path;
  return typeof p === 'string' && p ? p : String(node.webhookId || '');
};

// Host part chosen by tainted data (or by the model, for AI tools)?
function dynamicHost(url, via, aiTool, g) {
  if (typeof url !== 'string') return false;
  const text = url.startsWith('=') ? url.slice(1) : url;
  const scheme = /^\s*https?:\/\/[^\/?#]*/i.exec(text);
  if (aiTool && /\{[\w-]+\}/.test(scheme ? scheme[0] : text) && !url.startsWith('=')) return true;
  return G.expressions(url).some(e => G.expressionTainted(e.body, via, g)
    && (!scheme || e.index < scheme[0].length)
    // {{ 'https://api.example.com/' + $json.id }} keeps the host fixed inside the string literal.
    && !/^\s*(['"`])https?:\/\/[^\/'"`?#\s{}]+\//.test(e.body));
}

function toolKind(tool) {
  const t = G.shortType(tool);
  const op = (tool.parameters || {}).operation;
  if (HARMLESS_TOOLS.has(t)) return 'harmless';
  if (/^vectorStore/.test(t) || t === 'toolVectorStore') return 'read';
  if (ACTING_TOOLS.has(t)) return 'act';
  if (/Tool$/.test(t) && typeof op === 'string' && READ_OPS.test(op)) return 'read';
  return 'act';
}
const describeTool = tool => {
  const op = (tool.parameters || {}).operation;
  return `"${tool.name}" (${G.shortType(tool)}${typeof op === 'string' ? ': ' + op : ''})`;
};

function nodeSecrets(node) {
  const out = [];
  const seen = new Set();
  const push = (s, rule, where) => {
    const key = rule + s.type + s.preview + where;
    if (!seen.has(key)) { seen.add(key); out.push({ ...s, rule, where }); }
  };
  G.walkStrings(node.parameters || {}, (str, keyPath) => {
    const known = S.knownSecrets(str);
    for (const s of known) push(s, 'hardcoded-secret', keyPath.join('.'));
    if (!known.length) for (const s of S.assignedSecrets(str)) push(s, 'secret-in-parameter', keyPath.join('.'));
  });
  G.walkObjects(node.parameters || {}, o => {
    if (Array.isArray(o)) return;
    const pairs = Object.entries(o).filter(([k]) => k !== 'name' && k !== 'value');
    if (typeof o.name === 'string' && 'value' in o) pairs.push([o.name, o.value]);
    for (const [k, v] of pairs) {
      const s = S.sensitiveField(k, v);
      if (s && !S.knownSecrets(v).length) push(s, 'secret-in-parameter', k);
    }
  });
  return out;
}

function scan(items) {
  const state = G.analyse(items);
  const findings = [];
  for (const [it, { g, via, origins }] of state) {
    const wf = it.wf;
    const add = (rule, node, msg, extra = {}) => {
      if (node && ignored(node, rule)) return;
      findings.push({
        rule, severity: extra.severity || RULES[rule].severity,
        workflow: String(wf.name ?? '(unnamed)'), workflowId: wf.id ?? null, active: wf.active === true,
        file: it.file, line: it.lineOf(node ? node.name : wf.name), node: node ? node.name : null,
        path: extra.path || null, msg,
      });
    };
    const reach = name => {
      const path = G.pathTo(via, name);
      const origin = origins.get(path[0]);
      return {
        path,
        en: `"${path[0]}"` + (origin ? ` (called from ${origin})` : ''),
        es: `«${path[0]}»` + (origin ? ` (llamado desde ${origin})` : ''),
      };
    };

    for (const node of g.byName.values()) {
      const t = G.shortType(node);
      const p = node.parameters || {};

      // Secrets leak even from disabled nodes: they are still in every export.
      for (const s of nodeSecrets(node)) {
        add(s.rule, node, {
          en: `${s.type} in "${s.where}" (starts with ${s.preview}).`,
          es: `${s.type} en «${s.where}» (empieza por ${s.preview}).`,
        });
      }
      if (node.disabled) continue;

      let tlsOff = false;
      G.walkObjects(p, o => { if (o.allowUnauthorizedCerts === true || o.ignoreSSLIssues === true || o.ignoreSslIssues === true) tlsOff = true; });
      if (tlsOff) add('tls-verification-off', node, { en: '"Ignore SSL Issues" is on.', es: '"Ignore SSL Issues" está encendido.' });

      if (t === 'webhook' || t === 'mcpTrigger') {
        const status = entryStatus(g, node);
        if (status === 'open' || status === 'random') {
          const path = webhookPath(node);
          const random = status === 'random';
          if (t === 'mcpTrigger') {
            const n = (g.tools.get(node.name) || []).length;
            add('unauthenticated-entry', node, {
              en: `MCP Server Trigger with no authentication: anyone with its URL can call its ${n} tool(s).`,
              es: `MCP Server Trigger sin autenticación: cualquiera con su URL puede usar sus ${n} herramienta(s).`,
            }, { severity: random ? 'medium' : 'high' });
          } else if (random) {
            // The random path IS the only secret here, so it is never printed.
            add('unauthenticated-entry', node, {
              en: 'Webhook with no authentication; only its long random URL protects it, and URLs leak (logs, front-end code, screenshots).',
              es: 'Webhook sin autenticación; solo lo protege su URL larga al azar, y las URL se filtran (registros, código de la página, capturas).',
            }, { severity: 'low' });
          } else {
            add('unauthenticated-entry', node, {
              en: `Webhook "/${path}" has no authentication and nothing checks who is calling.`,
              es: `El webhook «/${path}» no tiene autenticación y nada comprueba quién llama.`,
            });
          }
        }
      }

      if (!via.has(node.name)) continue;

      if (COMMAND_NODES.has(t) && G.taintedExpression(p.command, via, g)) {
        const r = reach(node.name);
        add('command-injection', node, {
          en: `The command is built with data that comes from ${r.en}.`,
          es: `El comando se arma con datos que vienen de ${r.es}.`,
        }, { path: r.path });
      }
      if (SQL_NODES.test(t) && G.taintedExpression(p.query, via, g)) {
        const r = reach(node.name);
        add('sql-injection', node, {
          en: `The query text contains {{ }} with data that comes from ${r.en}.`,
          es: `El texto de la consulta tiene {{ }} con datos que vienen de ${r.es}.`,
        }, { path: r.path });
      }
      if (HTTP_NODES.has(t) && dynamicHost(p.url, via, t !== 'httpRequest', g)) {
        const r = reach(node.name);
        // Full severity only when anyone can reach the entry; otherwise an attack needs the caller to pass a hostile URL.
        const open = !origins.has(r.path[0]) && entryStatus(g, g.byName.get(r.path[0])) === 'open';
        add('ssrf', node, open ? {
          en: `The URL host is decided by data that comes from ${r.en}, which anyone can call.`,
          es: `El dominio de la URL lo deciden datos que vienen de ${r.es}, que cualquiera puede llamar.`,
        } : {
          en: `The URL host is decided by data that comes from ${r.en}. That entry is not open to anyone: check that no field written by a user can become this URL.`,
          es: `El dominio de la URL lo deciden datos que vienen de ${r.es}. Esa entrada no está abierta a cualquiera: revisa que ningún campo escrito por un usuario pueda volverse esta URL.`,
        }, { path: r.path, severity: open ? 'high' : 'medium' });
      }
      if (CODE_NODES.has(t)) {
        const code = [p.jsCode, p.pythonCode, p.functionCode, p.code].filter(c => typeof c === 'string').join('\n');
        const hit = DANGEROUS_CODE.find(([, re]) => re.test(code));
        if (hit) {
          const r = reach(node.name);
          add('code-eval', node, {
            en: `Uses ${hit[0]} on a path that starts at ${r.en}.`,
            es: `Usa ${hit[0]} en un camino que empieza en ${r.es}.`,
          }, { path: r.path });
        }
      }
      if (AGENT_NODES.has(t)) {
        const tools = (g.tools.get(node.name) || []).map(n => g.byName.get(n)).filter(x => x && !x.disabled);
        const acts = tools.filter(x => toolKind(x) === 'act');
        const reads = tools.filter(x => toolKind(x) === 'read');
        const r = reach(node.name);
        if (acts.length) {
          const list = acts.map(describeTool).join(', ');
          add('ai-agent-untrusted-tools', node, {
            en: `Takes its input from ${r.en} and can use: ${list}.`,
            es: `Recibe lo que llega por ${r.es} y puede usar: ${list}.`,
          }, { path: r.path });
        } else if (reads.length) {
          const list = reads.map(describeTool).join(', ');
          add('ai-agent-untrusted-data', node, {
            en: `Takes its input from ${r.en} and can read from: ${list}.`,
            es: `Recibe lo que llega por ${r.es} y puede leer de: ${list}.`,
          }, { path: r.path });
        }
      }
    }

    // Workflow-level data that travels with every export.
    for (const [label, data] of [['pinData', wf.pinData], ['staticData', wf.staticData]]) {
      const seen = new Set();
      G.walkStrings(data, str => {
        for (const s of S.knownSecrets(str)) {
          if (seen.has(s.type + s.preview)) continue;
          seen.add(s.type + s.preview);
          add('hardcoded-secret', null, { en: `${s.type} stored in ${label} (starts with ${s.preview}).`, es: `${s.type} guardada en ${label} (empieza por ${s.preview}).` });
        }
      });
    }
    const pinned = Object.entries(wf.pinData || {}).filter(([, v]) => (Array.isArray(v) ? v.length : v)).map(([k]) => k);
    if (pinned.length) {
      const list = pinned.map(n => `"${n}"`).join(', ');
      add('pinned-data', null, { en: `Pinned data on ${list}.`, es: `Datos fijados en ${list}.` });
    }
  }
  return findings;
}

module.exports = { RULES, scan };
