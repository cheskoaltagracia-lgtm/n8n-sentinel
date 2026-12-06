#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { fromPaths, fromApi, UsageError } = require('../src/load');
const { scan, RULES } = require('../src/rules');
const { analyse, isSource } = require('../src/graph');
const report = require('../src/report');
const pkg = require('../package.json');

const HELP = {
  en: `n8n-sentinel ${pkg.version} — follows untrusted input through n8n workflows

Usage:
  n8n-sentinel <file.json|folder> [...]     exported workflows (single, array or API page)
  n8n-sentinel -                            read one export from stdin
  n8n-sentinel --url https://n8n.example    read every workflow from a live instance
                                            (API key in the N8N_API_KEY environment variable)
Options:
  --format text|json|sarif   output format (default: text)
  --lang en|es               language of the text report (default: from your system)
  --fail-on <severity>       exit 1 at or above: critical | high | medium | low | none (default: high)
  --min-severity <severity>  hide findings below this severity (default: low)
  --ignore <ids>             comma-separated rule ids to skip
  --verbose                  explain why each finding matters
  --rules                    list the rules and exit
  --version, --help

Exit codes: 0 clean, 1 findings at or above --fail-on, 2 usage or input error.
Silence one node: write "sentinel-ignore: <rule-id>" in the node's Notes, with your reason.
`,
  es: `n8n-sentinel ${pkg.version} — sigue lo que llega de afuera a través de los flujos de n8n

Uso:
  n8n-sentinel <archivo.json|carpeta> [...]  flujos exportados (uno, una lista o una página de la API)
  n8n-sentinel -                             lee una exportación desde la entrada estándar
  n8n-sentinel --url https://n8n.ejemplo     lee todos los flujos de una instancia en vivo
                                             (llave de la API en la variable de entorno N8N_API_KEY)
Opciones:
  --format text|json|sarif   formato de salida (por defecto: text)
  --lang en|es               idioma del reporte de texto (por defecto: el de tu sistema)
  --fail-on <gravedad>       sale con 1 desde esta gravedad: critical | high | medium | low | none (por defecto: high)
  --min-severity <gravedad>  oculta lo que esté por debajo (por defecto: low)
  --ignore <ids>             reglas a saltar, separadas por comas
  --verbose                  explica por qué importa cada hallazgo
  --rules                    lista las reglas y sale
  --version, --help

Códigos de salida: 0 limpio, 1 hallazgos desde --fail-on, 2 error de uso o de entrada.
Silenciar un nodo: escribe "sentinel-ignore: <id-de-regla>" en las Notas del nodo, con tu razón.
`,
};

function systemLang() {
  const env = process.env.LC_ALL || process.env.LC_MESSAGES || process.env.LANG || process.env.LANGUAGE || '';
  const locale = env || Intl.DateTimeFormat().resolvedOptions().locale || '';
  return /^es/i.test(locale) ? 'es' : 'en';
}

function parseArgs(argv) {
  const o = { inputs: [], format: 'text', lang: null, failOn: 'high', minSeverity: 'low', ignore: [], verbose: false };
  const value = (i, flag) => {
    if (i + 1 >= argv.length) throw new UsageError(`${flag} needs a value`);
    return argv[i + 1];
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--format') o.format = value(i++, a);
    else if (a === '--lang') o.lang = value(i++, a);
    else if (a === '--fail-on') o.failOn = value(i++, a);
    else if (a === '--min-severity') o.minSeverity = value(i++, a);
    else if (a === '--ignore') o.ignore = value(i++, a).split(',').map(s => s.trim()).filter(Boolean);
    else if (a === '--url') o.url = value(i++, a);
    else if (a === '--verbose' || a === '-v') o.verbose = true;
    else if (a === '--rules') o.rules = true;
    else if (a === '--version') o.version = true;
    else if (a === '--help' || a === '-h') o.help = true;
    else if (a.startsWith('--')) throw new UsageError(`Unknown option ${a}`);
    else o.inputs.push(a);
  }
  if (!['text', 'json', 'sarif'].includes(o.format)) throw new UsageError(`--format must be text, json or sarif`);
  if (o.lang && !['en', 'es'].includes(o.lang)) throw new UsageError(`--lang must be en or es`);
  if (o.failOn !== 'none' && !report.ORDER.includes(o.failOn)) throw new UsageError(`--fail-on must be one of ${report.ORDER.join(', ')}, none`);
  if (!report.ORDER.includes(o.minSeverity)) throw new UsageError(`--min-severity must be one of ${report.ORDER.join(', ')}`);
  const unknown = o.ignore.filter(id => !RULES[id]);
  if (unknown.length) throw new UsageError(`Unknown rule id(s) in --ignore: ${unknown.join(', ')}`);
  return o;
}

async function main(argv) {
  const o = parseArgs(argv);
  const lang = o.lang || systemLang();
  if (o.version) return process.stdout.write(pkg.version + '\n'), 0;
  if (o.help) return process.stdout.write(HELP[lang]), 0;
  if (o.rules) {
    for (const [id, r] of Object.entries(RULES)) process.stdout.write(`${id.padEnd(26)} ${r.severity.padEnd(9)} ${r.title[lang]}\n`);
    return 0;
  }
  if (!o.inputs.length && !o.url) throw new UsageError('Nothing to scan. Run n8n-sentinel --help');

  const items = [];
  if (o.inputs.length) {
    const { items: found, errors } = fromPaths(o.inputs, () => fs.readFileSync(0, 'utf8'));
    for (const e of errors) process.stderr.write(`n8n-sentinel: ${e}\n`);
    if (errors.length) return 2;
    items.push(...found);
  }
  if (o.url) items.push(...await fromApi(o.url, process.env.N8N_API_KEY));
  if (!items.length) throw new UsageError('No n8n workflows found in the given paths.');

  // File paths are shown relative to where the command runs.
  for (const it of items) if (path.isAbsolute(it.file)) it.file = path.relative(process.cwd(), it.file) || it.file;

  const findings = scan(items).filter(f => !o.ignore.includes(f.rule) && report.rank(f.severity) <= report.rank(o.minSeverity));
  const sources = [...analyse(items).values()].reduce((n, st) => n + [...st.g.byName.values()].filter(isSource).length, 0);
  const meta = { version: pkg.version, homepage: pkg.homepage, workflows: items.length, sources };
  const color = o.format === 'text' && process.stdout.isTTY && !process.env.NO_COLOR;
  const out = o.format === 'json' ? report.json(findings, meta)
    : o.format === 'sarif' ? report.sarif(findings, meta)
    : report.text(findings, meta, { lang, verbose: o.verbose, color });
  process.stdout.write(out);
  if (o.failOn === 'none') return 0;
  return findings.some(f => report.rank(f.severity) <= report.rank(o.failOn)) ? 1 : 0;
}

main(process.argv.slice(2)).then(
  code => { process.exitCode = code; },
  err => {
    process.stderr.write(`n8n-sentinel: ${err.message}\n`);
    process.exitCode = 2;
  },
);
