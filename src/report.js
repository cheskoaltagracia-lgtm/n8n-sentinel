'use strict';
const { RULES } = require('./rules');

const ORDER = ['critical', 'high', 'medium', 'low'];
const rank = s => ORDER.indexOf(s);

const WORDS = {
  en: { critical: 'CRITICAL', high: 'HIGH', medium: 'MEDIUM', low: 'LOW', active: 'active', inactive: 'inactive',
    path: 'Path', fix: 'Fix', why: 'Why', node: 'node', workflow: 'workflow', clean: 'No findings.',
    summary: (n, w) => `${n} finding(s) in ${w} workflow(s)`, scanned: (w, s) => `Scanned ${w} workflow(s), ${s} untrusted entry point(s).` },
  es: { critical: 'CRÍTICO', high: 'ALTO', medium: 'MEDIO', low: 'BAJO', active: 'activo', inactive: 'apagado',
    path: 'Camino', fix: 'Arreglo', why: 'Por qué', node: 'nodo', workflow: 'flujo', clean: 'Sin hallazgos.',
    summary: (n, w) => `${n} hallazgo(s) en ${w} flujo(s)`, scanned: (w, s) => `Revisados ${w} flujo(s), ${s} entrada(s) de afuera.` },
};

// Names come from the scanned files. Strip control characters so a hostile workflow cannot drive the terminal.
const clean = s => String(s).replace(/[\u0000-\u001f\u007f-\u009f‪-‮⁦-⁩]/g, '?');

function counts(findings) {
  const c = Object.fromEntries(ORDER.map(s => [s, 0]));
  for (const f of findings) c[f.severity]++;
  return c;
}

function sortFindings(findings) {
  return [...findings].sort((a, b) => String(a.file).localeCompare(String(b.file)) || a.workflow.localeCompare(b.workflow)
    || rank(a.severity) - rank(b.severity) || a.rule.localeCompare(b.rule));
}

function text(findings, meta, { lang = 'en', verbose = false, color = false } = {}) {
  const w = WORDS[lang] || WORDS.en;
  const paint = (code, s) => (color ? `\u001b[${code}m${s}\u001b[0m` : s);
  const sevColor = { critical: '1;31', high: '31', medium: '33', low: '36' };
  const out = [paint('1', `n8n-sentinel ${meta.version}`) + ' · ' + w.scanned(meta.workflows, meta.sources), ''];
  let current = null;
  for (const f of sortFindings(findings)) {
    const key = f.file + '\u0000' + f.workflow;
    if (key !== current) {
      current = key;
      out.push(paint('1', clean(f.workflow)) + `  [${f.active ? w.active : w.inactive}]  ` + paint('2', clean(f.file)));
    }
    const label = paint(sevColor[f.severity], w[f.severity].padEnd(8));
    const rule = RULES[f.rule];
    out.push(`  ${label} ${f.rule}${f.node ? '  ' + clean(`"${f.node}"`) : ''}  ` + paint('2', `:${f.line}`));
    out.push(`           ${clean(rule.title[lang] || rule.title.en)}. ${clean(f.msg[lang] || f.msg.en)}`);
    if (f.path && f.path.length > 1) out.push(`           ${w.path}: ${clean(f.path.join(' → '))}`);
    if (verbose) out.push(`           ${w.why}: ${rule.why[lang] || rule.why.en}`);
    out.push(`           ${w.fix}: ${rule.fix[lang] || rule.fix.en}`, '');
  }
  const c = counts(findings);
  const files = new Set(findings.map(f => f.file + '\u0000' + f.workflow)).size;
  out.push(findings.length
    ? `${w.summary(findings.length, files)}: ` + ORDER.map(s => `${c[s]} ${w[s].toLowerCase()}`).join(' · ')
    : w.clean);
  return out.join('\n') + '\n';
}

function json(findings, meta) {
  return JSON.stringify({ tool: 'n8n-sentinel', version: meta.version, workflows: meta.workflows, sources: meta.sources,
    summary: counts(findings), findings: sortFindings(findings) }, null, 2) + '\n';
}

// SARIF 2.1.0, ready for GitHub code scanning (github/codeql-action/upload-sarif).
function sarif(findings, meta) {
  const level = s => (s === 'critical' || s === 'high' ? 'error' : s === 'medium' ? 'warning' : 'note');
  const score = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0' };
  const uri = f => String(f.file).replace(/\\/g, '/').replace(/^\.\//, '');
  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: {
        name: 'n8n-sentinel', version: meta.version, informationUri: meta.homepage,
        rules: Object.entries(RULES).map(([id, r]) => ({
          id, name: id, shortDescription: { text: r.title.en }, fullDescription: { text: r.why.en },
          help: { text: r.fix.en }, defaultConfiguration: { level: level(r.severity) },
          properties: { 'security-severity': score[r.severity], tags: ['security', 'n8n'] },
        })),
      } },
      results: sortFindings(findings).map(f => ({
        ruleId: f.rule, level: level(f.severity),
        message: { text: `${f.node ? `[${f.node}] ` : ''}${f.msg.en}${f.path && f.path.length > 1 ? ' Path: ' + f.path.join(' -> ') : ''}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: uri(f) }, region: { startLine: f.line || 1 } } }],
        properties: { workflow: f.workflow, active: f.active, severity: f.severity },
      })),
    }],
  }, null, 2) + '\n';
}

module.exports = { ORDER, rank, text, json, sarif, counts };
