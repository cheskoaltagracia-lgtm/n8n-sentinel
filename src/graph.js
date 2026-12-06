'use strict';
// The heart of n8n-sentinel: follow untrusted data through a workflow.
// A "source" is a trigger that receives content written by people outside your team (a webhook, a public form or
// chat, a WhatsApp/Telegram/email message...). Everything reachable from a source through the workflow's
// connections, plus the tools of any AI agent it reaches, is considered tainted.

const shortType = node => String(node.type || '').split('.').pop();

// Triggers that never carry outsider content.
const TRUSTED_TRIGGERS = new Set(['manualTrigger', 'scheduleTrigger', 'cron', 'interval', 'errorTrigger', 'n8nTrigger',
  'workflowTrigger', 'localFileTrigger', 'evaluationTrigger', 'start', 'executeWorkflowTrigger']);
// Entry points that do not end in "Trigger" but receive outsider content.
const OTHER_SOURCES = new Set(['webhook', 'emailReadImap', 'mcpTrigger', 'formTrigger', 'chatTrigger']);

function isSource(node) {
  if (node.disabled) return false;
  const t = shortType(node);
  if (t === 'chatTrigger') return (node.parameters || {}).public === true; // non-public chat only runs inside the editor
  if (OTHER_SOURCES.has(t)) return true;
  return /Trigger$/.test(t) && !TRUSTED_TRIGGERS.has(t);
}

function buildGraph(wf) {
  const byName = new Map();
  for (const n of wf.nodes || []) if (n && typeof n.name === 'string') byName.set(n.name, n);
  const next = new Map();   // node -> nodes it sends data to (main connections)
  const tools = new Map();  // agent or MCP trigger -> tool nodes plugged into it (ai_tool connections)
  const push = (map, k, v) => { if (!map.has(k)) map.set(k, []); if (!map.get(k).includes(v)) map.get(k).push(v); };
  for (const [from, outputs] of Object.entries(wf.connections || {})) {
    if (!byName.has(from) || !outputs || typeof outputs !== 'object') continue;
    for (const [kind, branches] of Object.entries(outputs)) {
      if (!Array.isArray(branches)) continue;
      for (const link of branches.flat()) {
        if (!link || !byName.has(link.node)) continue;
        if (kind === 'main') push(next, from, link.node);
        else if (kind === 'ai_tool') push(tools, link.node, from);
      }
    }
  }
  return { byName, next, tools };
}

// Breadth-first walk from every source. Returns Map(nodeName -> previous node on the shortest path, null at a source).
function taint(g, extraSources = []) {
  const via = new Map();
  const queue = [];
  for (const n of g.byName.values()) {
    if (isSource(n) || extraSources.includes(n.name)) { via.set(n.name, null); queue.push(n.name); }
  }
  while (queue.length) {
    const cur = queue.shift();
    // Disabled nodes still pass their input through in n8n, so the walk continues across them.
    for (const n of [...(g.next.get(cur) || []), ...(g.tools.get(cur) || [])]) {
      if (!via.has(n)) { via.set(n, cur); queue.push(n); }
    }
  }
  return via;
}

function pathTo(via, name) {
  const p = [];
  for (let n = name, guard = 0; n != null && guard < 1000; n = via.get(n), guard++) p.unshift(n);
  return p;
}

// --- Expressions -------------------------------------------------------------------------------------------------
// n8n only evaluates a parameter when its value starts with "=". Returns the {{ ... }} bodies with their positions.
function expressions(value) {
  if (typeof value !== 'string' || !value.startsWith('=')) return [];
  const out = [];
  for (const m of value.slice(1).matchAll(/\{\{([\s\S]*?)\}\}/g)) out.push({ body: m[1], index: m.index });
  return out;
}

const CURRENT_ITEM = /\$(?:json|input|binary|fromAI|fromai|item|items|prevNode)\b/;
const NODE_REF = /\$\(\s*(['"`])((?:\\.|(?!\1).)*?)\1\s*\)|\$node\[\s*(['"`])((?:\\.|(?!\3).)*?)\3\s*\]/g;
// After $('Node'): optional .first() / .item / [0], then .json.field or .json['field'].
const FIELD_AFTER_REF = /^\s*(?:\.\s*(?:first|last|all)\s*\(\s*\d*\s*\)|\.\s*item|\.\s*itemMatching\s*\([^)]*\)|\[\s*\d+\s*\])?\s*\.\s*json\s*(?:\.\s*([A-Za-z_$][\w$]*)|\[\s*['"]([^'"]+)['"]\s*\])/;

// Is `field` of this node's output a constant? Covers the common "Config" node: a Set node with literal values, a Code
// node that returns `field: SOME_CONSTANT` (an UPPER_CASE const declared with a literal), or any node whose Notes say
// "sentinel-trusted".
function constantField(node, field) {
  if (!node) return false;
  if (/sentinel-trusted/i.test(String(node.notes || ''))) return true;
  if (!field) return false;
  const t = shortType(node);
  const p = node.parameters || {};
  if (t === 'set') {
    const list = [];
    if (p.assignments && Array.isArray(p.assignments.assignments)) list.push(...p.assignments.assignments);
    if (p.values && typeof p.values === 'object') for (const v of Object.values(p.values)) if (Array.isArray(v)) list.push(...v);
    const mine = list.filter(a => a && typeof a.name === 'string' && (a.name === field || a.name.startsWith(field + '.')));
    return mine.length > 0 && mine.every(a => !(typeof a.value === 'string' && a.value.startsWith('=')));
  }
  if (t === 'code' || t === 'function') {
    const code = String(p.jsCode || p.functionCode || '');
    const esc = field.replace(/[$]/g, '\\$');
    const m = new RegExp(`(?:^|[{,\\s])${esc}\\s*:\\s*([A-Z][A-Z0-9_]*)\\b`).exec(code);
    return !!m && new RegExp(`\\bconst\\s+${m[1]}\\s*=\\s*[{\\['"\`\\d]`).test(code);
  }
  return false;
}

// Does this expression read data that came from a source? Inside a tainted node, the current item ($json, $input,
// $fromAI...) is tainted; a named reference such as $('Extract') is tainted only if that node is, and only if the field
// it reads is not a constant of that node.
function expressionTainted(body, via, g) {
  if (CURRENT_ITEM.test(body.replace(NODE_REF, ' '))) return true;
  for (const m of body.matchAll(NODE_REF)) {
    const name = m[2] ?? m[4];
    if (!via.has(name)) continue;
    const f = FIELD_AFTER_REF.exec(body.slice(m.index + m[0].length));
    if (g && constantField(g.byName.get(name), f && (f[1] || f[2]))) continue;
    return true;
  }
  return false;
}

const taintedExpression = (value, via, g) => expressions(value).find(e => expressionTainted(e.body, via, g)) || null;

// Visits every string inside node parameters with its key path. Depth-limited against hostile files.
function walkStrings(value, visit, keyPath = [], depth = 0) {
  if (depth > 60 || value == null) return;
  if (typeof value === 'string') return visit(value, keyPath);
  if (typeof value !== 'object') return;
  for (const [k, v] of Object.entries(value)) walkStrings(v, visit, keyPath.concat(k), depth + 1);
}

function walkObjects(value, visit, depth = 0) {
  if (depth > 60 || value == null || typeof value !== 'object') return;
  visit(value);
  for (const v of Object.values(value)) walkObjects(v, visit, depth + 1);
}

// Ids of workflows called by a node (Execute Workflow / Call n8n Workflow Tool).
function calledWorkflowId(node) {
  const t = shortType(node);
  if (t !== 'executeWorkflow' && t !== 'toolWorkflow') return null;
  const p = node.parameters || {};
  if (p.source && p.source !== 'database') return null;
  const id = p.workflowId;
  if (typeof id === 'string') return id.replace(/^=/, '');
  if (id && typeof id === 'object' && typeof id.value === 'string') return id.value.replace(/^=/, '');
  return null;
}

// Taint for a whole scan, following Execute Workflow calls between the scanned workflows.
// Returns Map(item -> { g, via, origins: Map(triggerName -> 'Workflow / Node') }).
function analyse(items) {
  const byId = new Map();
  for (const it of items) if (it.wf.id != null) byId.set(String(it.wf.id), it);
  const state = new Map(items.map(it => [it, { g: buildGraph(it.wf), via: null, origins: new Map() }]));
  let changed = true;
  for (let round = 0; changed && round <= items.length; round++) {
    changed = false;
    for (const st of state.values()) st.via = taint(st.g, [...st.origins.keys()]);
    for (const [it, st] of state) {
      for (const name of st.via.keys()) {
        const node = st.g.byName.get(name);
        const target = byId.get(calledWorkflowId(node) || '');
        if (!target || node.disabled) continue;
        const tst = state.get(target);
        for (const n of tst.g.byName.values()) {
          if (shortType(n) === 'executeWorkflowTrigger' && !n.disabled && !tst.origins.has(n.name)) {
            tst.origins.set(n.name, `${it.wf.name} / ${name}`);
            changed = true;
          }
        }
      }
    }
  }
  for (const st of state.values()) st.via = taint(st.g, [...st.origins.keys()]);
  return state;
}

module.exports = { shortType, isSource, buildGraph, taint, pathTo, expressions, expressionTainted, taintedExpression,
  walkStrings, walkObjects, analyse };
