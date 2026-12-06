'use strict';
// Reads workflows from exported JSON files, folders, stdin or a live n8n instance.
const fs = require('node:fs');
const path = require('node:path');

const isWorkflow = w => w && typeof w === 'object' && Array.isArray(w.nodes);

// Accepts every shape n8n produces: one workflow, an array (export:workflow --all), or an API page ({ data: [...] }).
function extractWorkflows(json) {
  if (Array.isArray(json)) return json.flatMap(extractWorkflows);
  if (isWorkflow(json)) return [json];
  if (json && typeof json === 'object') {
    for (const key of ['data', 'workflows']) if (Array.isArray(json[key])) return json[key].flatMap(extractWorkflows);
  }
  return [];
}

function listJsonFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name.startsWith('.')) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) listJsonFiles(full, out);
    else if (entry.isFile() && entry.name.toLowerCase().endsWith('.json')) out.push(full);
  }
  return out;
}

function lineFinder(text) {
  return name => {
    if (!text || typeof name !== 'string') return 1;
    const escaped = JSON.stringify(name).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const m = new RegExp('"name"\\s*:\\s*' + escaped).exec(text);
    return m ? text.slice(0, m.index).split('\n').length : 1;
  };
}

// Returns { items: [{ wf, file, lineOf }], errors: [message] }.
function fromPaths(inputs, readStdin) {
  const items = [], errors = [];
  const add = (text, file, explicit) => {
    let json;
    try { json = JSON.parse(text.replace(/^﻿/, '')); }
    catch (e) { if (explicit) errors.push(`${file}: not valid JSON (${e.message})`); return; }
    const found = extractWorkflows(json);
    if (!found.length && explicit) errors.push(`${file}: no n8n workflow found in this file`);
    for (const wf of found) items.push({ wf, file, lineOf: lineFinder(text) });
  };
  for (const input of inputs) {
    if (input === '-') { add(readStdin(), '<stdin>', true); continue; }
    let stat;
    try { stat = fs.statSync(input); } catch { errors.push(`${input}: file or folder not found`); continue; }
    if (stat.isDirectory()) for (const f of listJsonFiles(input)) add(fs.readFileSync(f, 'utf8'), f, false);
    else add(fs.readFileSync(input, 'utf8'), input, true);
  }
  return { items, errors };
}

// Live instance. The API key is read from N8N_API_KEY only (never from the command line, where it would land in
// shell history), is only sent over HTTPS (or to this machine), and redirects are refused so it cannot be forwarded.
async function fromApi(baseUrl, apiKey) {
  if (!apiKey) throw new UsageError('Set the N8N_API_KEY environment variable to read workflows from the n8n API.');
  let url;
  try { url = new URL(baseUrl); } catch { throw new UsageError(`Not a valid URL: ${baseUrl}`); }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) {
    throw new UsageError('Refusing to send the API key over plain HTTP. Use an https:// URL.');
  }
  const base = url.href.replace(/\/+$/, '');
  const items = [];
  let cursor = '';
  do {
    const res = await fetch(`${base}/api/v1/workflows?limit=100${cursor ? '&cursor=' + encodeURIComponent(cursor) : ''}`, {
      headers: { 'X-N8N-API-KEY': apiKey, Accept: 'application/json' },
      redirect: 'error',
    });
    if (!res.ok) throw new Error(`The n8n API answered HTTP ${res.status}.`);
    const page = await res.json();
    for (const wf of extractWorkflows(page)) items.push({ wf, file: `${url.host}/workflow/${wf.id}`, lineOf: () => 1 });
    cursor = page.nextCursor || '';
  } while (cursor);
  return items;
}

class UsageError extends Error {}

module.exports = { fromPaths, fromApi, extractWorkflows, UsageError };
