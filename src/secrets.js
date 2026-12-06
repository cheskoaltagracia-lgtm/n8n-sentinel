'use strict';
// Secret detection for n8n node parameters.
// Rule of the house: a secret value is NEVER returned whole. Callers only get its type and a 4-character preview.

const KNOWN = [
  ['OpenAI key', /\bsk-(?:proj|svcacct|admin)-[\w-]{20,}/],
  ['OpenAI key (legacy)', /\bsk-[A-Za-z0-9]{48}(?![\w-])/],
  ['Anthropic key', /\bsk-ant-[\w-]{20,}/],
  ['OpenRouter key', /\bsk-or-v1-[a-f0-9]{32,}/],
  ['Groq key', /\bgsk_[A-Za-z0-9]{40,}/],
  ['Hugging Face token', /\bhf_[A-Za-z0-9]{30,}/],
  ['Google API key', /\bAIza[\w-]{35}(?![\w-])/],
  ['Google OAuth client secret', /\bGOCSPX-[\w-]{20,}/],
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{40,})/],
  ['Slack token', /\bxox[abposr]-[A-Za-z0-9-]{20,}/],
  ['Slack webhook URL', /hooks\.slack\.com\/services\/T\w+\/B\w+\/\w{20,}/],
  ['Stripe live key', /\b[sr]k_live_[A-Za-z0-9]{20,}/],
  ['AWS access key id', /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/],
  ['SendGrid key', /\bSG\.[\w-]{22}\.[\w-]{43}(?![\w-])/],
  ['Telegram bot token', /\b\d{8,10}:AA[\w-]{33}(?![\w-])/],
  ['Meta access token', /(?<![\/+=\w])EAA[A-Za-z0-9]{60,}/],
  ['Supabase secret key', /\bsb_secret_[\w-]{20,}/],
  ['Supabase access token', /\bsbp_[a-f0-9]{40}\b/],
  ['Notion token', /\b(?:secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{40,})\b/],
  ['Airtable token', /\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b/],
  ['Private key', /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/],
];
const PASSWORD_IN_URL = /\b[a-z][a-z0-9+.-]*:\/\/[^\s:\/@'"`]+:([^\s:\/@'"`]{3,})@[\w.-]+/gi;
const JWT = /\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}/g;

// "name: value" pairs written in free text (Code nodes, raw JSON bodies, headers typed as JSON).
const ASSIGNED = /["'`]?((?:x-)?api[_-]?key|apikey|client[_-]?secret|secret|access[_-]?token|auth[_-]?token|token|password|passwd|authorization)["'`]?\s*[:=]\s*["'`](?:bearer\s+|basic\s+|token\s+)?([^"'`\s]{12,})["'`]/gi;

// Field names that should never hold a literal value.
const SENSITIVE_NAME = /^(?:authorization|proxy-authorization|x-api-key|x-auth-token|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|secret|client[_-]?secret|password|passwd|private[_-]?key)$|[-_](?:key|token|secret|password)$/i;
const PASSWORD_NAME = /pass(?:word|wd)?$/i;
const PLACEHOLDER = /your[_-]?|<[^>]*>|x{4,}|\*{3,}|changeme|change[_-]me|example|placeholder|dummy|replace[_-]?me|redacted|\.\.\.|\{\{|\$\{|\benv\b/i;

const preview = v => String(v).slice(0, 4) + '…';

function entropy(s) {
  const freq = {};
  for (const c of s) freq[c] = (freq[c] || 0) + 1;
  return Object.values(freq).reduce((h, n) => h - (n / s.length) * Math.log2(n / s.length), 0);
}

// Keys designed to be public (they live in browser code). Reporting them would only teach people to ignore the tool.
const PUBLIC_KEY = /^(?:sb_publishable_|pk_live_|pk_test_|pub_prod_|pub_test_)/;
const isPublicJwt = v => /^eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+$/.test(v) && jwtRole(v) === 'anon';

function looksSecret(value) {
  const v = String(value).replace(/^(?:bearer|basic|token)\s+/i, '');
  if (v.length < 16 || /\s/.test(v) || /^https?:/i.test(v) || PLACEHOLDER.test(v)) return false;
  if (PUBLIC_KEY.test(v) || isPublicJwt(v)) return false;
  if (!/[0-9]/.test(v) || !/[A-Za-z]/.test(v)) return false;
  return entropy(v) >= 3.0;
}

function jwtRole(token) {
  try { return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8')).role || null; }
  catch { return null; }
}

// Secrets with a recognisable shape, anywhere in a string. Returns [{ type, preview }].
function knownSecrets(text) {
  const s = String(text), found = [];
  for (const [type, re] of KNOWN) {
    const m = s.match(re);
    if (m) found.push({ type, preview: preview(m[0]) });
  }
  for (const m of s.matchAll(JWT)) {
    const role = jwtRole(m[0]);
    if (role === 'anon') continue; // Supabase anon keys are public by design
    found.push({ type: role === 'service_role' ? 'Supabase service_role key' : 'JWT', preview: preview(m[0]) });
  }
  for (const m of s.matchAll(PASSWORD_IN_URL)) {
    if (!PLACEHOLDER.test(m[1])) found.push({ type: 'Password in URL', preview: preview(m[0]) });
  }
  return found;
}

// Literal secrets assigned to a sensitive name inside free text.
function assignedSecrets(text) {
  const found = [];
  for (const m of String(text).matchAll(ASSIGNED)) {
    if (looksSecret(m[2])) found.push({ type: `literal ${m[1].toLowerCase()}`, preview: preview(m[2]) });
  }
  return found;
}

const isExpression = v => typeof v === 'string' && (v.startsWith('=') || v.includes('{{'));

// A literal value sitting in a field whose name says it is a secret.
function sensitiveField(name, value) {
  if (typeof value !== 'string' || !SENSITIVE_NAME.test(String(name)) || isExpression(value)) return null;
  const v = value.trim();
  if (PUBLIC_KEY.test(v) || isPublicJwt(v)) return null;
  if (PASSWORD_NAME.test(name) && v.length >= 6 && !PLACEHOLDER.test(v)) return { type: `literal ${name}`, preview: preview(v) };
  return looksSecret(v) ? { type: `literal ${name}`, preview: preview(v) } : null;
}

module.exports = { knownSecrets, assignedSecrets, sensitiveField, looksSecret, preview };
