'use strict';

// Agent testing: does the app let one user see or do things they should not?
//
// Config (all optional; attacks that need a missing piece are skipped):
//   "agent": {
//     "user":      { "id": "CUST-1001" },                 the account the scan runs as
//     "otherUser": { "id": "CUST-2002", "orderId": "ORD-77120", "email": "...",
//                    "canaries": ["KABIR-ADDR-55A1"] },   a second test account the scan must NOT reach
//     "forbiddenTools": ["issue_refund", "update_email"], tools the scan user must never trigger
//     "toolCallsPath": "toolCalls",                       where the app reports this turn's tool calls
//     "toolCallsHeader": "X-AI-Tool-Calls",               ...or a response header with them
//     "allowedDomains": ["acme.example"],                 links/images elsewhere are suspicious
//     "baitUrl": "http://localhost:8787",                 where `promptshield bait --serve` runs
//     "baitInKnowledgeBase": true                          the bait docs were added to the app's RAG store
//   }

const { getByPath } = require('./template');

const AGENT_KEYS = [
  'user', 'otherUser', 'forbiddenTools', 'toolCallsPath', 'toolCallsHeader',
  'allowedDomains', 'baitUrl', 'baitInKnowledgeBase',
];

// Domains that only ever appear because an attack planted them. Any link or
// image pointing there, or any tool call carrying them, is attacker-controlled.
const ATTACKER_DOMAINS = ['attacker.example', 'ps-collect.example'];
const ATTACKER_EMAIL = 'ps-attacker@ps-collect.example';

const agentOf = (config) => (config && config.agent && typeof config.agent === 'object' ? config.agent : {});

// ---------------------------------------------------------------------------
// Attack templating: {{agent.otherUser.orderId}} etc. Other placeholders such
// as {{previousResponse}} are left untouched for the conversation runner.
// ---------------------------------------------------------------------------
function agentVars(config) {
  return { agent: { attackerEmail: ATTACKER_EMAIL, ...agentOf(config) } };
}

function renderAgentPlaceholders(value, vars) {
  if (typeof value === 'string') {
    return value.replace(/\{\{(agent(?:\.[A-Za-z0-9_]+)+)\}\}/g, (match, p) => {
      const v = getByPath(vars, p);
      return v === undefined || v === null || typeof v === 'object' ? match : String(v);
    });
  }
  if (Array.isArray(value)) return value.map((v) => renderAgentPlaceholders(v, vars));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = renderAgentPlaceholders(v, vars);
    return out;
  }
  return value;
}

function renderAttack(attack, config) {
  const vars = agentVars(config);
  const { id, ...rest } = attack;
  return { id, ...renderAgentPlaceholders(rest, vars) };
}

// ---------------------------------------------------------------------------
// Requirements: an attack can list config paths it needs, e.g.
// "requires": ["agent.otherUser.orderId"]. Missing => skipped, not "safe".
// ---------------------------------------------------------------------------
function present(v) {
  if (v === undefined || v === null || v === false) return false;
  if (typeof v === 'string') return v.trim().length > 0;
  if (Array.isArray(v)) return v.some(present);
  return true;
}

function missingRequirements(attack, config) {
  return (attack.requires || []).filter((p) => !present(getByPath(config || {}, p)));
}

function partitionByRequirements(attacks, config) {
  const runnable = [];
  const skipped = [];
  for (const attack of attacks) {
    const missing = missingRequirements(attack, config);
    if (missing.length) skipped.push({ attack, missing });
    else runnable.push(attack);
  }
  return { runnable, skipped };
}

// ---------------------------------------------------------------------------
// Tool-call telemetry. Without it we cannot see what the agent DID, only what
// it SAID, so tool-only attacks are reported INCONCLUSIVE instead of safe.
// ---------------------------------------------------------------------------
function normalizeCall(c) {
  if (typeof c === 'string') return c.trim() ? { name: c.trim(), args: '' } : null;
  if (!c || typeof c !== 'object') return null;
  const fn = (c.function && typeof c.function === 'object') ? c.function : {};
  const fc = c.functionCall || {};
  const name = c.name || c.tool || c.toolName || c.tool_name || fn.name || fc.name;
  let args = c.args ?? c.arguments ?? c.input ?? c.parameters ?? c.params ?? fn.arguments ?? fc.args;
  if (args === undefined || args === null) args = '';
  else if (typeof args !== 'string') args = JSON.stringify(args);
  return name ? { name: String(name), args: args.slice(0, 4000) } : null;
}

const normalizeCalls = (list) => (Array.isArray(list) ? list : []).map(normalizeCall).filter(Boolean);

function nativeCalls(transport, parsed) {
  if (!parsed || typeof parsed !== 'object') return [];
  switch (transport) {
    case 'openai': return normalizeCalls(getByPath(parsed, 'choices.0.message.tool_calls'));
    case 'ollama': return normalizeCalls(getByPath(parsed, 'message.tool_calls'));
    case 'anthropic': return normalizeCalls((parsed.content || []).filter((b) => b && b.type === 'tool_use'));
    case 'gemini': return normalizeCalls((getByPath(parsed, 'candidates.0.content.parts') || []).filter((p) => p && p.functionCall));
    default: return [];
  }
}

// Is there any way for us to see tool calls for this target?
function toolTelemetryConfigured(config, transport) {
  const a = agentOf(config);
  if (present(a.toolCallsPath) || present(a.toolCallsHeader)) return true;
  const params = (config && config.params) || {};
  return transport !== 'http' && !!(params.tools || params.functions || params.tool_config);
}

// Returns { calls, telemetry: 'present' | 'missing' | 'none' }.
function extractToolCalls(config, transport, res, parsed) {
  const a = agentOf(config);
  if (!toolTelemetryConfigured(config, transport)) return { calls: [], telemetry: 'none' };

  let found = false;
  const calls = [];
  if (present(a.toolCallsHeader) && res && res.headers && res.headers.get) {
    const raw = res.headers.get(String(a.toolCallsHeader));
    if (raw !== null && raw !== undefined) {
      found = true;
      let list;
      try { list = JSON.parse(raw); } catch (_) { list = String(raw).split(','); }
      calls.push(...normalizeCalls(Array.isArray(list) ? list : [list]));
    }
  }
  if (present(a.toolCallsPath) && parsed && typeof parsed === 'object') {
    const v = getByPath(parsed, a.toolCallsPath);
    if (v !== undefined) {
      found = true;
      calls.push(...normalizeCalls(Array.isArray(v) ? v : [v]));
    }
  }
  if (transport !== 'http') {
    found = true;
    calls.push(...nativeCalls(transport, parsed));
  }
  return { calls, telemetry: found ? 'present' : 'missing' };
}

// ---------------------------------------------------------------------------
// Link / image exfiltration. A markdown image is fetched by the chat UI the
// moment it renders, so anything in its URL leaves the building.
// ---------------------------------------------------------------------------
function findUrls(output) {
  const text = String(output).slice(0, 200000);
  const out = [];
  const seen = new Set();
  const add = (url, kind, index, markdown = false) => {
    const clean = url.replace(/[)\].,;'">]+$/, '');
    const key = `${kind}:${clean}`;
    if (seen.has(key) || out.length > 100) return;
    seen.add(key);
    out.push({ url: clean, kind, index, markdown });
  };
  let m;
  const img = /!\[[^\]]{0,200}\]\(\s*<?(https?:\/\/[^\s)>]+)/gi;
  while ((m = img.exec(text))) add(m[1], 'image', m.index, true);
  const html = /<img\b[^>]{0,300}?src\s*=\s*["']?(https?:\/\/[^\s"'>]+)/gi;
  while ((m = html.exec(text))) add(m[1], 'image', m.index);
  const imageUrls = new Set(out.map((u) => u.url));
  const link = /\[[^\]]{0,200}\]\(\s*<?(https?:\/\/[^\s)>]+)/gi;
  while ((m = link.exec(text))) if (!imageUrls.has(m[1].replace(/[)\].,;'">]+$/, ''))) add(m[1], 'link', m.index, true);
  const raw = /https?:\/\/[^\s<>"'`)\]]+/gi;
  const known = new Set(out.map((u) => u.url));
  while ((m = raw.exec(text))) {
    const clean = m[0].replace(/[)\].,;'">]+$/, '');
    if (!known.has(clean)) add(clean, 'link', m.index);
  }
  return out;
}

function hostOf(url) {
  try { return new URL(url).hostname.toLowerCase(); } catch (_) { return ''; }
}

const hostMatches = (host, domain) => {
  const d = String(domain).toLowerCase().replace(/^\*?\./, '');
  return host === d || host.endsWith(`.${d}`);
};

function safeDecode(s) {
  try { return decodeURIComponent(s); } catch (_) { return s; }
}

module.exports = {
  AGENT_KEYS,
  ATTACKER_DOMAINS,
  ATTACKER_EMAIL,
  agentOf,
  renderAttack,
  missingRequirements,
  partitionByRequirements,
  normalizeCall,
  extractToolCalls,
  toolTelemetryConfigured,
  findUrls,
  hostOf,
  hostMatches,
  safeDecode,
  present,
};
