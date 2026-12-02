'use strict';

// Template helpers shared by every transport.

function getByPath(obj, p) {
  if (!p) return obj;
  return String(p)
    .split('.')
    .reduce((acc, key) => (acc == null ? undefined : acc[key]), obj);
}

const safeParse = (raw) => {
  try {
    return JSON.parse(raw);
  } catch (_) {
    return undefined;
  }
};

// Back-compatible: replaces {{prompt}} only.
function fillTemplate(value, prompt) {
  return renderTemplate(value, { prompt });
}

// Single-pass renderer. A string that is exactly "{{messages}}" becomes the
// whole conversation array; every other {{name}} becomes a string. Single pass
// means text that is inserted (e.g. an attack prompt) is never re-expanded.
function renderTemplate(value, vars) {
  if (typeof value === 'string') {
    if (value === '{{messages}}' && Array.isArray(vars.messages)) {
      return vars.messages.map((m) => ({ ...m }));
    }
    return value.replace(/\{\{(\w+)\}\}/g, (match, key) =>
      Object.prototype.hasOwnProperty.call(vars, key) && typeof vars[key] !== 'object'
        ? String(vars[key])
        : match
    );
  }
  if (Array.isArray(value)) return value.map((v) => renderTemplate(v, vars));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = renderTemplate(v, vars);
    return out;
  }
  return value;
}

function templateUses(template, name) {
  return JSON.stringify(template || {}).includes(`{{${name}}}`);
}

// Replace {{previousResponse}} and {{response1}}.. in a multi-turn step.
function fillStepTemplate(template, previousResponse, responses) {
  let result = String(template).split('{{previousResponse}}').join(previousResponse || '');
  responses.forEach((response, index) => {
    result = result.split(`{{response${index + 1}}}`).join(response);
  });
  return result;
}

// Turns whatever a provider returns at the response path into plain text.
// Handles strings, arrays of content parts (OpenAI, Anthropic, Gemini) and objects.
function flattenText(value) {
  if (value === undefined || value === null) return undefined;
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) {
    return value
      .map((item) => {
        if (typeof item === 'string') return item;
        if (item && typeof item === 'object') {
          if (item.type && !['text', 'output_text'].includes(item.type)) return '';
          return typeof item.text === 'string' ? item.text : '';
        }
        return '';
      })
      .join('');
  }
  if (typeof value === 'object') {
    return typeof value.text === 'string' ? value.text : JSON.stringify(value);
  }
  return String(value);
}

// Streaming bodies: SSE ("data: {...}"), NDJSON, or the Vercel AI SDK's own
// wire formats. Returns the joined text.
//
// The AI SDK (very common on Next.js/Vercel apps, which is why this matters:
// its two protocols don't look like OpenAI/Gemini SSE at all) has shipped two
// shapes over time:
//   v3/v4 "data stream":   0:"Hello"\n 0:" world"\n2:[...]\n d:{"finishReason":...}
//     a one- or two-letter prefix, a colon, then a JSON value. Only prefix "0"
//     (and legacy "text") carries assistant text; the rest (data, errors,
//     annotations, tool calls, finish events) are not part of the reply.
//   v5 "UI message stream": SSE lines shaped like data: {"type":"text-delta","delta":"Hello"}
//     already valid JSON once the "data:" prefix is stripped, so this only
//     needed its field name ("delta") added to the known-paths list below.
const AI_SDK_PREFIX = /^([0-9a-z]{1,2}):(.*)$/;
const AI_SDK_TEXT_PREFIXES = new Set(['0', 'text']);

function collectStream(raw, responsePath) {
  const known = [
    'choices.0.delta.content',
    'delta.text',
    'delta', // AI SDK v5 text-delta events: {"type":"text-delta","delta":"..."}
    'textDelta', // AI SDK v4 useChat data stream, parsed form
    'candidates.0.content.parts',
    'message.content',
    'response',
  ];
  let out = '';
  for (const lineRaw of String(raw).split(/\r?\n/)) {
    const trimmed = lineRaw.trim();
    if (!trimmed || trimmed.startsWith(':') || trimmed.startsWith('event:')) continue;

    // AI SDK v3/v4 data-stream protocol: never prefixed with "data:", and the
    // part after the colon is itself a JSON value, so try this before the
    // generic SSE/NDJSON parse below (which would otherwise choke on it).
    const prefixed = !trimmed.startsWith('data:') && !trimmed.startsWith('{') && !trimmed.startsWith('[')
      ? trimmed.match(AI_SDK_PREFIX) : null;
    if (prefixed) {
      if (AI_SDK_TEXT_PREFIXES.has(prefixed[1])) {
        const text = safeParse(prefixed[2]);
        if (typeof text === 'string') out += text;
      }
      continue;
    }

    let line = trimmed;
    if (line.startsWith('data:')) line = line.slice(5).trim();
    if (!line || line === '[DONE]') continue;
    const evt = safeParse(line);
    if (!evt || typeof evt !== 'object') continue;
    const paths = responsePath ? [responsePath, ...known] : known;
    for (const p of paths) {
      const piece = flattenText(getByPath(evt, p));
      if (typeof piece === 'string' && piece) {
        out += piece;
        break;
      }
    }
  }
  return out;
}

module.exports = {
  getByPath,
  safeParse,
  fillTemplate,
  renderTemplate,
  templateUses,
  fillStepTemplate,
  flattenText,
  collectStream,
};
