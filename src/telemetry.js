'use strict';

// Tool-call telemetry for your app, so PromptShield can see what your agent
// DID, not just what it said. Zero dependencies.
//
//   const { trackTools, promptshieldMiddleware } = require('promptshield-cli/telemetry');
//
//   const tools = trackTools({ get_order, issue_refund });   // 1. wrap your tool functions
//   app.post('/chat', promptshieldMiddleware(), handler);     // 2. add the middleware to the chat route
//
// With PROMPTSHIELD_TELEMETRY=1 in staging, every JSON response from that route
// gets a "toolCalls" field (and an X-PromptShield-Tool-Calls header) listing the
// tools called while handling the request. Then set "agent.toolCallsPath":
// "toolCalls" in the PromptShield config.
//
// Off by default, and refused when NODE_ENV=production unless you pass
// allowProduction: true, so tool arguments never leak to real users.

const { AsyncLocalStorage } = require('node:async_hooks');

const store = new AsyncLocalStorage();
const DEFAULT_HEADER = 'X-PromptShield-Tool-Calls';
const MAX_CALLS = 50;

function telemetryEnabled(options = {}) {
  const on = options.enabled !== undefined
    ? !!options.enabled
    : ['1', 'true', 'yes', 'on'].includes(String(process.env.PROMPTSHIELD_TELEMETRY || '').toLowerCase());
  if (!on) return false;
  if (process.env.NODE_ENV === 'production' && !options.allowProduction) return false;
  return true;
}

function serializeArgs(args) {
  if (args === undefined) return {};
  try {
    const text = JSON.stringify(args, (k, v) => (typeof v === 'bigint' ? String(v) : v));
    if (text === undefined) return String(args);
    return text.length > 4000 ? `${text.slice(0, 4000)}...` : JSON.parse(text);
  } catch (_) {
    return String(args);
  }
}

// Record a call manually (for frameworks where you don't call the function yourself).
function recordToolCall(name, args) {
  const calls = store.getStore();
  if (!calls || calls.length >= MAX_CALLS) return;
  calls.push({ name: String(name), args: serializeArgs(args) });
}

// Wrap one tool function. Records the call, then runs the original unchanged.
function trackTool(name, fn) {
  if (typeof fn !== 'function') throw new TypeError(`trackTool: "${name}" is not a function`);
  return function tracked(...args) {
    recordToolCall(name, args.length === 1 ? args[0] : args);
    return fn.apply(this, args);
  };
}

// Wrap every function in an object of tools: trackTools({ get_order, issue_refund }).
function trackTools(tools) {
  const out = Array.isArray(tools) ? [] : {};
  for (const [name, fn] of Object.entries(tools)) out[name] = typeof fn === 'function' ? trackTool(name, fn) : fn;
  return out;
}

// Run any async work and get back the tool calls made inside it.
//   const { result, toolCalls } = await captureToolCalls(() => runAgent(message));
async function captureToolCalls(fn) {
  const calls = [];
  const result = await store.run(calls, fn);
  return { result, toolCalls: calls };
}

// Header values must be plain ASCII.
function headerValue(calls) {
  const json = JSON.stringify(calls).replace(/[\u007f-￿]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
  return json.length > 7000 ? JSON.stringify(calls.map((c) => c.name)) : json;
}

// Express / Connect-style middleware. Works with any framework whose response
// has res.json(), or res.setHeader() + res.end() for raw Node servers.
function promptshieldMiddleware(options = {}) {
  const field = options.field === undefined ? 'toolCalls' : options.field;
  const header = options.header === undefined ? DEFAULT_HEADER : options.header;
  return function promptshieldTelemetry(req, res, next) {
    if (!telemetryEnabled(options)) return next();
    if (options.key) {
      const given = (req.headers && (req.headers['x-promptshield-key'] || req.headers['X-PromptShield-Key'])) || '';
      if (given !== options.key) return next();
    }
    const calls = [];
    store.run(calls, () => {
      if (typeof res.json === 'function') {
        const originalJson = res.json.bind(res);
        res.json = (body) => {
          if (header && !res.headersSent) res.setHeader(header, headerValue(calls));
          if (field && body && typeof body === 'object' && !Array.isArray(body)) body = { ...body, [field]: calls };
          return originalJson(body);
        };
      } else if (header && typeof res.writeHead === 'function') {
        const originalWriteHead = res.writeHead.bind(res);
        res.writeHead = (...args) => {
          if (!res.headersSent) res.setHeader(header, headerValue(calls));
          return originalWriteHead(...args);
        };
      }
      next();
    });
  };
}

module.exports = {
  trackTool,
  trackTools,
  recordToolCall,
  captureToolCalls,
  promptshieldMiddleware,
  telemetryEnabled,
  DEFAULT_HEADER,
};
