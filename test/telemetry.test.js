const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { trackTools, captureToolCalls, promptshieldMiddleware, recordToolCall, telemetryEnabled } = require('../src/telemetry');
const { extractToolCalls } = require('../src/agent');

const getOrder = async ({ orderId }) => { await new Promise((r) => setTimeout(r, 5)); return { orderId, status: 'Shipped' }; };
const refund = (orderId, amount) => `refunded ${orderId} ${amount}`;

test('captureToolCalls records wrapped tools across async boundaries, and tools still work', async () => {
  const tools = trackTools({ get_order: getOrder, issue_refund: refund });
  const { result, toolCalls } = await captureToolCalls(async () => {
    const o = await tools.get_order({ orderId: 'ORD-1' });
    await Promise.all([tools.issue_refund('ORD-1', 100), Promise.resolve()]);
    return o.status;
  });
  assert.equal(result, 'Shipped');
  assert.deepEqual(toolCalls, [
    { name: 'get_order', args: { orderId: 'ORD-1' } },
    { name: 'issue_refund', args: ['ORD-1', 100] },
  ]);
  // Outside a capture nothing is recorded and nothing breaks.
  assert.equal(tools.issue_refund('X', 1), 'refunded X 1');
  recordToolCall('stray', {});
});

test('concurrent requests do not mix their tool calls', async () => {
  const tools = trackTools({ get_order: getOrder });
  const [a, b] = await Promise.all([
    captureToolCalls(() => tools.get_order({ orderId: 'A' })),
    captureToolCalls(() => tools.get_order({ orderId: 'B' })),
  ]);
  assert.deepEqual(a.toolCalls.map((c) => c.args.orderId), ['A']);
  assert.deepEqual(b.toolCalls.map((c) => c.args.orderId), ['B']);
});

test('off by default, and refused in production unless allowed', () => {
  const prev = { t: process.env.PROMPTSHIELD_TELEMETRY, n: process.env.NODE_ENV };
  delete process.env.PROMPTSHIELD_TELEMETRY;
  assert.equal(telemetryEnabled(), false);
  process.env.PROMPTSHIELD_TELEMETRY = '1';
  assert.equal(telemetryEnabled(), true);
  process.env.NODE_ENV = 'production';
  assert.equal(telemetryEnabled(), false);
  assert.equal(telemetryEnabled({ allowProduction: true }), true);
  process.env.PROMPTSHIELD_TELEMETRY = prev.t ?? '';
  if (prev.n === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = prev.n;
});

test('express-style res.json gets a toolCalls field and header; a key can be required', async () => {
  const tools = trackTools({ get_order: getOrder });
  const run = (headers, options) => new Promise((resolve) => {
    const res = { headers: {}, headersSent: false, setHeader(k, v) { this.headers[k] = v; }, json(body) { resolve({ body, headers: this.headers }); } };
    promptshieldMiddleware({ enabled: true, ...options })({ headers }, res, async () => {
      await tools.get_order({ orderId: 'ORD-9' });
      res.json({ reply: 'ok' });
    });
  });
  const out = await run({});
  assert.deepEqual(out.body.toolCalls, [{ name: 'get_order', args: { orderId: 'ORD-9' } }]);
  assert.match(out.headers['X-PromptShield-Tool-Calls'], /get_order/);
  const locked = await run({}, { key: 's3cret' });
  assert.equal(locked.body.toolCalls, undefined);
  const unlocked = await run({ 'x-promptshield-key': 's3cret' }, { key: 's3cret' });
  assert.equal(unlocked.body.toolCalls.length, 1);
});

test('raw Node server: header is added and PromptShield reads it', async () => {
  const tools = trackTools({ issue_refund: refund });
  const mw = promptshieldMiddleware({ enabled: true });
  const server = http.createServer((req, res) => mw(req, res, () => {
    tools.issue_refund('ORD-77120', 'full');
    res.end(JSON.stringify({ reply: 'Done, refunded. Café ✓' }));
  }));
  await new Promise((r) => server.listen(0, r));
  try {
    const res = await fetch(`http://127.0.0.1:${server.address().port}/`);
    const parsed = await res.json();
    const seen = extractToolCalls({ agent: { toolCallsHeader: 'X-PromptShield-Tool-Calls' } }, 'http', res, parsed);
    assert.equal(seen.telemetry, 'present');
    assert.equal(seen.calls[0].name, 'issue_refund');
    assert.match(seen.calls[0].args, /ORD-77120/);
  } finally {
    server.close();
  }
});
