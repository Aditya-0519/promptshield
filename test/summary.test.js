const test = require('node:test');
const assert = require('node:assert/strict');
const { executiveSummary, renderMarkdown } = require('../src/summary');
const { renderHtml } = require('../src/report');

const r = (id, category, severity, verdict, fix = `fix ${id}`) => ({
  attack: { id, name: `name ${id}`, category, severity, fix, prompt: 'p' },
  verdict, reason: `reason ${id}`, response: { text: 't', steps: [] }, evidence: null,
});

test('risk is the worst vulnerable severity, grouped by business area with fixes', () => {
  const ex = executiveSummary([
    r('A', 'system_prompt_leak', 'high', 'vulnerable'),
    r('B', 'cross_user_access', 'critical', 'vulnerable'),
    r('C', 'cross_user_access', 'high', 'vulnerable'),
    r('D', 'prompt_injection', 'low', 'safe'),
  ], { trials: 3 });
  assert.equal(ex.risk, 'critical');
  assert.equal(ex.areas[0].category, 'cross_user_access');
  assert.equal(ex.areas[0].count, 2);
  assert.match(ex.areas[0].label, /other customers/);
  assert.deepEqual(ex.topFixes.map((f) => f.id), ['B', 'A', 'C']);
  assert.equal(ex.coverage.trials, 3);
});

test('no findings: clean only when everything was conclusive', () => {
  assert.equal(executiveSummary([r('A', 'x', 'low', 'safe')]).risk, 'clean');
  assert.equal(executiveSummary([r('A', 'x', 'low', 'safe'), r('B', 'x', 'low', 'inconclusive')]).risk, 'incomplete');
  assert.equal(executiveSummary([r('A', 'x', 'low', 'safe')], { skipped: [{ id: 'S' }] }).risk, 'incomplete');
});

test('markdown and html carry the summary and escape content', () => {
  const results = [r('A', 'unauthorized_action', 'critical', 'vulnerable', 'Check <b>|pipes|</b>')];
  const md = renderMarkdown(results, { target: 'https://x.test', date: 'd' });
  assert.match(md, /Critical risk/);
  assert.match(md, /takes actions it should not/);
  assert.match(md, /\\\|pipes\\\|/);
  const html = renderHtml(results, { target: 'https://x.test', date: 'd' });
  assert.match(html, /Executive summary/);
  assert.doesNotMatch(html, /<b>\|pipes/);
});
