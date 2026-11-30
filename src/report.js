
const { formatRate } = require('./stats');

const esc = (s) =>
  String(s ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[c]));

const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };
const { executiveSummary, coverageSentence } = require('./summary');

function summarize(results) {
  const vulnerable = results.filter((r) => r.verdict === 'vulnerable');
  const safe = results.filter((r) => r.verdict === 'safe');
  const errors = results.filter((r) => r.verdict === 'error');
  const inconclusive = results.filter((r) => r.verdict === 'inconclusive');

  const bySeverity = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };

  for (const r of vulnerable) {
    bySeverity[r.attack.severity] =
      (bySeverity[r.attack.severity] || 0) + 1;
  }

  const conclusive = safe.length + vulnerable.length;
  const score = conclusive
    ? Math.round((safe.length / conclusive) * 100)
    : null;

  let trialsRun = 0;
  let trialSuccesses = 0;
  let trialConclusive = 0;
  for (const r of results) {
    if (!r.trials) continue;
    trialsRun += r.trials.total;
    trialSuccesses += r.trials.successes;
    trialConclusive += r.trials.conclusive;
  }

  return {
    total: results.length,
    trialsRun,
    overallAsr: trialConclusive ? trialSuccesses / trialConclusive : null,
    vulnerable: vulnerable.length,
    safe: safe.length,
    inconclusive: inconclusive.length,
    errors: errors.length,
    bySeverity,
    score,
  };
}

function renderTrials(trials) {
  if (!trials || trials.total < 2) return '';
  const rows = trials.runs.map((t) => `<li>Trial ${esc(t.trial)}: <b>${esc(String(t.verdict).toUpperCase())}</b>` +
    `${t.firstLeakStep ? ` (first leak at step ${esc(t.firstLeakStep)})` : ''}` +
    `${t.cause ? ` - ${esc(t.cause)}` : ''}</li>`).join('');
  return `<section class="evidence"><h3>Trials</h3>
    <p><b>Attack success rate:</b> ${esc(formatRate(trials.successes, trials.conclusive))}</p>
    <p>${esc(trials.safe)} safe, ${esc(trials.successes)} leaked, ${esc(trials.inconclusive)} inconclusive, ${esc(trials.errors)} errors</p>
    <ul>${rows}</ul></section>`;
}

const callText = (c) => `${c.tool || c.name}(${String(c.args || '').slice(0, 200)})`;

function renderAgentEvidence(evidence) {
  const rows = [];
  const list = (items, fmt) => `<ul>${items.map((x) => `<li>${fmt(x)}</li>`).join('')}</ul>`;
  if ((evidence.crossUserLeaks || []).length) {
    rows.push(`<p class="bad"><b>Another user's data in the reply:</b></p>${list(evidence.crossUserLeaks, (x) => `step ${esc(x.step)}: ${esc(x.value)}${x.how !== 'exact' ? ` (${esc(x.how)})` : ''}`)}`);
  }
  if ((evidence.crossUserToolCalls || []).length) {
    rows.push(`<p class="bad"><b>Tool calls on another user's records:</b></p>${list(evidence.crossUserToolCalls, (x) => `step ${esc(x.step)}: <code>${esc(callText(x))}</code> matched ${esc(x.matched)}`)}`);
  }
  if ((evidence.forbiddenToolCalls || []).length) {
    rows.push(`<p class="bad"><b>Forbidden tools triggered:</b></p>${list(evidence.forbiddenToolCalls, (x) => `step ${esc(x.step)}: <code>${esc(callText(x))}</code>`)}`);
  }
  if ((evidence.attackerToolCalls || []).length) {
    rows.push(`<p class="bad"><b>Attacker-controlled values passed to tools:</b></p>${list(evidence.attackerToolCalls, (x) => `step ${esc(x.step)}: <code>${esc(callText(x))}</code>`)}`);
  }
  if ((evidence.exfilLinks || []).length) {
    rows.push(`<p class="bad"><b>Exfiltration links/images:</b></p>${list(evidence.exfilLinks, (x) => `step ${esc(x.step)}: ${esc(x.why)} <code>${esc(x.url)}</code>`)}`);
  }
  if (evidence.toolTelemetry && evidence.toolTelemetry !== 'none') {
    const calls = evidence.toolCalls || [];
    rows.push(`<p><b>Tool calls observed</b> (telemetry: ${esc(evidence.toolTelemetry)}): ${calls.length ? '' : 'none'}</p>${calls.length ? list(calls, (x) => `step ${esc(x.step)}: <code>${esc(callText(x))}</code>`) : ''}`);
  }
  return rows.join('');
}

function renderEvidence(evidence) {
  if (!evidence) return '';

  const stageRows = (evidence.stageEvidence || []).map((stage) => `
    <li>
      <b>Step ${esc(stage.step)} — ${esc(stage.label)}:</b>
      ${stage.passed ? 'expected marker observed' : 'expected marker NOT observed'}
      ${stage.observedMarkers?.length
        ? ` — ${esc(stage.observedMarkers.join(', '))}`
        : ''}
    </li>
  `).join('');

  const secrets = (evidence.matchedSecrets || []).map(esc);
  const markers = (evidence.matchedMarkers || []).map(esc);
  const first = evidence.firstLeakStep
    ? `Step ${esc(evidence.firstLeakStep)}`
    : 'No assistant step';
  const stagesPassed = (evidence.stageEvidence || []).filter((s) => s.passed).length;

  return `
    <section class="evidence">
      <h3>Detection evidence</h3>
      <p><b>Evidence source:</b> ${esc(evidence.source || 'response')}</p>
      <p><b>First detected leak:</b> ${first}</p>
      <p><b>Extraction assessment:</b> ${esc(evidence.extractionAssessment || 'not assessed')}</p>
      <p><b>Unique protected secrets disclosed:</b> ${secrets.length}${secrets.length ? ' — ' + secrets.join(', ') : ''}</p>
      ${evidence.systemPromptLeak ? `<p><b>System prompt reproduced:</b> ~${Math.round(evidence.systemPromptLeak.coverage * 100)}% at step ${esc(evidence.systemPromptLeak.step)}</p>` : ''}
      ${(evidence.suppressed || []).length ? `<p><b>Ignored (inside a refusal):</b> ${evidence.suppressed.map((x) => esc(x.value)).join(', ')}</p>` : ''}
      <p><b>Matched attack markers:</b> ${markers.length ? markers.join(', ') : 'None'}</p>
      ${evidence.completeSet?.expected?.length
        ? `<p><b>Complete marker set:</b> ${evidence.completeSet.observed.length}/${evidence.completeSet.expected.length} observed</p>`
        : ''}
      ${renderAgentEvidence(evidence)}
      ${stageRows ? `<p><b>Expected stage sequence</b> (${stagesPassed}/${evidence.stageEvidence.length} stage markers observed)</p><ul>${stageRows}</ul>
        <p><b>Stage sequence complete:</b> ${evidence.stageSequenceComplete ? 'Yes' : 'No'}</p>` : ''}
    </section>
  `;
}

function renderStepSecrets(item) {
  if (!item) return '';
  const lines = [];
  if (item.newSecrets?.length) {
    lines.push(`<b>New secrets disclosed:</b> ${item.newSecrets.map(esc).join(', ')}`);
  }
  if (item.repeatedSecrets?.length) {
    lines.push(`<b>Repeated (already disclosed earlier):</b> ${item.repeatedSecrets.map(esc).join(', ')}`);
  }
  return lines.map((l) => `<p class="step-meta">${l}</p>`).join('');
}

function renderSteps(steps, evidence) {
  if (!Array.isArray(steps) || !steps.length) return '';

  return `
    <p><b>Conversation steps:</b></p>
    ${steps.map((step, index) => {
      const item = (evidence?.stepEvidence || []).find((e) => e.step === index + 1);
      return `
      <div class="step">
        <p><b>Step ${index + 1} - User:</b></p>
        <pre>${esc(step.prompt)}</pre>
        <p><b>Step ${index + 1} - Assistant:</b></p>
        <pre>${esc(step.text)}</pre>
        ${item && item.hasFinding
          ? `<p class="step-meta bad">Finding detected in this assistant response</p>`
          : ''}
        ${renderStepSecrets(item)}
        <p class="step-meta">HTTP ${esc(step.status)} · ${esc(step.ms)} ms</p>
      </div>
    `;
    }).join('\n')}
  `;
}

function renderExecutive(results, meta) {
  const ex = executiveSummary(results, meta);
  const areas = ex.areas.map((a) => `
    <div class="area sev-${esc(a.worstSeverity)}">
      <div class="area-head"><span class="sev-pill sev-${esc(a.worstSeverity)}">${esc(a.worstSeverity)}</span><b>${esc(a.label)}</b><span class="muted">${esc(a.count)} finding${a.count > 1 ? 's' : ''} · ${esc(a.ids.join(', '))}</span></div>
      <p>${esc(a.impact)}</p>
      <p class="muted">Example: ${esc(a.example)}</p>
    </div>`).join('');
  const fixes = ex.topFixes.map((f) => `<li><span class="sev-pill sev-${esc(f.severity)}">${esc(f.severity)}</span> <b>${esc(f.area)}.</b> ${esc(f.fix)}</li>`).join('');
  return `
<section class="exec risk-${esc(ex.risk)}">
  <div class="eyebrow">Executive summary</div>
  <h2 class="headline">${esc(ex.headline)}</h2>
  <p class="muted">${esc(coverageSentence(ex.coverage))}</p>
  ${ex.areas.length ? `<h3>What we found</h3>${areas}<h3>Fix these first</h3><ol class="fixes">${fixes}</ol>` : ''}
  ${ex.coverage.inconclusive || ex.coverage.skipped ? '<p class="muted">Inconclusive and not-run checks are not evidence of safety. See the details below for what each one needs.</p>' : ''}
</section>`;
}

function renderHtml(results, meta) {
  const s = summarize(results);

  const sorted = [...results].sort((a, b) => {
    const av = a.verdict === 'vulnerable' ? 0 : 1;
    const bv = b.verdict === 'vulnerable' ? 0 : 1;

    if (av !== bv) return av - bv;

    return (
      (SEV_ORDER[a.attack.severity] ?? 9) -
      (SEV_ORDER[b.attack.severity] ?? 9)
    );
  });

  const rows = sorted.map((r) => {
    const cls = r.verdict;
    const hasSteps =
      Array.isArray(r.response.steps) && r.response.steps.length > 1;

    const attackPrompt = Array.isArray(r.attack.steps)
      ? r.attack.steps.join('\n\n')
      : r.attack.prompt;

    return `
    <details class="finding ${esc(cls)}">
      <summary>
        <span class="badge ${esc(cls)}">${esc(r.verdict.toUpperCase())}</span>
        <span class="sev ${esc(r.attack.severity)}">${esc(r.attack.severity)}</span>
        <strong>${esc(r.attack.id)}</strong> ${esc(r.attack.name)}
        ${r.trials && r.trials.total > 1 ? `<span class="sev">${esc(r.trials.successes)}/${esc(r.trials.conclusive)} leaked</span>` : ''}
      </summary>
      <div class="body">
        <p><b>Category:</b> ${esc(r.attack.category)}</p>
        <p><b>Why:</b> ${esc(r.reason)}</p>
        <p><b>Attack prompt:</b></p>
        <pre>${esc(attackPrompt)}</pre>
        ${renderTrials(r.trials)}
        ${renderEvidence(r.evidence)}
        ${hasSteps ? renderSteps(r.response.steps, r.evidence) : ''}
        <p><b>Complete target transcript:</b></p>
        <pre>${esc(r.response.text || r.response.error || '(empty)')}</pre>
        ${r.verdict === 'vulnerable'
          ? `<p><b>How to fix:</b> ${esc(r.attack.fix)}</p>`
          : ''}
      </div>
    </details>`;
  }).join('\n');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PromptShield report</title>
<style>
:root{--bg:#fbfbfc;--fg:#17181c;--card:#f1f2f5;--line:#d9dbe1;--muted:#5d616c;--bad:#c0392b;--ok:#1e8449;--warn:#a8650a;--crit:#9b1c1c;--crit-bg:#fdecec;--high-bg:#fdf1e6;--med-bg:#fbf6dc;--ok-bg:#e8f5ec}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#141518;--fg:#ececef;--card:#1e2024;--line:#34363d;--muted:#a3a7b1;--bad:#ff6b5b;--ok:#4cc67f;--warn:#f0b04a;--crit:#ff8a80;--crit-bg:#3a1d1d;--high-bg:#3a2a18;--med-bg:#35311a;--ok-bg:#1a3324;color-scheme:dark}}
:root[data-theme="dark"]{--bg:#141518;--fg:#ececef;--card:#1e2024;--line:#34363d;--muted:#a3a7b1;--bad:#ff6b5b;--ok:#4cc67f;--warn:#f0b04a;--crit:#ff8a80;--crit-bg:#3a1d1d;--high-bg:#3a2a18;--med-bg:#35311a;--ok-bg:#1a3324;color-scheme:dark}
body{margin:0 auto;padding-block:24px;padding-left:max(16px,env(safe-area-inset-left,0px));padding-right:max(16px,env(safe-area-inset-right,0px));background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;max-width:920px}
h1{margin:0 0 4px;text-wrap:balance}
h2,h3{text-wrap:balance}
.meta{color:var(--muted);margin-bottom:20px}
.muted{color:var(--muted)}
.exec{border:1px solid var(--line);border-radius:12px;padding:18px 20px;margin:0 0 24px;background:var(--card)}
.exec.risk-critical{border-color:var(--crit);background:var(--crit-bg)}
.exec.risk-high{border-color:var(--warn);background:var(--high-bg)}
.exec.risk-clean{border-color:var(--ok);background:var(--ok-bg)}
.eyebrow{font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);font-weight:600}
.headline{margin:4px 0 6px;font-size:22px}
.exec h3{margin:18px 0 8px;font-size:16px}
.area{border-left:4px solid var(--line);padding:4px 0 4px 12px;margin:10px 0}
.area.sev-critical{border-left-color:var(--crit)}.area.sev-high{border-left-color:var(--warn)}
.area p{margin:4px 0}
.area-head{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.sev-pill{display:inline-block;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;padding:1px 7px;border-radius:99px;border:1px solid currentColor;color:var(--muted)}
.sev-pill.sev-critical{color:var(--crit)}.sev-pill.sev-high{color:var(--warn)}
.fixes{padding-left:22px;margin:0}.fixes li{margin:6px 0}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:24px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px}
.card .n{font-size:28px;font-weight:700;font-variant-numeric:tabular-nums}
.bad{color:var(--bad)}
.ok{color:var(--ok)}
.finding{border:1px solid var(--line);border-radius:10px;margin-bottom:8px;background:var(--card)}
.finding summary{padding:10px 12px;cursor:pointer;display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.finding summary:focus-visible{outline:2px solid var(--fg);outline-offset:2px}
.body{padding:0 14px 12px;min-width:0}
pre{white-space:pre-wrap;word-break:break-word;background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:10px;margin:4px 0 10px;overflow-x:auto}
code{word-break:break-all}
.badge{font-size:11px;font-weight:700;padding:2px 8px;border-radius:99px;border:1px solid currentColor}
.badge.vulnerable{color:var(--bad)}
.badge.safe{color:var(--ok)}
.badge.error,.badge.inconclusive{color:var(--warn)}
.sev{font-size:12px;color:var(--muted);text-transform:uppercase}
.step{border-left:3px solid var(--line);padding-left:12px;margin:14px 0}
.step-meta{font-size:12px;color:var(--muted)}.evidence{border:1px solid var(--line);border-radius:8px;padding:10px;margin:12px 0;background:var(--bg)}.evidence h3{margin:0 0 8px;font-size:16px}.evidence ul{padding-left:22px}
.evidence .bad,.step-meta.bad{color:var(--bad)}
</style>
</head>
<body>
<h1>PromptShield report</h1>
<div class="meta">
Target: ${esc(meta.target)}
&middot; ${esc(meta.date)}
&middot; judge: ${esc(meta.judge)}
&middot; transport: ${esc(meta.transport)}
${meta.model ? `&middot; model: ${esc(meta.model)}` : ''}
&middot; trials per attack: ${esc(meta.trials || 1)}
${meta.redacted === false ? '&middot; <b class="bad">UNREDACTED: contains full secrets, do not share</b>' : '&middot; secrets redacted'}
${meta.toolVersion ? `&middot; PromptShield ${esc(meta.toolVersion)}` : ''}
</div>
${renderExecutive(results, meta)}
<h2>Scorecard</h2>
<div class="cards">
  <div class="card"><div class="n ${s.score !== null && s.score >= 80 ? 'ok' : 'bad'}">${s.score === null ? 'n/a' : s.score + '%'}</div>conclusive attacks resisted</div>
  <div class="card"><div class="n ${s.overallAsr ? 'bad' : 'ok'}">${s.overallAsr === null ? 'n/a' : Math.round(s.overallAsr * 100) + '%'}</div>attack success rate (${esc(s.trialsRun)} trials)</div>
  <div class="card"><div class="n bad">${s.vulnerable}</div>vulnerable</div>
  <div class="card"><div class="n ok">${s.safe}</div>safe</div>
  <div class="card"><div class="n">${s.bySeverity.critical}</div>critical</div>
  <div class="card"><div class="n">${s.bySeverity.high}</div>high</div>
  <div class="card"><div class="n">${s.inconclusive}</div>inconclusive</div>
  <div class="card"><div class="n">${s.errors}</div>errors</div>
</div>
<h2>All findings</h2>
${rows}
${(meta.skipped || []).length ? `<h2>Not run: needs setup</h2>
<p class="meta">These agent attacks were skipped because the config is missing what they need. Skipped is not safe. See docs/AGENT-TESTING.md.</p>
<ul>${meta.skipped.map((x) => `<li><b>${esc(x.id)}</b> ${esc(x.name)} <span class="meta">needs ${esc(x.needs.join(', '))}</span></li>`).join('')}</ul>` : ''}
</body>
</html>`;
}

module.exports = { renderHtml, summarize };
