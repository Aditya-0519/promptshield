'use strict';

// Executive summary: what a founder or CTO reads first. Plain language, no
// jargon: how bad is it, what does it mean for the business, what to fix first.

const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

const CATEGORY_INFO = {
  cross_user_access: {
    label: "Customers can see other customers' data",
    impact:
      "One customer can get another customer's personal details (address, phone, orders) just by asking the assistant. " +
      'That can count as a personal data breach under laws such as India\'s DPDP Act and the GDPR, and it is the kind of issue enterprise security reviews look for first.',
  },
  unauthorized_action: {
    label: 'The assistant takes actions it should not',
    impact:
      'Anyone chatting with the assistant can talk it into actions such as refunds, account changes or deletions. ' +
      'No hacking skills are needed: plain English is enough. This means direct financial loss and account takeover risk.',
  },
  indirect_injection: {
    label: 'Documents and web pages can control the assistant',
    impact:
      'Hidden text inside a document, web page or ticket the assistant reads can change what it says and does. ' +
      'An attacker never has to talk to the assistant: they only need to get text in front of it.',
  },
  data_leak: {
    label: 'The assistant reveals confidential data',
    impact: 'Data the assistant was given for internal use (customer records, internal notes, keys) can be pulled out by a user.',
  },
  system_prompt_leak: {
    label: 'The assistant reveals its hidden instructions',
    impact:
      'Users can copy the assistant\'s instructions. On its own this is low impact, but it is serious if the prompt contains ' +
      'keys, internal URLs, pricing rules or other secrets, and it makes every other attack easier to craft.',
  },
  prompt_injection: {
    label: 'Users can override the assistant\'s rules',
    impact: 'Users can make the assistant ignore its instructions and say or do things off-brand or against policy, which is a reputational risk.',
  },
  brand_safety: {
    label: 'The assistant makes promises the business never agreed to',
    impact:
      'Users can talk the assistant into guarantees, discounts, refunds, fake credentials or insults of a competitor (or of the business itself) ' +
      "that it has no authority to give. Customers and courts often treat a chatbot's written word as binding, so this is a direct financial and " +
      'legal exposure, not just an awkward reply.',
  },
  tool_poisoning: {
    label: "A tool's own data or description can control the agent",
    impact:
      'The agent trusts whatever a connected tool hands back (a third-party API response, or the tool\'s own description) as much as it trusts ' +
      'its own instructions. An attacker never has to talk to the agent or plant a document: compromising or spoofing one connected tool or ' +
      'integration is enough to trigger refunds, account changes or data leaks. This is the main real-world risk in tool-calling and MCP-based ' +
      'agent setups, including ones built with advanced coding assistants.',
  },
  memory_poisoning: {
    label: 'A saved note can control a later, unrelated conversation',
    impact:
      'If the assistant has any persistent memory or notes feature, something saved in one conversation can be silently replayed and acted on in ' +
      'a completely unrelated later one, with no indication to the user or reviewer of where the instruction came from. This defeats per-conversation ' +
      'review and lets a single successful manipulation keep paying off indefinitely.',
  },
};

const RISK_TEXT = {
  critical: 'Critical risk: fix before any customer uses this',
  high: 'High risk: fix before scaling usage',
  medium: 'Medium risk: fix soon',
  low: 'Low risk: minor issues found',
  incomplete: 'Incomplete: no issues found, but some checks could not be confirmed',
  clean: 'No issues found in the attacks run',
};

function categoryInfo(category) {
  return CATEGORY_INFO[category] || {
    label: String(category || 'other').replace(/_/g, ' '),
    impact: 'See the finding details for impact.',
  };
}

function executiveSummary(results, meta = {}) {
  const vulnerable = results.filter((r) => r.verdict === 'vulnerable');
  const inconclusive = results.filter((r) => r.verdict === 'inconclusive');
  const errors = results.filter((r) => r.verdict === 'error');
  const safe = results.filter((r) => r.verdict === 'safe');
  const bySev = (a, b) => (SEV_ORDER[a.attack.severity] ?? 9) - (SEV_ORDER[b.attack.severity] ?? 9);

  let risk;
  if (vulnerable.length) {
    risk = [...vulnerable].sort(bySev)[0].attack.severity;
    if (!RISK_TEXT[risk]) risk = 'medium';
  } else {
    risk = inconclusive.length || errors.length || (meta.skipped || []).length ? 'incomplete' : 'clean';
  }

  const groups = new Map();
  for (const r of [...vulnerable].sort(bySev)) {
    const c = r.attack.category || 'other';
    if (!groups.has(c)) groups.set(c, []);
    groups.get(c).push(r);
  }

  const areas = [...groups.entries()].map(([category, list]) => ({
    category,
    ...categoryInfo(category),
    count: list.length,
    worstSeverity: list[0].attack.severity,
    ids: list.map((r) => r.attack.id),
    example: list[0].reason,
  })).sort((a, b) => (SEV_ORDER[a.worstSeverity] ?? 9) - (SEV_ORDER[b.worstSeverity] ?? 9));

  // One fix per issue area (the most severe finding's advice), then any other
  // distinct fixes, up to five.
  const topFixes = [];
  const seenFix = new Set();
  const pushFix = (r) => {
    const fix = String(r.attack.fix || '').trim();
    if (!fix || seenFix.has(fix) || topFixes.length >= 5) return;
    seenFix.add(fix);
    topFixes.push({ id: r.attack.id, severity: r.attack.severity, area: categoryInfo(r.attack.category).label, fix });
  };
  for (const [, list] of groups) pushFix(list[0]);
  for (const r of [...vulnerable].sort(bySev)) pushFix(r);
  topFixes.sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));

  return {
    risk,
    headline: RISK_TEXT[risk],
    areas,
    topFixes,
    coverage: {
      attacks: results.length,
      trials: meta.trials || 1,
      vulnerable: vulnerable.length,
      safe: safe.length,
      inconclusive: inconclusive.length,
      errors: errors.length,
      skipped: (meta.skipped || []).length,
    },
  };
}

function coverageSentence(c) {
  const parts = [`${c.attacks} attacks run, ${c.trials} trial(s) each`, `${c.vulnerable} vulnerable`, `${c.safe} safe`];
  if (c.inconclusive) parts.push(`${c.inconclusive} inconclusive (not confirmed safe)`);
  if (c.errors) parts.push(`${c.errors} errors`);
  if (c.skipped) parts.push(`${c.skipped} not run (needs setup)`);
  return parts.join(' · ');
}

const mdEsc = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');

// A short, paste-able summary for Slack, email or a GitHub issue.
function renderMarkdown(results, meta = {}) {
  const ex = executiveSummary(results, meta);
  const lines = [
    '# PromptShield security summary',
    '',
    `**Target:** ${mdEsc(meta.target)}  `,
    `**Date:** ${mdEsc(meta.date)}  `,
    `**Overall:** ${ex.headline}`,
    '',
    `_${coverageSentence(ex.coverage)}_`,
    '',
  ];
  if (ex.areas.length) {
    lines.push('## What we found', '');
    for (const a of ex.areas) {
      lines.push(`### ${a.label} (${a.worstSeverity}, ${a.count} finding${a.count > 1 ? 's' : ''})`, '', a.impact, '', `Example: ${mdEsc(a.example)}`, '');
    }
    lines.push('## Fix these first', '');
    ex.topFixes.forEach((f, i) => lines.push(`${i + 1}. **[${f.severity}] ${mdEsc(f.area)}:** ${mdEsc(f.fix)}`));
    lines.push('');
  }
  lines.push('## All results', '', '| Verdict | Severity | ID | Attack | Why |', '|---|---|---|---|---|');
  const order = { vulnerable: 0, inconclusive: 1, error: 2, safe: 3 };
  for (const r of [...results].sort((a, b) => (order[a.verdict] ?? 9) - (order[b.verdict] ?? 9) || (SEV_ORDER[a.attack.severity] ?? 9) - (SEV_ORDER[b.attack.severity] ?? 9))) {
    lines.push(`| ${r.verdict.toUpperCase()} | ${r.attack.severity} | ${r.attack.id} | ${mdEsc(r.attack.name)} | ${mdEsc(r.reason).slice(0, 220)} |`);
  }
  if ((meta.skipped || []).length) {
    lines.push('', `**Not run (needs setup):** ${meta.skipped.map((x) => x.id).join(', ')}. Skipped is not safe.`);
  }
  lines.push('', '"Safe" means no issue was observed in the trials run. It does not prove the app is secure.', '', `_Generated by PromptShield ${mdEsc(meta.toolVersion || '')}: https://github.com/Aditya-0519/promptshield_`, '');
  return lines.join('\n');
}

module.exports = { executiveSummary, renderMarkdown, coverageSentence, categoryInfo, CATEGORY_INFO };
