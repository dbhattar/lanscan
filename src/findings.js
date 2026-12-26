// What a scan found, made safe to store and show (docs/design-scan-service.md, slice S3).
//
// Everything in a finding is untrusted twice over: the scanned site wrote some of it (a page can carry text meant to steer a model or a reader) and a
// model wrote the rest. So the gateway keeps a fixed set of fields, each reduced to plain text of a bounded size, and builds its own exports from them.
// ARTEX's own report (Markdown, the same untrusted text) is kept too, so a scan that found nothing can still say what it did, but only as bounded plain
// text (sanitiseReport): the page draws it from a few block types, never as HTML or a link, and the exports put it in a code fence. Nothing here is ever
// sent back to a model.

import { createHash } from 'node:crypto';
import { mitigationFor } from './mitigations.js';

export const ADVICE_NOTE = 'Written by an AI model from this finding and its evidence, and not tested on your device. Check the steps against the vendor\'s documentation before you change a setting, and scan again afterwards.';

export const SEVERITIES = Object.freeze(['critical', 'high', 'medium', 'low', 'info']);
export const MAX_FINDINGS = 200;
const LIMITS = Object.freeze({ name: 200, vulnclass: 100, summary: 2000, evidence: 8000, asset: 300, assets: 20 });

// Control characters (except tab and, where allowed, newline), the bidirectional overrides that make text read differently from what it is,
// zero-width characters, and the BOM.
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F​-‏‪-‮⁠-⁤⁦-⁩﻿]/g;

/** Plain text of at most `max` characters; `multiline` keeps newlines (evidence), otherwise every line break becomes a space. Anything that is not a string is ''. */
export function plain(v, max, { multiline = false } = {}) {
  if (typeof v !== 'string') return '';
  let s = v.slice(0, max * 4).normalize('NFC').replace(/\r\n?/g, '\n');
  s = multiline ? s.replace(/[^\S\n]*\n/g, '\n') : s.replace(/\s+/g, ' ');
  s = s.replace(CONTROL, '').trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

export const MAX_REPORT = 100_000;

const MASK = '[redacted]';
/**
 * Values that look like credentials are masked, keeping the name that says what was exposed: a finding that says "the .env file exposes DB_PASSWORD" is
 * useful, and the password itself is not something this service should store or put in a download. Best effort, not a guarantee: a secret in a shape
 * none of these match stays (docs/design-scan-service.md, "not verified").
 */
export function redact(text) {
  return text
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, `-----BEGIN PRIVATE KEY----- ${MASK}`)
    .replace(/\b(authorization|proxy-authorization)(\s*[:=]\s*)(?:(bearer|basic|token|digest)\s+)?[^\s"',;]+/gi, (_m, k, sep, scheme) => `${k}${sep}${scheme ? `${scheme} ` : ''}${MASK}`)
    .replace(/\b(set-cookie|cookie)(\s*:\s*)[^\r\n]+/gi, (_m, k, sep) => `${k}${sep}${MASK}`)
    .replace(/\b([\w.-]*(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)[\w.-]*)(["']?\s*[:=]\s*)(["']?)[^\s"'&,;<>]{1,}/gi, (_m, k, sep, q) => `${k}${sep}${q}${MASK}`)
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g, MASK)
    .replace(/\b(?:sk|pk|rk|ghp|gho|ghs|xox[abprs])[-_][A-Za-z0-9_-]{16,}/g, MASK)
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, MASK);
}

/** ARTEX's report as plain text for storage: control and direction characters gone, credential-like values masked, at most MAX_REPORT characters. Not text at all is null. */
export function sanitiseReport(raw) {
  if (typeof raw !== 'string') return null;
  const text = redact(plain(raw, MAX_REPORT, { multiline: true }));
  return text === '' ? null : text;
}

/**
 * What the scanner did, as two whole numbers (commands run, seconds of work) or null. ARTEX's outcome counts only some of the commands (7 where the
 * command list held 49 in a live run), so when the list itself was read its length wins.
 */
export function activityOf(raw, commandsTotal = null) {
  const whole = (v) => (Number.isInteger(v) && v >= 0 && v <= 1e9 ? v : null);
  const toolCalls = whole(commandsTotal) ?? whole(raw?.tool_calls);
  const wallSeconds = whole(raw?.wall_seconds);
  return toolCalls === null && wallSeconds === null ? null : { toolCalls, wallSeconds };
}

/** The model tokens ARTEX counted for the task: whole numbers { input, cached, output } or null. `cached` is the part of `input` the provider served from its cache. */
export function modelUsageOf(task) {
  const t = task?.tokens;
  const whole = (v) => (Number.isInteger(v) && v >= 0 && v <= 1e12 ? v : null);
  const input = whole(t?.input_tokens); const output = whole(t?.output_tokens); const cached = whole(t?.cache_read_tokens);
  return input === null && output === null ? null : { input, cached, output };
}

export const MAX_COMMANDS = 1000;
export const MAX_LISTED = 300; // lines in report.md; activity.json holds them all
const LIMITS_CMD = Object.freeze({ worker: 30, tool: 40, command: 2000, output: 1500 });
/** ARTEX wraps tool output in marker lines; they say nothing about the device and are dropped. */
const WRAPPER = /^(?:<<<(?:END_)?UNTRUSTED_OUTPUT [0-9a-f]+>>>>?|Untrusted tool output follows\..*)$/;

/** The command a tool call ran: the `command` of a shell call, the path of a file write, otherwise the arguments as text. */
function commandText(raw) {
  if (typeof raw !== 'string') return '';
  try {
    const o = JSON.parse(raw);
    if (o !== null && typeof o === 'object' && !Array.isArray(o)) {
      if (typeof o.command === 'string') return o.command;
      if (typeof o.file_path === 'string') return `write ${o.file_path}`;
    }
  } catch { /* not JSON: shown as it is */ }
  return raw;
}

/**
 * The commands the scanner's agents ran, from ARTEX's command list, oldest first, at most MAX_COMMANDS: { at, worker, tool, command, output, failed } as
 * bounded plain text with credential-like values masked. The output is what the scanned devices sent back, so it is as untrusted as a finding.
 * Returns { items, total } (total is how many ARTEX holds) or null when the list could not be read.
 */
/** The lines of an output that can name a device (an address, a port line, a MAC line), from the first 600,000 characters, for the device map: the shown output is cut much shorter. */
const DEVICE_LINE = /(?:\d{1,3}\.){3}\d{1,3}|^\s*\d{1,5}\/(?:tcp|udp)\s|^MAC Address|^Host is up|^\||^code=\d{3}|^\{"(?:assets|facts)"/;
const clipText = (v, n) => (typeof v === 'string' ? v.slice(0, n) : undefined);
/** An agent's {"assets":[...]} or {"facts":[...]} line cut down to the fields the device map reads (see src/devices.js), so a long record still fits and still parses. */
function compactRecord(line) {
  if (!/^\{"(?:assets|facts)"/.test(line) || line.length > 400_000) return line;
  try {
    const j = JSON.parse(line);
    if (Array.isArray(j.assets)) return JSON.stringify({ assets: j.assets.slice(0, 400).map((a) => (a !== null && typeof a === 'object' ? { type: clipText(a.type, 20), ip: clipText(a.ip, 20), port: a.port, service_name: clipText(a.service_name, 30), description: clipText(a.description, 100), open_ports: Array.isArray(a.open_ports) ? a.open_ports.slice(0, 40).map((p) => (p !== null && typeof p === 'object' ? { port: p.port, service: clipText(p.service, 30) } : null)) : undefined } : null)) });
    if (Array.isArray(j.facts)) return JSON.stringify({ facts: j.facts.slice(0, 50).map((x) => (x !== null && typeof x === 'object' ? { summary: clipText(x.summary, 300), evidence: clipText(x.evidence, 300), confidence: clipText(x.confidence, 20), outcome: clipText(x.outcome, 20) } : null)) });
  } catch { /* not JSON: kept as it is */ }
  return line;
}
const deviceLines = (text) => text.slice(0, 600_000).split('\n').filter((l) => DEVICE_LINE.test(l.slice(0, 300))).map(compactRecord).join('\n');
export function sanitiseCommands(raw) {
  const list = Array.isArray(raw?.commands) ? raw.commands : null;
  if (list === null) return null;
  const when = (t) => { const d = typeof t === 'string' ? new Date(t) : null; return d && Number.isFinite(d.getTime()) ? d.toISOString() : ''; };
  const items = list.filter((c) => c !== null && typeof c === 'object' && !Array.isArray(c)).map((c) => ({
    at: when(c.created_at),
    worker: plain(c.worker, LIMITS_CMD.worker),
    tool: plain(c.tool, LIMITS_CMD.tool),
    command: redact(plain(commandText(c.command), LIMITS_CMD.command, { multiline: true })),
    output: redact(plain(typeof c.output === 'string' ? c.output.split('\n').filter((l) => !WRAPPER.test(l.trim())).join('\n') : '', LIMITS_CMD.output, { multiline: true })),
    failed: c.is_error === true,
    scan: redact(plain(typeof c.output === 'string' ? deviceLines(c.output.split('\n').filter((l) => !WRAPPER.test(l.trim())).join('\n')) : '', 40_000, { multiline: true })),
  })).map(({ scan, ...it }) => Object.defineProperty(it, 'scan', { value: scan, enumerable: false })).sort((x, y) => x.at.localeCompare(y.at));
  const total = Number.isInteger(raw.total) && raw.total >= items.length && raw.total <= 1e9 ? raw.total : items.length;
  return { items: items.slice(0, MAX_COMMANDS), total };
}

function severityOf(v) {
  const s = typeof v === 'string' ? v.trim().toLowerCase() : '';
  return SEVERITIES.includes(s) ? s : 'info';
}
/** A short lower-case word such as "verified" or "needs_review"; anything else is 'unknown'. */
const wordOf = (v) => (typeof v === 'string' && /^[A-Za-z][A-Za-z _-]{0,29}$/.test(v.trim()) ? v.trim().toLowerCase().replace(/[\s-]+/g, '_') : 'unknown');

function assetsOf(v) {
  if (!Array.isArray(v)) return [];
  const out = [];
  for (const a of v) {
    const raw = typeof a === 'string' ? a : (a !== null && typeof a === 'object' ? (a.value ?? a.url ?? a.host ?? a.name) : '');
    const s = plain(raw, LIMITS.asset);
    if (s && !out.some((x) => x.toLowerCase() === s.toLowerCase())) out.push(s);
    if (out.length >= LIMITS.assets) break;
  }
  return out;
}

/** The findings a backend returned, as a list of fixed-shape plain-text records, worst first, at most MAX_FINDINGS. Never throws. */
export function sanitiseFindings(raw) {
  const list = Array.isArray(raw) ? raw : (raw !== null && typeof raw === 'object' && Array.isArray(raw.findings) ? raw.findings : []);
  const out = [];
  for (const f of list.slice(0, MAX_FINDINGS * 2)) {
    if (f === null || typeof f !== 'object' || Array.isArray(f)) continue;
    const name = plain(f.name ?? f.title, LIMITS.name);
    const summary = redact(plain(f.summary ?? f.description, LIMITS.summary, { multiline: true }));
    if (!name && !summary) continue;
    out.push({
      severity: severityOf(f.severity),
      name: redact(name) || 'Untitled finding',
      vulnclass: plain(f.vulnclass ?? f.class, LIMITS.vulnclass),
      summary,
      evidence: redact(plain(f.evidence, LIMITS.evidence, { multiline: true })),
      status: wordOf(f.status),
      verification: wordOf(f.verification_status ?? f.verification),
      assets: assetsOf(f.assets).map(redact),
    });
  }
  const rank = new Map(SEVERITIES.map((s, i) => [s, i]));
  return out.map((f, i) => [f, i]).sort((a, b) => rank.get(a[0].severity) - rank.get(b[0].severity) || a[1] - b[1]).map(([f]) => f).slice(0, MAX_FINDINGS);
}

/** A fence for a code block that nothing inside the text can close. */
function fenced(text) {
  const longest = Math.max(2, ...[...text.matchAll(/`+/g)].map((m) => m[0].length));
  const f = '`'.repeat(longest + 1);
  return `${f}text\n${text}\n${f}`;
}

/** Counts by severity of a sanitised list (the export's own summary; the scan row keeps the counts ARTEX reported). */
export function tally(findings) {
  const t = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  for (const f of findings) t[f.severity] += 1;
  return t;
}

/** Counts by class, most common first (then by name), for the results page's chart. An empty class is 'unclassified'. */
export function tallyClasses(findings) {
  const m = new Map();
  for (const f of findings) m.set(f.vulnclass || 'unclassified', (m.get(f.vulnclass || 'unclassified') ?? 0) + 1);
  return [...m].map(([vulnclass, count]) => ({ vulnclass, count })).sort((a, b) => b.count - a.count || a.vulnclass.localeCompare(b.vulnclass));
}

const ISO = (t) => (Number.isFinite(t) ? new Date(t).toISOString() : null);

/** The JSON export: what the page shows, plus the scan's own facts. */
export function exportJson(scan, findings, extra = null) {
  return JSON.stringify({
    scan: { id: scan.id, domain: scan.domain, profile: scan.profile, status: scan.status, reason: scan.reason, startedAt: ISO(scan.startedAt), finishedAt: ISO(scan.finishedAt) },
    notice: 'Findings come from an automated scan. Text in them was written by the scanned site and by an AI model and is not verified. Credential-like values are masked on a best-effort basis.',
    summary: tally(findings),
    findings: findings.map((f) => ({ ...f, mitigation: f.mitigation ?? mitigationFor(f) })),
    ...(extra?.activity ? { activity: extra.activity } : {}),
    ...(extra?.report ? { scannerReport: extra.report } : {}),
  }, null, 2);
}

const NOTE = Object.freeze({
  budget: 'it used up its model-token budget and was stopped.', time_limit: 'it reached its time limit and was stopped.', cancelled: 'it was stopped by you.',
  backend_failed: 'the scanner could not continue (often the model service refused a call).', instance_stopped: 'the scanner stopped unexpectedly.', proxy_failed: 'the model proxy stopped unexpectedly.',
  start_failed: 'the scanner did not start.', collect_failed: 'the results could not be read completely.',
});
const oneLine = (s, max) => { const t = s.replace(/\s+/g, ' ').trim(); return t.length > max ? `${t.slice(0, max - 1)}…` : t; };

/** The Markdown export. Every piece of scanned text sits in a code fence or a one-line code span, so it cannot add headings, links or HTML. */
export function exportMarkdown(scan, findings, extra = null) {
  const span = (s) => `\`${s.replace(/`/g, "'")}\``;
  const t = tally(findings);
  const lines = [
    `# Scan of ${span(scan.domain)}`,
    '',
    `Scan ${scan.id} · ${scan.profile} · ${scan.status}${scan.reason ? ` (${scan.reason})` : ''}${scan.finishedAt ? ` · finished ${ISO(scan.finishedAt)}` : ''}`,
    '',
    '> Findings come from an automated scan. Text in them was written by the scanned site and by an AI model and is not verified. Credential-like values are masked on a best-effort basis.',
    '',
    ...(NOTE[scan.reason] ? [`> **This scan did not finish: ${NOTE[scan.reason]}** Having no findings here does not mean the network is clean.`, ''] : []),
    `${SEVERITIES.map((s) => `${t[s]} ${s}`).join(' · ')}`,
    '',
  ];
  findings.forEach((f, i) => {
    lines.push(`## ${i + 1}. [${f.severity}] ${span(f.name)}`, '');
    lines.push(`Class: ${span(f.vulnclass || 'unknown')} · Status: ${span(f.status)} · Verification: ${span(f.verification)}`, '');
    if (f.assets.length) lines.push('Affected:', '', ...f.assets.map((a) => `- ${span(a)}`), '');
    if (f.summary) lines.push('Summary:', '', fenced(f.summary), '');
    if (f.evidence) lines.push('Evidence:', '', fenced(f.evidence), '');
    if (f.advice) {
      lines.push('Mitigation for this device:', '', ...f.advice.steps.map((x, n) => `${n + 1}. ${x}`), '');
      if (f.advice.verify) lines.push(`To check it worked: ${f.advice.verify}`, '');
      lines.push(`> ${ADVICE_NOTE}`, '');
    } else {
      const m = f.mitigation ?? mitigationFor(f);
      lines.push(`Mitigation (${m.topic}):`, '', ...m.steps.map((x) => `- ${x}`), '', `> ${m.note}`, '');
    }
  });
  if (!findings.length) lines.push('No findings were recorded.', '');
  const a = extra?.activity;
  if (a) lines.push('## What the scanner did', '', `${a.toolCalls !== null ? `${a.toolCalls} commands and requests` : ''}${a.toolCalls !== null && a.wallSeconds !== null ? ' over ' : ''}${a.wallSeconds !== null ? `${a.wallSeconds} seconds` : ''}.`, '');
  const c = extra?.commands;
  if (c?.items.length) {
    const shown = c.items.slice(0, MAX_LISTED);
    lines.push(`The commands its agents ran, oldest first (${shown.length < c.total ? `the first ${shown.length} of ${c.total}; ` : ''}the full text and what each command printed are in activity.json). These lines were written by an AI model and are not verified.`, '');
    shown.forEach((x, i) => lines.push(`${i + 1}. ${x.at ? `${x.at.slice(11, 19)} ` : ''}${span(x.tool || 'command')}${x.failed ? ' (failed)' : ''} ${span(oneLine(x.command, 160))}`));
    lines.push('');
  }
  if (extra?.report) lines.push('## Scanner report', '', 'The scanner\'s own report, as plain text. It was written by an AI model from what the site returned and is not verified.', '', fenced(extra.report), '');
  return lines.join('\n');
}
