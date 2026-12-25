// The files a run leaves behind, in one folder that only the person can read:
//   report.md           what was found, what the scanner did, and the scanner's own report (in a fence), as Markdown
//   findings.json       the same findings as data
//   scanner-report.txt  the scanner's own report as plain text
//   activity.json       every command the scanner ran, with what it printed (masked, bounded), when ARTEX's command list could be read
//   devices.json        the devices the scan saw (address, guessed kind, open ports, which findings are about them), for the UI's graph
//   run.json            what was asked and how it ended (targets, depth, model host, tokens used; never the key)
import { chmodSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { exportJson, exportMarkdown } from './findings.js';

export function stamp(d = new Date()) { return d.toISOString().replace(/[-:]/g, '').replace(/\..*$/, '').replace('T', '-'); }

/** Writes the files and returns the folder. `run` is the result of scan.js's runScan. */
export function writeResults(baseDir, run) {
  const dir = join(baseDir, `${stamp(new Date(run.finishedAt))}-${run.id}`);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
  const scan = { id: run.id, domain: run.targetsText, profile: run.depthLabel, status: run.status, reason: run.reason, startedAt: run.startedAt, finishedAt: run.finishedAt };
  const extra = { report: run.report, activity: run.activity, commands: run.commands ?? null };
  const put = (name, text) => writeFileSync(join(dir, name), text, { mode: 0o600 });
  put('report.md', exportMarkdown(scan, run.findings, extra));
  put('findings.json', exportJson(scan, run.findings, extra));
  if (run.devices) put('devices.json', `${JSON.stringify({ notice: 'Devices are worked out from what the scanner printed. The kind of each device is a guess.', devices: run.devices }, null, 2)}\n`);
  if (run.report) put('scanner-report.txt', `${run.report}\n`);
  if (run.commands) put('activity.json', `${JSON.stringify({ notice: 'Written by AI agents and by the scanned devices; not verified. Credential-like values are masked on a best-effort basis.', total: run.commands.total, shown: run.commands.items.length, commands: run.commands.items }, null, 2)}\n`);
  put('run.json', `${JSON.stringify({
    id: run.id, status: run.status, reason: run.reason, targets: run.targetsText, excluded: run.excludesText, depth: run.depth, minutes: run.minutes, raw: run.raw,
    model: run.model, modelHost: run.modelHost, tokens: run.usage, modelUsage: run.modelUsage ?? null, advice: run.advice ? { answered: run.advice.answered, tokens: run.advice.tokens, error: run.advice.error ?? null } : null, startedAt: new Date(run.startedAt).toISOString(), finishedAt: new Date(run.finishedAt).toISOString(),
  }, null, 2)}\n`);
  return dir;
}
