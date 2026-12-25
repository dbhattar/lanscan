/**
 * Saved scan reports on disk (the folders writeResults makes), for the UI to list, read, export and delete. The folder name is the id and is checked against a
 * fixed pattern, so an id from the browser can never name another path; a symbolic link is never followed or removed through; and every read is size-bounded.
 */
import { lstatSync, readFileSync, readdirSync, rmSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { devicesFrom } from './devices.js';

export const ID = /^\d{8}-\d{6}-[0-9a-f]{6}$/;
const MAX_READ = 20 * 1024 * 1024;
export const EXPORTS = Object.freeze({
  md: { file: 'report.md', type: 'text/markdown; charset=utf-8' },
  json: { file: 'findings.json', type: 'application/json; charset=utf-8' },
  activity: { file: 'activity.json', type: 'application/json; charset=utf-8' },
  scanner: { file: 'scanner-report.txt', type: 'text/plain; charset=utf-8' },
});

function dirOf(base, id) {
  if (typeof id !== 'string' || !ID.test(id)) return null;
  const p = join(resolve(base), id);
  try { const st = lstatSync(p); return st.isDirectory() && !st.isSymbolicLink() ? p : null; } catch { return null; }
}
function readJson(p) {
  try { const st = lstatSync(p); if (!st.isFile() || st.isSymbolicLink() || st.size > MAX_READ) return null; return JSON.parse(readFileSync(p, 'utf8')); } catch { return null; }
}

/** [{ id, run, counts }] newest first; a folder without a readable run.json is skipped. */
export function listReports(base) {
  let names; try { names = readdirSync(resolve(base)); } catch { return []; }
  const out = [];
  for (const id of names.filter((n) => ID.test(n)).sort().reverse().slice(0, 500)) {
    const d = dirOf(base, id); if (!d) continue;
    const run = readJson(join(d, 'run.json')); if (run === null || typeof run !== 'object') continue;
    const f = readJson(join(d, 'findings.json'));
    out.push({ id, run, counts: f?.summary ?? null, findings: Array.isArray(f?.findings) ? f.findings.length : 0 });
  }
  return out;
}

/** The whole report as data, or null when the id is not a report. */
export function readReport(base, id) {
  const d = dirOf(base, id); if (!d) return null;
  const run = readJson(join(d, 'run.json')); if (run === null) return null;
  const f = readJson(join(d, 'findings.json')); const a = readJson(join(d, 'activity.json')); const dev = readJson(join(d, 'devices.json'));
  return { id, run, summary: f?.summary ?? null, findings: Array.isArray(f?.findings) ? f.findings : [], notice: f?.notice ?? '', activity: a ?? null, devices: Array.isArray(dev?.devices) ? dev.devices : devicesFrom({ commands: Array.isArray(a?.commands) ? a.commands : [], findings: Array.isArray(f?.findings) ? f.findings : [] }), hasScannerReport: statSyncOk(join(d, 'scanner-report.txt')) };
}
const statSyncOk = (p) => { try { return statSync(p).isFile(); } catch { return false; } };

/** { body, type, name } for one export kind, or null. */
export function exportReport(base, id, kind) {
  const d = dirOf(base, id); if (!d || typeof kind !== 'string' || !Object.hasOwn(EXPORTS, kind)) return null;
  const { file, type } = EXPORTS[kind];
  try { const p = join(d, file); const st = lstatSync(p); if (!st.isFile() || st.isSymbolicLink() || st.size > MAX_READ) return null; return { body: readFileSync(p), type, name: `lanscan-${id}-${file}` }; } catch { return null; }
}

/** Removes one report folder. True when it existed and is gone. */
export function deleteReport(base, id) {
  const d = dirOf(base, id); if (!d) return false;
  try { rmSync(d, { recursive: true, force: true }); return true; } catch { return false; }
}
