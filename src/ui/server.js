/**
 * The local web UI's server (`lanscan ui`). It is a program on the person's own computer that can start scanners, read saved keys' effects and delete
 * reports, so it is built as if a hostile web page, a hostile device and another user of the machine were all trying to reach it:
 *  - it listens on 127.0.0.1 only; a request whose Host header is not 127.0.0.1:PORT or localhost:PORT is refused (DNS rebinding);
 *  - every /api call needs the launch token in the x-lanscan-token header (printed in the URL's #fragment, which a browser never sends to a server); a custom
 *    header cannot be sent cross-site without a CORS pre-flight, and this server never answers one;
 *  - a request with an Origin header must name this server; a body must be JSON, at most 64 KB; ids are matched against fixed patterns;
 *  - the page is served with a CSP that allows only its own files (no inline script, no framing, no outside connection);
 *  - the API key can be saved but never read back; errors are short fixed messages with no stack, path, key or device text;
 *  - one scan at a time, and starting one needs the typed confirmation sentence in the body.
 */
import { createServer } from 'node:http';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { addAdvice } from '../advisor.js';
import { ArtexClient } from '../artex.js';
import { CONFIRM, ConfigError } from '../config.js';
import { devicesFrom } from '../devices.js';
import { sanitiseCommands, sanitiseFindings } from '../findings.js';
import { localNetworks } from '../lan.js';
import { mitigationFor } from '../mitigations.js';
import { deleteReport, exportReport, listReports, readReport } from '../reports.js';
import { writeResults } from '../report.js';
import { IMAGES, planOf, runScan } from '../scan.js';
import { forgetSettings, llmFromSettings, publicSettings, saveSettings } from '../settings.js';
import { DEPTHS } from '../task.js';
import { TargetError, parseTargets } from '../targets.js';
import { makeBudgetReader } from '../budget.js';

const WEB = join(dirname(fileURLToPath(import.meta.url)), 'web');
export const MAX_BODY = 64 * 1024;
const STATIC = Object.freeze({
  '/': ['index.html', 'text/html; charset=utf-8'], '/app.js': ['app.js', 'text/javascript; charset=utf-8'], '/app.css': ['app.css', 'text/css; charset=utf-8'],
});
export const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const SECURITY = Object.freeze({ 'content-security-policy': CSP, 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer', 'cross-origin-resource-policy': 'same-origin' });
const isPlain = (o) => o !== null && typeof o === 'object' && !Array.isArray(o);

class HttpError extends Error { constructor(status, message) { super(message); this.status = status; } }

const whole = (v, name, lo, hi) => { if (v === undefined || v === null || v === '') return undefined; if (!Number.isInteger(v) || v < lo || v > hi) throw new HttpError(400, `${name} must be a whole number from ${lo} to ${hi}.`); return v; };
const strings = (v, name, max) => {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.length > max || v.some((x) => typeof x !== 'string' || x.length > 64)) throw new HttpError(400, `${name} must be a list of at most ${max} short texts.`);
  return v.map((x) => x.trim()).filter(Boolean);
};

/** The one scan the UI runs, and what the page shows about it. */
function createScanManager({ docker, reportsDir, env, runner, advise, makeArtex, makeBudget, now, pollMs }) {
  let st = { phase: 'idle' };
  let abort = null;
  const MAXLOG = 60;
  const view = () => {
    if (st.phase === 'idle') return { phase: 'idle' };
    const { commands, ...rest } = st;
    const items = [...(commands?.values() ?? [])].sort((a, b) => a.at.localeCompare(b.at));
    return { ...rest, findings: (st.findings ?? []).map((f) => ({ ...f, mitigation: mitigationFor(f) })), activity: items.slice(-150), activityCount: items.length, activityTotal: st.activityTotal ?? items.length };
  };
  const log = (s) => { st.log = [...(st.log ?? []), String(s).slice(0, 300)].slice(-MAXLOG); };

  async function start(body) {
    if (!['idle', 'done', 'failed'].includes(st.phase)) throw new HttpError(409, 'A scan is already running.');
    if (!isPlain(body)) throw new HttpError(400, 'The request must be an object.');
    if (body.confirm !== CONFIRM) throw new HttpError(400, 'Type the confirmation sentence to start.');
    const depth = body.depth ?? 'standard';
    if (typeof depth !== 'string' || !Object.hasOwn(DEPTHS, depth)) throw new HttpError(400, 'The depth must be quick, standard or deep.');
    if (body.raw !== undefined && typeof body.raw !== 'boolean') throw new HttpError(400, 'raw must be true or false.');
    if (body.advice !== undefined && typeof body.advice !== 'boolean') throw new HttpError(400, 'advice must be true or false.');
    const targets = strings(body.targets, 'targets', 20); const excludes = strings(body.excludes, 'excludes', 20);
    if (!targets.length) throw new HttpError(400, 'Add at least one address or range to scan.');
    let parsed; try { parsed = parseTargets(targets, excludes); } catch (e) { if (e instanceof TargetError) throw new HttpError(400, e.message); throw e; }
    const llm = (() => { try { return llmFromSettings(env); } catch (e) { if (e instanceof ConfigError) throw new HttpError(400, e.message); throw e; } })();
    const plan = planOf({ parsed, depth, minutes: whole(body.minutes, 'minutes', 5, 480), budget: whole(body.budget, 'budget', 10_000, 100_000_000), llm, raw: body.raw === true });
    try { await docker.version(); } catch { throw new HttpError(409, 'Docker is not running or not installed. Start Docker and try again.'); }
    if (!(await docker.hasImage(IMAGES.scanner))) throw new HttpError(409, 'The scanner image is not built yet. Run: lanscan setup');

    abort = new AbortController();
    st = { phase: 'starting', startedAt: now(), plan: { targets: plan.targetsText, excludes: plan.excludesText, depth: plan.depthLabel, minutes: plan.minutes, budget: plan.budget, model: llm.model, host: llm.provider, total: plan.total, raw: plan.raw }, log: [], progress: null, devices: [], findings: [], commands: new Map(), advice: body.advice !== false };
    const mine = st;
    const live = async ({ artex, task }) => {
      if (st !== mine) return;
      mine.phase = 'running';
      const f = sanitiseFindings(await artex.findings(task.id)); mine.findings = f;
      let raw = await artex.recentCommands(task.id);
      // Each poll reads the newest 50. When more than that came in since the last poll (a fast sweep), read the older pages too, so no command is skipped.
      for (let page = 1; raw && page < 6 && raw.total - (mine.seenTotal ?? 0) > raw.commands.length; page += 1) {
        const more = await artex.recentCommands(task.id, page);
        if (!more || more.commands.length === 0) break;
        raw = { commands: [...raw.commands, ...more.commands], total: raw.total };
      }
      if (raw) {
        mine.seenTotal = raw.total;
        const c = sanitiseCommands(raw);
        for (const it of c.items) { const k = `${it.at}|${it.worker}|${it.command}`; if (!mine.commands.has(k) && mine.commands.size < 1000) mine.commands.set(k, it); }
        mine.activityTotal = c.total;
      }
      mine.devices = devicesFrom({ commands: [...mine.commands.values()], findings: f, targets: plan.targets });
    };
    (async () => {
      try {
        const run = await runner(plan, { docker, makeArtex, makeBudget, progress: (s) => { if (st === mine) mine.progress = s; }, log: (s) => { if (st === mine) { if (/^Collecting/.test(s)) mine.phase = 'collecting'; log(s); } }, signal: abort.signal, onPoll: live, pollMs });
        if (st !== mine) return;
        if (run.findings.length && body.advice !== false) {
          mine.phase = 'advising'; log('Writing mitigation steps for each finding…');
          run.advice = await advise(run.findings, llm, { signal: abort.signal });
        }
        const dir = writeResults(reportsDir, run);
        mine.reportId = basename(dir); mine.reason = run.reason; mine.status = run.status; mine.usage = run.usage;
        if (run.devices) mine.devices = run.devices;
        mine.findings = run.findings; mine.phase = run.status === 'failed' ? 'failed' : 'done';
        if (run.status === 'failed') mine.error = `The scan did not finish (${run.reason ?? 'unknown'}).`;
      } catch { if (st === mine) { mine.phase = 'failed'; mine.error = 'The scan could not be completed.'; } }
    })();
    return { ok: true };
  }
  function cancel() {
    if (!['starting', 'running', 'collecting', 'advising'].includes(st.phase)) throw new HttpError(409, 'No scan is running.');
    abort?.abort(); log('Stopping…'); return { ok: true };
  }
  return { start, cancel, view, busy: () => ['starting', 'running', 'collecting', 'advising'].includes(st.phase) };
}

/**
 * Returns { server, token, listen(port) }. Everything outside the process is injectable so the tests run it with a fake Docker and a fake scan.
 */
export function createUi({ docker, reportsDir, env = process.env, runner = runScan, advise = addAdvice, makeArtex = (port) => new ArtexClient({ port }), makeBudget = makeBudgetReader, interfaces, now = Date.now, pollMs = 3000, token = randomBytes(32).toString('hex'), version = '' } = {}) {
  const scans = createScanManager({ docker, reportsDir, env, runner, advise, makeArtex, makeBudget, now, pollMs });
  const files = new Map(Object.entries(STATIC).map(([p, [f, t]]) => [p, { body: readFileSync(join(WEB, f)), type: t }]));
  const tokenBuf = Buffer.from(token);
  let port = 0; let lastTest = 0; let dockerCache = { at: 0, v: null };

  const okToken = (h) => { const b = Buffer.from(typeof h === 'string' ? h : ''); return b.length === tokenBuf.length && timingSafeEqual(b, tokenBuf); };
  const send = (res, status, body, type = 'application/json; charset=utf-8', extra = {}) => {
    const buf = Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
    res.writeHead(status, { 'content-type': type, 'content-length': buf.length, 'cache-control': 'no-store', ...SECURITY, ...extra }); res.end(buf);
  };
  const readBody = (req) => new Promise((resolve, reject) => {
    const type = String(req.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
    if (type !== 'application/json') return reject(new HttpError(415, 'The body must be JSON.'));
    const chunks = []; let n = 0;
    req.on('data', (c) => { n += c.length; if (n > MAX_BODY) { if (n - c.length <= MAX_BODY) reject(new HttpError(413, 'The request is too big.')); } else chunks.push(c); });
    req.on('end', () => { try { const j = JSON.parse(Buffer.concat(chunks).toString() || 'null'); resolve(j); } catch { reject(new HttpError(400, 'The body is not valid JSON.')); } });
    req.on('error', () => reject(new HttpError(400, 'The request could not be read.')));
  });

  async function status() {
    if (now() - dockerCache.at > 5000) {
      let dockerOk = false; let imageOk = false;
      try { await docker.version(); dockerOk = true; imageOk = await docker.hasImage(IMAGES.scanner); } catch { /* shown as not running */ }
      dockerCache = { at: now(), v: { docker: dockerOk, image: imageOk } };
    }
    return { version, ...dockerCache.v, networks: localNetworks(interfaces).map((n) => n.text), confirm: CONFIRM, depths: Object.fromEntries(Object.entries(DEPTHS).map(([k, d]) => [k, { label: d.label, minutes: d.minutes, tokens: d.tokens }])), busy: scans.busy() };
  }

  async function testModel() {
    if (now() - lastTest < 5000) throw new HttpError(429, 'Wait a few seconds before testing again.');
    lastTest = now();
    let llm; try { llm = llmFromSettings(env); } catch (e) { throw new HttpError(400, e instanceof ConfigError ? e.message : 'The settings are not usable.'); }
    try {
      const r = await fetch(`${llm.baseUrl}/chat/completions`, { method: 'POST', redirect: 'error', headers: { 'content-type': 'application/json', ...(llm.key === 'not-needed' ? {} : { authorization: `Bearer ${llm.key}` }) }, body: JSON.stringify({ model: llm.model, max_tokens: 1, messages: [{ role: 'user', content: 'ok' }] }), signal: AbortSignal.timeout(20_000) });
      return { ok: r.ok, status: r.status, message: r.ok ? 'The model service answered.' : r.status === 401 || r.status === 403 ? 'The model service refused the key (or the spend limit is reached).' : `The model service answered ${r.status}.` };
    } catch { return { ok: false, status: 0, message: 'The model service could not be reached.' }; }
  }

  async function api(req, res, url) {
    const m = req.method; const p = url.pathname;
    const only = (...ms) => { if (!ms.includes(m)) throw new HttpError(405, 'That method is not allowed here.'); };
    if (p === '/api/status') { only('GET'); return send(res, 200, await status()); }
    if (p === '/api/settings') {
      if (m === 'GET') return send(res, 200, publicSettings(env));
      if (m === 'PUT') { try { return send(res, 200, saveSettings(await readBody(req), env)); } catch (e) { if (e instanceof ConfigError) throw new HttpError(400, e.message); throw e; } }
      if (m === 'DELETE') { forgetSettings(env); return send(res, 200, publicSettings(env)); }
      only('GET', 'PUT', 'DELETE');
    }
    if (p === '/api/settings/test') { only('POST'); return send(res, 200, await testModel()); }
    if (p === '/api/scan') { only('GET'); return send(res, 200, scans.view()); }
    if (p === '/api/scan/start') { only('POST'); return send(res, 202, await scans.start(await readBody(req))); }
    if (p === '/api/scan/cancel') { only('POST'); return send(res, 200, scans.cancel()); }
    if (p === '/api/reports') { only('GET'); return send(res, 200, { reports: listReports(reportsDir) }); }
    let mm = /^\/api\/reports\/([^/]{1,40})$/.exec(p);
    if (mm) {
      if (m === 'GET') { const r = readReport(reportsDir, mm[1]); if (!r) throw new HttpError(404, 'No such report.'); return send(res, 200, r); }
      if (m === 'DELETE') { if (scans.busy()) throw new HttpError(409, 'A scan is running; wait for it to finish.'); if (!deleteReport(reportsDir, mm[1])) throw new HttpError(404, 'No such report.'); return send(res, 200, { ok: true }); }
      only('GET', 'DELETE');
    }
    mm = /^\/api\/reports\/([^/]{1,40})\/export\/([a-z]{1,10})$/.exec(p);
    if (mm) { only('GET'); const x = exportReport(reportsDir, mm[1], mm[2]); if (!x) throw new HttpError(404, 'No such report or file.'); return send(res, 200, x.body, x.type, { 'content-disposition': `attachment; filename="${x.name}"` }); }
    throw new HttpError(404, 'Not found.');
  }

  const server = createServer(async (req, res) => {
    try {
      const host = String(req.headers.host ?? '').toLowerCase();
      if (host !== `127.0.0.1:${port}` && host !== `localhost:${port}`) throw new HttpError(403, 'Not allowed.');
      const origin = req.headers.origin;
      if (origin !== undefined && origin !== `http://127.0.0.1:${port}` && origin !== `http://localhost:${port}`) throw new HttpError(403, 'Not allowed.');
      const url = new URL(req.url ?? '/', `http://127.0.0.1:${port}`);
      if (url.pathname.startsWith('/api/')) {
        if (!okToken(req.headers['x-lanscan-token'])) throw new HttpError(401, 'Not signed in. Open the address lanscan printed.');
        return await api(req, res, url);
      }
      if (req.method !== 'GET' && req.method !== 'HEAD') throw new HttpError(405, 'That method is not allowed here.');
      const f = files.get(url.pathname);
      if (!f) throw new HttpError(404, 'Not found.');
      return send(res, 200, f.body, f.type);
    } catch (e) {
      const status = e instanceof HttpError ? e.status : 500;
      send(res, status, { error: e instanceof HttpError ? e.message : 'Something went wrong.' }, 'application/json; charset=utf-8', status === 413 ? { connection: 'close' } : {});
      if (status === 413) res.once('finish', () => req.destroy()); // the rest of an oversized body is not read
    }
  });
  server.requestTimeout = 30_000; server.headersTimeout = 10_000; server.maxHeadersCount = 50;

  return {
    server, token,
    listen: (want = 0) => new Promise((resolve, reject) => { server.once('error', reject); server.listen(want, '127.0.0.1', () => { port = server.address().port; resolve(port); }); }),
    close: () => new Promise((r) => server.close(r)),
    url: () => `http://127.0.0.1:${port}/#token=${token}`,
  };
}
