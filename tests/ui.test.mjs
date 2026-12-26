// The web interface: the device reader, the saved settings, the report store, and the server from the outside (each defence has a test that fails without it).
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { classify, devicesFrom, MAX_DEVICES } from '../src/devices.js';
import { sanitiseCommands, sanitiseFindings } from '../src/findings.js';
import { ConfigError, CONFIRM } from '../src/config.js';
import { deleteReport, exportReport, listReports, readReport } from '../src/reports.js';
import { forgetSettings, llmFromSettings, loadSettings, publicSettings, saveSettings } from '../src/settings.js';
import { CSP, MAX_BODY, createUi } from '../src/ui/server.js';
import { main } from '../src/cli.js';
import { parseTargets } from '../src/targets.js';
import { DEVICE_OUTPUT, fakeDocker, scriptedRunner, seedReport } from './ui-fixtures.mjs';

// Temporary folders use a prefix other than lanscan- (tests/scan.test.mjs fails on any new lanscan-* folder, and test files run in parallel) and are removed at the end.
const made = [];
const tmp = (p = 'uitest-') => { const d = mkdtempSync(join(tmpdir(), p)); made.push(d); return d; };
after(() => { for (const d of made) rmSync(d, { recursive: true, force: true }); });
const SECRET = 'sk-ui-test-0123456789abcdefSECRET';
const NET = parseTargets(['192.168.1.0/24']).targets;

/* ---------- devices ---------- */
test('devices are read from nmap and other tool output, kept to the scanned networks, and typed by ports and words', () => {
  const ds = devicesFrom({ commands: [{ command: 'nmap', output: DEVICE_OUTPUT.join('') }, { command: 'fping', output: '192.168.1.200 is alive\n8.8.8.8 is alive\n10.9.9.9 is alive' }], targets: NET });
  const by = Object.fromEntries(ds.map((d) => [d.ip, d]));
  assert.equal(by['192.168.1.1'].kind, 'router'); assert.equal(by['192.168.1.27'].kind, 'printer'); assert.equal(by['192.168.1.40'].kind, 'nas'); assert.equal(by['192.168.1.55'].kind, 'camera');
  assert.equal(by['192.168.1.60'].kind, 'media'); assert.equal(by['192.168.1.71'].kind, 'phone'); assert.equal(by['192.168.1.80'].kind, 'server'); assert.equal(by['192.168.1.90'].kind, 'iot');
  assert.equal(by['192.168.1.200'].kind, 'unknown', 'alive with nothing else known');
  assert.ok(!by['8.8.8.8'] && !by['10.9.9.9'], 'a public address, or a private one outside the scan, never becomes a node');
  assert.deepEqual(by['192.168.1.27'].ports.map((p) => p.port), [80, 631, 9100]); assert.equal(by['192.168.1.27'].mac, '3C:2A:F4:AA:BB:CC');
  assert.deepEqual(ds.map((d) => d.ip), [...ds.map((d) => d.ip)].sort((a, b) => a.split('.')[3] - b.split('.')[3]), 'sorted by address');
});
test('a finding marks its device with the worst severity, and adds a device the scan only mentioned in a finding', () => {
  const f = (severity, assets) => ({ severity, name: 'n', vulnclass: 'c', assets });
  const ds = devicesFrom({ commands: [], findings: [f('low', ['192.168.1.5']), f('high', ['http://192.168.1.5:8080/x']), f('info', ['203.0.113.9'])], targets: NET });
  assert.equal(ds.length, 1); assert.equal(ds[0].worst, 'high'); assert.deepEqual(ds[0].findings, [0, 1]);
});
test('hostile device output cannot add nodes, change types of other hosts, or blow up the reader', () => {
  const evil = `Nmap scan report for 192.168.1.9\nHost is up.\n| http-title: Nmap scan report for 192.168.1.250\n| <script>alert(1)</script> printer\n${'9'.repeat(5000)}/tcp open x\n99999/tcp open y\n0/tcp open z\n`;
  const ds = devicesFrom({ commands: [{ command: 'x', output: evil }], targets: NET });
  assert.deepEqual(ds.map((d) => d.ip), ['192.168.1.9']); assert.equal(ds[0].ports.length, 0, 'out-of-range ports are dropped');
  const many = Array.from({ length: 600 }, (_, i) => `192.168.${i % 2 ? 1 : 2}.${i % 250 + 1} is alive`).join('\n');
  assert.ok(devicesFrom({ commands: [{ command: 'fping', output: many }], targets: null }).length <= MAX_DEVICES);
  assert.equal(devicesFrom({ commands: [{ output: null }, null, 5].filter((x) => x && typeof x === 'object'), findings: [null].filter(Boolean) }).length, 0);
  assert.equal(classify([], 'zzz', false), 'unknown'); assert.equal(classify([9100], '', false), 'printer'); assert.equal(classify([53], '', true), 'router'); assert.equal(classify([53], '', false), 'unknown');
});

/* ---------- settings ---------- */
test('settings are saved in a file only the owner can read, the key is never given back, and a missing key keeps the old one', () => {
  const home = tmp(); const env = { LANSCAN_HOME: home };
  const pub = saveSettings({ provider: 'openrouter', model: 'a/b-1', key: SECRET }, env);
  assert.equal(pub.keySource, 'saved'); assert.equal(pub.saved, true); assert.ok(!JSON.stringify(pub).includes(SECRET));
  const file = join(home, 'settings.json');
  assert.equal(statSync(file).mode & 0o777, 0o600); assert.equal(statSync(home).mode & 0o777, 0o700);
  assert.ok(!JSON.stringify(publicSettings(env)).includes(SECRET));
  saveSettings({ provider: 'openrouter', model: 'a/b-2' }, env);
  assert.equal(loadSettings(env).key, SECRET, 'no new key: the old one stays'); assert.equal(loadSettings(env).model, 'a/b-2');
  assert.equal(llmFromSettings(env).key, SECRET); assert.equal(llmFromSettings(env).baseUrl, 'https://openrouter.ai/api/v1');
  saveSettings({ provider: 'openrouter', model: 'a/b-2', clearKey: true }, { ...env, LANSCAN_API_KEY: 'from-env-0123456789' });
  assert.equal(loadSettings(env).key, ''); assert.equal(llmFromSettings({ ...env, LANSCAN_API_KEY: 'from-env-0123456789' }).key, 'from-env-0123456789', 'the environment is the fallback');
  forgetSettings(env); assert.ok(!existsSync(file)); assert.equal(publicSettings(env).saved, false);
});
test('hostile settings are refused with a clear message and nothing is written', () => {
  const home = tmp(); const env = { LANSCAN_HOME: home };
  const bad = [null, [], 'x', { provider: 'nope', model: 'm' }, { provider: 'openai', model: '' }, { provider: 'openai', model: 'a b' }, { provider: 'openai', model: 'm', key: 'has space in it' + ' x'.repeat(3) },
    { provider: 'custom', baseUrl: 'http://example.com/v1', model: 'm', key: SECRET }, { provider: 'custom', baseUrl: 'https://user:pw@example.com/v1', model: 'm', key: SECRET }, { provider: 'custom', baseUrl: 'file:///etc/passwd', model: 'm' },
    { provider: 'openai', model: 'm', key: 7 }, { provider: 'openai', model: 'm', key: SECRET, clearKey: 'yes' }, { provider: {}, model: 'm' }, { provider: 'openai', model: 'm'.repeat(500), key: SECRET }];
  for (const b of bad) assert.throws(() => saveSettings(b, env), ConfigError, JSON.stringify(b)?.slice(0, 60));
  assert.ok(!existsSync(join(home, 'settings.json')));
  assert.doesNotThrow(() => saveSettings({ provider: 'custom', baseUrl: 'http://192.168.1.50:11434/v1', model: 'llama3' }, env), 'a local model needs no key');
  writeFileSync(join(home, 'settings.json'), 'x'.repeat(20000)); assert.deepEqual(loadSettings(env), {}, 'an oversized or broken file is empty');
});

/* ---------- reports on disk ---------- */
test('reports are listed, read, exported and deleted only by an exact id inside the reports folder; links and look-alike names are refused', () => {
  const base = tmp(); const dir = seedReport(base, { id: 'abc123', finishedAt: Date.UTC(2026, 11, 25, 10, 0, 0) });
  const id = dir.split('/').pop();
  assert.equal(listReports(base).length, 1); assert.equal(listReports(base)[0].id, id); assert.equal(listReports(base)[0].findings, 2);
  const r = readReport(base, id); assert.equal(r.findings.length, 2); assert.ok(r.findings[0].advice && r.findings[0].mitigation); assert.equal(r.devices.length, 9); assert.equal(r.hasScannerReport, true);
  for (const bad of ['..', '../x', `${id}/..`, `${id}/../${id}`, '/etc', '', 'abc', '20261225-100000-ZZZZZZ', `${id}\u0000`, null, undefined, 5, {}, `${id}%2f..`]) {
    assert.equal(readReport(base, bad), null, String(bad)); assert.equal(exportReport(base, bad, 'md'), null); assert.equal(deleteReport(base, bad), false);
  }
  assert.equal(exportReport(base, id, '../../etc/passwd'), null); assert.equal(exportReport(base, id, 'constructor'), null, 'a prototype name is not an export kind');
  assert.match(exportReport(base, id, 'md').body.toString(), /# Scan of/); assert.equal(exportReport(base, id, 'md').name, `lanscan-${id}-report.md`);
  const outside = tmp('uitest-outside-'); writeFileSync(join(outside, 'run.json'), '{}'); writeFileSync(join(outside, 'precious.txt'), 'keep');
  symlinkSync(outside, join(base, '20261225-110000-aaaaaa'));
  assert.equal(readReport(base, '20261225-110000-aaaaaa'), null, 'a symbolic link is not a report'); assert.equal(deleteReport(base, '20261225-110000-aaaaaa'), false); assert.ok(existsSync(join(outside, 'precious.txt')));
  assert.equal(listReports(base).length, 1);
  assert.equal(deleteReport(base, id), true); assert.ok(!existsSync(dir)); assert.equal(deleteReport(base, id), false);
});
test('an old report without devices.json still gets a device list worked out from its activity', () => {
  const base = tmp(); const dir = seedReport(base, { id: 'a0d001' }); const id = dir.split('/').pop();
  rmSync(join(dir, 'devices.json')); assert.ok(!existsSync(join(dir, 'devices.json')));
  assert.ok(readReport(base, id).devices.length >= 5);
});

test('devices are also read from what the agents own scripts and common tools print: OPEN lines, http status lines, ip neigh, arp, masscan and nmap greppable output', () => {
  const out = (s) => ({ command: 'python3 sweep.py', output: s });
  const ds = devicesFrom({ targets: NET, commands: [
    out('OPEN 192.168.1.13:443\nOPEN 192.168.1.27:80\nOPEN 192.168.1.27:631\nOPEN 8.8.8.8:53\nOPEN 10.1.1.1:22\nDONE in 3.0s, 5 open'),
    out('== grabs/a.st: 401 https://192.168.1.14/\n== grabs/b.st: 000 http://192.168.1.15:80/\n== grabs/c.st: 200 http://192.168.1.16:8080/x'),
    out('=== https://192.168.1.17:443/ ===\ncode=200 size=5\n=== http://192.168.1.18:80/ ===\ncode=000 size=0'),
    out('192.168.1.20 dev eth0 lladdr aa:bb:cc:00:00:20 REACHABLE\n192.168.1.21 dev eth0 FAILED\n192.168.1.22 dev eth0 lladdr aa:bb:cc:00:00:22 FAILED\n? (192.168.1.23) at aa:bb:cc:00:00:23 on en0 ifscope [ethernet]'),
    out('Discovered open port 554/tcp on 192.168.1.30'),
    out('# Nmap 7.94 scan\nHost: 192.168.1.31 (cam.lan)\tStatus: Up\nHost: 192.168.1.31 (cam.lan)\tPorts: 554/open/tcp//rtsp///, 80/closed/tcp//http///'),
  ] });
  const by = Object.fromEntries(ds.map((d) => [d.ip, d])); const ports = (ip) => by[ip].ports.map((p) => p.port).join(',');
  assert.equal(ports('192.168.1.27'), '80,631'); assert.equal(by['192.168.1.27'].kind, 'printer'); assert.equal(ports('192.168.1.13'), '443');
  assert.equal(ports('192.168.1.14'), '443', 'a 401 is an answer'); assert.equal(ports('192.168.1.16'), '8080'); assert.equal(ports('192.168.1.17'), '443');
  assert.ok(!by['192.168.1.15'] && !by['192.168.1.18'], 'status 000 means no answer'); assert.ok(!by['192.168.1.21'] && !by['192.168.1.22'], 'a failed neighbour is not a device');
  assert.equal(by['192.168.1.20'].mac, 'AA:BB:CC:00:00:20'); assert.ok(by['192.168.1.23']); assert.equal(ports('192.168.1.30'), '554'); assert.equal(by['192.168.1.30'].kind, 'camera');
  assert.equal(ports('192.168.1.31'), '554'); assert.equal(by['192.168.1.31'].name, 'cam.lan'); assert.equal(by['192.168.1.31'].kind, 'camera');
  assert.ok(!by['8.8.8.8'] && !by['10.1.1.1'], 'outside the scanned networks is not a device');
});

test('a device named only in a fact an agent recorded (JSON, the address inside a sentence, a line over 300 characters) is a device, and a range or a guess is not', () => {
  const fact = JSON.stringify({ facts: [
    { summary: "SNMP default community 'public' exposed on HP JetDirect printer 192.168.1.27 (v1 only)", detail: 'x'.repeat(400), evidence: '192.168.1.27 [public] HP ETHERNET MULTI-ENVIRONMENT', confidence: 'observed', source: 'tool_output', outcome: 'verified', asset_ids: [4] },
    { summary: 'no SNMP responder in 192.168.64.0/24; maybe 192.168.1.99 too', evidence: 'none', confidence: 'observed' },
    { summary: 'the camera at 192.168.1.55 is probably there', evidence: 'guess', confidence: 'speculative' },
    { summary: 'outside: 8.8.8.8 and 10.5.5.5', evidence: '', confidence: 'observed' },
  ] });
  assert.ok(fact.length > 300);
  const ds = devicesFrom({ targets: NET, commands: [{ command: 'record_facts', output: `${fact}\nRun by: work#3\n{"ids":[7]}` }, { command: 'x', output: '{"facts": not json' }, { command: 'y', output: '{"facts":{"a":1}}' }] });
  assert.deepEqual(ds.map((d) => d.ip), ['192.168.1.27', '192.168.1.99'].sort());
  assert.equal(ds[0].kind, 'printer');
});

test('a device and its ports from an {"assets":[...]} record are read, including a long one that is cut in the shown output', () => {
  const asset = { assets: [
    { type: 'ip', ip: '192.168.1.1', open_ports: [{ port: 53, service: 'domain' }, { port: 80, service: 'http' }, { port: 5432, service: 'postgresql' }, { port: 57942, service: 'unknown' }, { port: 99999, service: 'bad' }, { port: 'x' }], description: 'Live host in 192.168.1.0/24 (likely gateway/router)' },
    { type: 'ip', ip: '192.168.1.2', open_ports: [{ port: 22, service: 'ssh' }] },
    { type: 'service', service_name: 'ssh', port: 22, ip: '192.168.1.3' },
    { type: 'ip', ip: '8.8.8.8', open_ports: [{ port: 53 }] }, { type: 'ip', ip: 'not an address' }, { type: 'ip', ip: 5 }, null, 'x',
    ...Array.from({ length: 80 }, (_, i) => ({ type: 'ip', ip: `192.168.1.${100 + i}`, open_ports: [{ port: 80, service: 'http' }], description: 'filler '.repeat(40) })),
  ] };
  const json = JSON.stringify(asset); assert.ok(json.length > 20_000, 'longer than the old 16,000 cap');
  const c = sanitiseCommands({ commands: [{ command: 'record_assets', tool: 'x', output: `${json}\nRun by: work#2`, created_at: '2026-12-25T10:00:00Z' }, { command: 'bad', tool: 'x', output: '{"assets": [oops', created_at: '2026-12-25T10:01:00Z' }, { command: 'shape', tool: 'x', output: '{"assets":"no"}', created_at: '2026-12-25T10:02:00Z' }], total: 3 });
  assert.ok(c.items[0].output.length <= 1600);
  const ds = devicesFrom({ commands: c.items, targets: NET }); const by = Object.fromEntries(ds.map((d) => [d.ip, d]));
  assert.equal(ds.length, 83); assert.equal(by['192.168.1.1'].ports.map((p) => p.port).join(','), '53,80,5432,57942'); assert.equal(by['192.168.1.1'].kind, 'router');
  assert.equal(by['192.168.1.2'].ports[0].service, 'ssh'); assert.equal(by['192.168.1.3'].ports[0].port, 22); assert.ok(by['192.168.1.179'], 'the last of a long record is read'); assert.ok(!by['8.8.8.8']);
});

test('one host is one device however its address is written or how often it appears; a finding lists each asset once; an octet over 255 is no address', () => {
  const ds = devicesFrom({ targets: NET, commands: [
    { command: 'a', output: 'OPEN 192.168.1.27:80\nOPEN 192.168.001.027:631\nOPEN 192.168.1.027:80\nOPEN 192.168.1.300:80\nOPEN 192.168.1.256:22' },
    { command: 'b', output: 'Nmap scan report for 192.168.1.27\nHost is up\n9100/tcp open jetdirect\n\n192.168.1.27 is alive' },
    { command: 'c', output: `{"assets":[{"type":"ip","ip":"192.168.1.27","open_ports":[{"port":80}]},{"type":"ip","ip":"192.168.01.27"}]}` },
  ], findings: [{ severity: 'low', name: 'n', vulnclass: 'v', assets: ['192.168.1.27', '192.168.01.27', '192.168.1.27'] }] });
  assert.deepEqual(ds.map((d) => d.ip), ['192.168.1.27']); assert.deepEqual(ds[0].ports.map((p) => p.port), [80, 631, 9100]); assert.deepEqual(ds[0].findings, [0], 'the finding is listed once');
  const f = sanitiseFindings([{ name: 'x', severity: 'low', assets: ['192.168.1.27', ' 192.168.1.27', 'HTTP://Host/', 'http://host/', 'other'] }]);
  assert.deepEqual(f[0].assets, ['192.168.1.27', 'HTTP://Host/', 'other']);
});

test('a long sweep output still gives every host: the shown output is cut at 1,500 characters but the device lines are read from the whole of it, and are not saved', () => {
  const output = Array.from({ length: 120 }, (_, i) => `OPEN 192.168.1.${100 + i}:80`).join('\n') + '\n' + 'x'.repeat(5000);
  const c = sanitiseCommands({ commands: [{ command: 'sweep', tool: 'Bash', output, created_at: '2026-12-25T10:00:00Z' }], total: 1 });
  assert.ok(c.items[0].output.length <= 1600, 'the shown output is short');
  assert.equal(devicesFrom({ commands: c.items, targets: NET }).length, 120);
  assert.ok(!JSON.stringify(c).includes('"scan"'), 'the device lines are not written into the activity file');
});

/* ---------- the server ---------- */
async function boot(over = {}) {
  const reportsDir = over.reportsDir ?? tmp('uitest-rep-'); const home = tmp('uitest-home-');
  const env = { LANSCAN_HOME: home, ...(over.env ?? {}) };
  saveSettings({ provider: 'openrouter', model: 'm-1', key: SECRET }, env);
  const advised = [];
  const app = createUi({ docker: over.docker ?? fakeDocker(), reportsDir, env, runner: over.runner ?? scriptedRunner({ stepMs: 5 }), advise: over.advise ?? (async (fs, llm) => { advised.push(llm); fs[0].advice = { steps: ['Do the thing.'], verify: 'Check.' }; return { answered: 1, tokens: 12 }; }), interfaces: () => ({ en0: [{ family: 'IPv4', address: '192.168.1.10', netmask: '255.255.255.0', internal: false }] }), pollMs: 5, ...(over.ui ?? {}) });
  const port = await app.listen(0); const base = `http://127.0.0.1:${port}`;
  const call = async (method, path, body, { headers = {}, auth = true, raw } = {}) => {
    const r = await fetch(base + path, { method, headers: { ...(auth ? { 'x-lanscan-token': app.token } : {}), ...(body !== undefined && raw === undefined ? { 'content-type': 'application/json' } : {}), ...headers }, body: raw ?? (body !== undefined ? JSON.stringify(body) : undefined) });
    const text = await r.text(); let json = null; try { json = JSON.parse(text); } catch { /* not json */ }
    return { status: r.status, json, text, headers: r.headers };
  };
  return { app, port, base, call, env, reportsDir, advised, home, close: () => app.close() };
}
const START = { targets: ['192.168.1.0/24'], depth: 'quick', confirm: CONFIRM };
const until = async (fn, ms = 5000) => { const end = Date.now() + ms; for (;;) { const v = await fn(); if (v) return v; if (Date.now() > end) throw new Error('timed out'); await new Promise((r) => setTimeout(r, 15)); } };
const rawRequest = (port, { path = '/api/status', method = 'GET', headers = {}, body }) => new Promise((resolve, reject) => { const r = request({ host: '127.0.0.1', port, path, method, headers }, (res) => { let t = ''; res.on('data', (c) => { t += c; }); res.on('end', () => resolve({ status: res.statusCode, text: t })); }); r.on('error', reject); r.end(body); });

test('the page is served with a strict policy and nothing in it can run inline code or load from outside', async () => {
  const b = await boot();
  try {
    const r = await b.call('GET', '/', undefined, { auth: false });
    assert.equal(r.status, 200); assert.equal(r.headers.get('content-security-policy'), CSP); assert.match(CSP, /script-src 'self'/); assert.ok(!/unsafe-inline|unsafe-eval|\*/.test(CSP)); assert.match(CSP, /frame-ancestors 'none'/);
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff'); assert.equal(r.headers.get('x-frame-options'), 'DENY'); assert.equal(r.headers.get('referrer-policy'), 'no-referrer');
    assert.ok(!/<script(?![^>]*\bsrc=)/i.test(r.text) && !/\son\w+=/i.test(r.text) && !/style=/i.test(r.text), 'no inline script, handler or style in the page');
    assert.ok(!/https?:\/\/(?!127\.0\.0\.1|www\.w3\.org)/.test(r.text), 'no outside address in the page');
    const js = (await b.call('GET', '/app.js', undefined, { auth: false })).text;
    assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function|setAttribute\('style'|\.srcdoc/.test(js), 'device text can only go in as text');
    assert.equal((await b.call('GET', '/app.css', undefined, { auth: false })).headers.get('content-type'), 'text/css; charset=utf-8');
    assert.equal((await b.call('GET', '/../package.json', undefined, { auth: false })).status, 404); assert.equal((await b.call('GET', '/src/ui/server.js', undefined, { auth: false })).status, 404);
    assert.equal((await b.call('POST', '/', {}, { auth: false })).status, 405);
  } finally { await b.close(); }
});

test('every API route refuses a missing or wrong token, a foreign Host, a foreign Origin, and a body that is not JSON, too big, or broken', async () => {
  const b = await boot();
  try {
    for (const [m, p] of [['GET', '/api/status'], ['GET', '/api/settings'], ['PUT', '/api/settings'], ['DELETE', '/api/settings'], ['POST', '/api/settings/test'], ['GET', '/api/scan'], ['POST', '/api/scan/start'], ['POST', '/api/scan/cancel'], ['GET', '/api/reports'], ['GET', '/api/reports/20261225-100000-abcdef'], ['DELETE', '/api/reports/20261225-100000-abcdef']]) {
      assert.equal((await b.call(m, p, m === 'GET' || m === 'DELETE' ? undefined : {}, { auth: false })).status, 401, `${m} ${p} without a token`);
      assert.equal((await b.call(m, p, m === 'GET' || m === 'DELETE' ? undefined : {}, { headers: { 'x-lanscan-token': 'a'.repeat(64) }, auth: false })).status, 401, `${m} ${p} wrong token`);
      assert.equal((await b.call(m, p, m === 'GET' || m === 'DELETE' ? undefined : {}, { headers: { 'x-lanscan-token': b.app.token.slice(1) }, auth: false })).status, 401, 'a prefix of the token is not the token');
    }
    assert.equal((await rawRequest(b.port, { headers: { host: 'evil.example', 'x-lanscan-token': b.app.token } })).status, 403, 'DNS rebinding: a foreign Host is refused even with the token');
    assert.equal((await rawRequest(b.port, { headers: { host: `127.0.0.1:${b.port + 1}`, 'x-lanscan-token': b.app.token } })).status, 403);
    assert.equal((await rawRequest(b.port, { path: '/', headers: { host: 'evil.example' } })).status, 403, 'also for the page');
    assert.equal((await b.call('GET', '/api/status', undefined, { headers: { origin: 'https://evil.example' } })).status, 403, 'a cross-site page cannot call the API');
    assert.equal((await b.call('GET', '/api/status', undefined, { headers: { origin: `http://127.0.0.1:${b.port}` } })).status, 200);
    assert.equal((await b.call('OPTIONS', '/api/status', undefined, { headers: { origin: 'https://evil.example', 'access-control-request-method': 'GET' } })).status, 403);
    const r = await b.call('GET', '/api/status', undefined, { headers: { origin: 'https://evil.example' } }); assert.ok(!r.headers.get('access-control-allow-origin'), 'never any CORS allowance');
    assert.equal((await b.call('PUT', '/api/settings', undefined, { raw: 'provider=openai&model=m', headers: { 'content-type': 'application/x-www-form-urlencoded' } })).status, 415, 'a form post is refused');
    assert.equal((await b.call('PUT', '/api/settings', undefined, { raw: '{"a":"' + 'x'.repeat(MAX_BODY + 10) + '"}', headers: { 'content-type': 'application/json' } })).status, 413);
    assert.equal((await b.call('PUT', '/api/settings', undefined, { raw: '{nope', headers: { 'content-type': 'application/json' } })).status, 400);
    assert.equal((await b.call('POST', '/api/scan/start', undefined, { raw: 'null', headers: { 'content-type': 'application/json' } })).status, 400);
    for (const [m, p] of [['POST', '/api/status'], ['GET', '/api/scan/start'], ['PATCH', '/api/settings'], ['PUT', '/api/reports']]) assert.equal((await b.call(m, p, m === 'GET' ? undefined : {})).status, 405, `${m} ${p}`);
    const nf = await b.call('GET', '/api/nothing'); assert.equal(nf.status, 404); assert.deepEqual(Object.keys(nf.json), ['error']);
  } finally { await b.close(); }
});

test('the API key is write-only: no response, page, error or file the browser can reach ever holds it', async () => {
  const b = await boot();
  try {
    const bodies = [];
    for (const [m, p, body] of [['GET', '/api/settings'], ['GET', '/api/status'], ['PUT', '/api/settings', { provider: 'openrouter', model: 'm-2' }], ['PUT', '/api/settings', { provider: 'openrouter', model: 'm-2', key: `${SECRET}-new` }], ['PUT', '/api/settings', { provider: 'nope', model: 'm', key: `${SECRET}-bad` }], ['GET', '/api/scan']]) bodies.push((await b.call(m, p, body)).text);
    const start = await b.call('POST', '/api/scan/start', { ...START, targets: ['8.8.8.8'] }); bodies.push(start.text);
    for (const t of bodies) assert.ok(!t.includes(SECRET), t.slice(0, 80));
    assert.ok(!(await b.call('GET', '/app.js', undefined, { auth: false })).text.includes(SECRET));
    assert.equal(loadSettings(b.env).key, `${SECRET}-new`, 'the new key was saved');
  } finally { await b.close(); }
});

test('starting a scan needs the typed sentence, valid private targets and a valid depth; the model settings come from the saved file', async () => {
  const b = await boot();
  try {
    const bad = [{ ...START, confirm: 'yes' }, { ...START, confirm: undefined }, { ...START, targets: [] }, { ...START, targets: ['8.8.8.8'] }, { ...START, targets: ['169.254.169.254'] }, { ...START, targets: ['localhost'] }, { ...START, targets: 'x' }, { ...START, targets: [5] },
      { ...START, depth: 'enormous' }, { ...START, depth: ['quick'] }, { ...START, minutes: 1 }, { ...START, minutes: '30' }, { ...START, budget: 5 }, { ...START, raw: 'yes' }, { ...START, advice: 1 }, { ...START, targets: Array(30).fill('10.0.0.1') }, { ...START, excludes: ['8.8.8.8'] }, [], 'x'];
    for (const body of bad) { const r = await b.call('POST', '/api/scan/start', body); assert.equal(r.status, 400, JSON.stringify(body)); assert.equal(typeof r.json.error, 'string'); assert.ok(r.json.error.length < 200 && !/at \w+ \(|node:|\/Users\//.test(r.json.error)); }
    assert.equal((await b.call('GET', '/api/scan')).json.phase, 'idle', 'nothing was started by any of them');
    assert.equal((await b.call('PUT', '/api/settings', { clearKey: true, provider: 'openrouter', model: 'm-1' })).status, 200);
    assert.equal((await b.call('POST', '/api/scan/start', START)).status, 400, 'no key anywhere: a clear refusal, not a started scan');
  } finally { await b.close(); }
});
test('Docker not running or the image missing is a clear refusal before anything starts', async () => {
  let b = await boot({ docker: fakeDocker({ async version() { throw new Error('down'); } }) });
  try { const r = await b.call('POST', '/api/scan/start', START); assert.equal(r.status, 409); assert.match(r.json.error, /Docker is not running/); assert.equal((await b.call('GET', '/api/status')).json.docker, false); } finally { await b.close(); }
  b = await boot({ docker: fakeDocker({ async hasImage() { return false; } }) });
  try { const r = await b.call('POST', '/api/scan/start', START); assert.equal(r.status, 409); assert.match(r.json.error, /lanscan setup/); } finally { await b.close(); }
});

test('more commands arriving between two polls than one page holds are all read: the live map shows every device, not only the newest 50 commands', async () => {
  let release; const gate = new Promise((r) => { release = r; });
  const b = await boot({ runner: scriptedRunner({ steps: 1, stepMs: 5, burst: 130, hold: async () => { await gate; } }) });
  try {
    assert.equal((await b.call('POST', '/api/scan/start', START)).status, 202);
    const live = await until(async () => { const v = (await b.call('GET', '/api/scan')).json; return v.devices?.length ? v : null; });
    assert.equal(live.devices.length, 138, 'nine from nmap plus 130 swept, one address in both'); release();
    await until(async () => (await b.call('GET', '/api/scan')).json.phase === 'done');
  } finally { release(); await b.close(); }
});

test('a scan runs start to finish through the API: live devices and findings with mitigations, one at a time, a saved report, advice with the saved key, and deletion refused meanwhile', async () => {
  let release; const gate = new Promise((r) => { release = r; });
  const b = await boot({ runner: scriptedRunner({ steps: 4, stepMs: 5, hold: async (i) => { if (i === 3) await gate; } }) });
  try {
    const r = await b.call('POST', '/api/scan/start', { ...START, excludes: ['192.168.1.99'] }); assert.equal(r.status, 202);
    assert.equal((await b.call('POST', '/api/scan/start', START)).status, 409, 'one scan at a time');
    const live = await until(async () => { const v = (await b.call('GET', '/api/scan')).json; return v.findings?.length && v.devices?.length >= 4 ? v : null; });
    assert.equal(live.phase, 'running'); assert.ok(live.findings[0].mitigation.steps.length >= 3, 'a live finding already has its fix'); assert.ok(live.activity.length >= 1); assert.equal(live.plan.model, 'm-1'); assert.equal(live.progress.budget, 1_050_000);
    assert.ok(live.devices.every((d) => /^192\.168\.1\./.test(d.ip)));
    seedReport(b.reportsDir, { id: 'bee001' }); const rid = listReports(b.reportsDir)[0].id;
    assert.equal((await b.call('DELETE', `/api/reports/${rid}`)).status, 409, 'no deleting while a scan runs');
    release();
    const done = await until(async () => { const v = (await b.call('GET', '/api/scan')).json; return v.phase === 'done' ? v : null; });
    assert.match(done.reportId, /^\d{8}-\d{6}-[0-9a-f]{6}$/); assert.equal(b.advised.length, 1); assert.equal(b.advised[0].key, SECRET, 'advice uses the saved key, inside this process only');
    const rep = (await b.call('GET', `/api/reports/${done.reportId}`)).json;
    assert.equal(rep.findings[0].advice.steps[0], 'Do the thing.'); assert.equal(rep.devices.length, 9); assert.equal(rep.run.id, 'abc123');
    assert.ok(!(await b.call('GET', `/api/reports/${done.reportId}`)).text.includes(SECRET));
    assert.equal((await b.call('POST', '/api/scan/start', START)).status, 202, 'a new scan can start once the last one is finished');
    await until(async () => (await b.call('GET', '/api/scan')).json.phase === 'done');
  } finally { release?.(); await b.close(); }
});
test('Stop ends the scan, is refused when none runs, and the advisor is skipped when the person turned it off', async () => {
  let release; const gate = new Promise((r) => { release = r; });
  const b = await boot({ runner: scriptedRunner({ steps: 6, stepMs: 5, hold: async (i) => { if (i === 2) await gate; } }) });
  try {
    assert.equal((await b.call('POST', '/api/scan/cancel', {})).status, 409);
    await b.call('POST', '/api/scan/start', { ...START, advice: false });
    await until(async () => (await b.call('GET', '/api/scan')).json.phase === 'running');
    assert.equal((await b.call('POST', '/api/scan/cancel', {})).status, 200); release();
    const v = await until(async () => { const x = (await b.call('GET', '/api/scan')).json; return ['done', 'failed'].includes(x.phase) ? x : null; });
    assert.equal(v.reason, 'cancelled'); assert.equal(b.advised.length, 0, 'advice off: no call'); assert.ok(v.reportId, 'what was found so far is saved');
  } finally { release?.(); await b.close(); }
});

test('reports through the API: list, read, export with a fixed file name, delete; hostile ids are the same 404 as a missing one and cannot reach other files', async () => {
  const b = await boot();
  try {
    const id = seedReport(b.reportsDir, { id: 'abc123' }).split('/').pop();
    assert.equal((await b.call('GET', '/api/reports')).json.reports[0].id, id);
    const x = await b.call('GET', `/api/reports/${id}/export/md`); assert.equal(x.status, 200); assert.equal(x.headers.get('content-disposition'), `attachment; filename="lanscan-${id}-report.md"`); assert.match(x.headers.get('content-type'), /text\/markdown/); assert.equal(x.headers.get('x-content-type-options'), 'nosniff');
    assert.equal((await b.call('GET', `/api/reports/${id}/export/json`)).status, 200); assert.equal((await b.call('GET', `/api/reports/${id}/export/passwd`)).status, 404);
    for (const p of ['/api/reports/..%2f..%2fetc%2fpasswd', '/api/reports/%2e%2e', '/api/reports/..', `/api/reports/${id}%2f..%2frun.json`, '/api/reports/20261225-100000-ffffff', `/api/reports/${id}/export/..%2f..%2frun.json`, '/api/reports/' + 'a'.repeat(100)]) {
      for (const m of ['GET', 'DELETE']) { const r = await b.call(m, p); assert.ok([404].includes(r.status), `${m} ${p} -> ${r.status}`); assert.deepEqual(Object.keys(r.json), ['error']); }
    }
    assert.ok(existsSync(join(b.reportsDir, id)), 'nothing was deleted by the hostile ids');
    assert.equal((await b.call('DELETE', `/api/reports/${id}`)).status, 200); assert.equal((await b.call('GET', `/api/reports/${id}`)).status, 404); assert.deepEqual(readdirSync(b.reportsDir), []);
  } finally { await b.close(); }
});
test('the model test is rate limited and never reports response text or the key', async () => {
  const b = await boot({ ui: { now: (() => { let t = 1_000_000; return () => (t += 1); })() } });
  try {
    const orig = globalThis.fetch; let seenAuth = '';
    globalThis.fetch = async (u, init) => { if (String(u).startsWith('https://openrouter.ai')) { seenAuth = init.headers.authorization; return new Response(`{"error":"bad key ${SECRET}"}`, { status: 401 }); } return orig(u, init); };
    try {
      const r = await b.call('POST', '/api/settings/test', {}); assert.equal(r.status, 200); assert.equal(r.json.ok, false); assert.match(r.json.message, /refused the key/); assert.ok(!r.text.includes(SECRET)); assert.equal(seenAuth, `Bearer ${SECRET}`);
      assert.equal((await b.call('POST', '/api/settings/test', {})).status, 429, 'a second test right away is refused');
    } finally { globalThis.fetch = orig; }
  } finally { await b.close(); }
});

/* ---------- the command ---------- */
test('lanscan ui starts the server on 127.0.0.1 only, prints a tokened address once, refuses a bad port, and stops on the signal', async () => {
  const out = []; const err = []; const calls = []; const ac = new AbortController();
  const ui = (o) => { calls.push(o); return { listen: async (p) => { calls.push({ port: p }); return 4321; }, url: () => 'http://127.0.0.1:4321/#token=abc', close: async () => { calls.push('closed'); } }; };
  const done = main(['ui', '--port', '4321', '--out', 'r'], { ui, out: (s) => out.push(s), err: (s) => err.push(s), docker: fakeDocker(), env: {}, cwd: tmp(), signal: ac.signal });
  await until(() => out.length); assert.match(out[0], /127\.0\.0\.1 port 4321 only/); assert.match(out[0], /#token=abc/); ac.abort();
  assert.equal(await done, 0); assert.ok(calls.includes('closed')); assert.deepEqual(calls[1], { port: 4321 });
  for (const port of ['abc', '-1', '70000', '1e3', ' 80']) assert.equal(await main(['ui', '--port', port], { ui, out: () => {}, err: (s) => err.push(s), docker: fakeDocker(), env: {}, cwd: tmp() }), 2, port);
  const real = createUi({ docker: fakeDocker(), reportsDir: tmp(), env: { LANSCAN_HOME: tmp() } }); await real.listen(0);
  assert.equal(real.server.address().address, '127.0.0.1', 'never 0.0.0.0'); await real.close();
});
