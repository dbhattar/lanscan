// The orchestrator with a fake Docker and a fake scanner: how a scan ends, and above all that nothing is left behind and the key goes nowhere it should not.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { parseTargets } from '../src/targets.js';
import { IMAGES, planOf, runScan, scannerArgs } from '../src/scan.js';
import { FakeDocker, KEY, budgetOf, fakeArtex, fakeClock } from './helpers.mjs';

const LLM = { baseUrl: 'https://api.example.com/v1', model: 'm-1', key: KEY, provider: 'api.example.com', local: false };
const plan = (o = {}) => planOf({ parsed: parseTargets(['192.168.1.0/24'], ['192.168.1.1']), depth: 'quick', llm: LLM, ...o });
const F = (name, severity = 'high') => ({ name, severity, vulnclass: 'weak_credentials', summary: 's', evidence: 'DB_PASSWORD=hunter2hunter2', status: 'open', verification: 'verified', assets: ['192.168.1.20:22'] });

async function go({ docker = new FakeDocker(), artex = fakeArtex(), reads = [{ used: 10, budget: 1_050_000, exhausted: false }], p = plan(), signal, extra = {} } = {}) {
  const clock = fakeClock();
  const logs = [];
  const run = await runScan(p, { docker, makeArtex: () => artex, makeBudget: budgetOf(reads), log: (s) => logs.push(s), signal, pollMs: 1000, newId: () => 'abc123', ...clock, ...extra });
  return { run, docker, artex, logs };
}
const left = (d) => [...d.objects];

test('a scan that finishes returns sanitised findings, the report and the activity, and removes everything it made', async () => {
  const { run, docker, artex } = await go({ artex: fakeArtex({ findings: [F('Telnet open with default login')] }) });
  assert.equal(run.status, 'done');
  assert.equal(run.reason, null);
  assert.equal(run.findings.length, 1);
  assert.equal(run.findings[0].evidence, 'DB_PASSWORD=[redacted]', 'the same masking as findings in the hosted service');
  assert.deepEqual(run.activity, { toolCalls: 9, wallSeconds: 40 });
  assert.match(run.report, /Tried 192\.168\.1\.1/);
  assert.deepEqual(left(docker), [], 'no container, network or volume left');
  const made = docker.calls.filter(([c]) => c === 'createVolume').map(([, n]) => n);
  assert.deepEqual(made, ['lanscan-data-abc123', 'lanscan-ws-abc123'], 'volumes are created by the tool (labelled), not implicitly by docker run');
  assert.ok(docker.calls.findIndex(([c]) => c === 'createVolume') < docker.calls.findIndex(([c, n]) => c === 'create' && n.includes('artex')), 'before the scanner container uses them');
  assert.ok(artex.created.goal.includes('192.168.1.0/24') && artex.created.goal.includes('Never touch these addresses: 192.168.1.1'));
});

test('when the scanner will not switch the image skill on, the scan still runs and the log says so; when it does, there is no such note', async () => {
  const refuse = fakeArtex(); refuse.enableSkills = async () => []; const boom = fakeArtex(); boom.enableSkills = async () => { throw new Error('boom'); };
  for (const artex of [refuse, boom]) {
    const { run, logs } = await go({ artex }); assert.equal(run.status, 'done');
    assert.ok(logs.some((l) => /would not switch on its lan-services skill/.test(l)), 'the note is in the log');
  }
  const ok = await go(); assert.ok(!ok.logs.some((l) => /lan-services/.test(l)));
});

test('the real key reaches only the proxy container, by file copy: never an argument, never the scanner, never the task', async () => {
  const before = new Set(readdirSync(tmpdir()));
  const { docker, artex } = await go();
  assert.ok(!docker.argvText().includes(KEY), 'not in any docker argument');
  assert.ok(!JSON.stringify(artex.created).includes(KEY));
  const proxyCreate = docker.calls.find(([c, n]) => c === 'create' && n.includes('llm'));
  const scannerCreate = docker.calls.find(([c, n]) => c === 'create' && n.includes('artex'));
  assert.ok(proxyCreate[2].includes('LLM_KEY_FILE=/llm-key'));
  assert.ok(docker.copied.includes('/llm-key') && docker.copied.includes('/llm-proxy.mjs'));
  assert.equal(docker.copiedContent.find(([d]) => d === '/llm-key')[1], KEY);
  assert.equal(docker.copiedModes['/llm-key'] & 0o444, 0o444, 'readable by the proxy, which runs as root without capabilities (a 0600 file copied by docker cp is not: seen live)');
  assert.ok(!scannerCreate[2].join(' ').includes(KEY));
  const token = /OPENAI_API_KEY=(\w+)/.exec(scannerCreate[2].join(' '))[1];
  assert.match(token, /^[0-9a-f]{48}$/, 'the scanner holds a random token');
  assert.ok(proxyCreate[2].includes(`SCAN_TOKEN=${token}`), 'which the proxy accepts');
  assert.deepEqual(readdirSync(tmpdir()).filter((n) => !before.has(n) && /^lanscan-[A-Za-z0-9]{6}$/.test(n)), [], 'the temporary folder with the key file is gone');
});

test('the scanner container is locked down: no capabilities, no new privileges, read-only, no socket, no host mount; --raw changes exactly two things', () => {
  const names = { net: 'n', llm: 'lanscan-llm-x', vData: 'd', vWs: 'w' };
  const base = scannerArgs(plan(), names, 'tok').join(' ');
  assert.match(base, /--read-only --cap-drop ALL --security-opt no-new-privileges/);
  assert.ok(!/docker\.sock|--privileged|--network host|--cap-add|-v \//.test(base), 'no socket, no privilege, no host network, no host path');
  assert.match(base, /-p 127\.0\.0\.1::8787/, 'published to this machine only');
  assert.ok(base.endsWith(IMAGES.scanner));
  const raw = scannerArgs(plan({ raw: true }), names, 'tok').join(' ');
  assert.match(raw, /--cap-add NET_RAW --cap-add NET_ADMIN -e NMAP_PRIVILEGED=1/);
  assert.ok(!raw.includes('no-new-privileges'));
  assert.ok(!/--privileged|docker\.sock/.test(raw));
});

test('a spent model budget stops the scan, pauses the task, keeps what was found, and cleans up', async () => {
  const { run, artex, docker } = await go({ artex: fakeArtex({ script: ['running'], findings: [F('x')] }), reads: [{ used: 5, budget: 10, exhausted: false }, { used: 10, budget: 10, exhausted: true }] });
  assert.equal(run.status, 'stopped');
  assert.equal(run.reason, 'budget');
  assert.equal(artex.paused, true);
  assert.equal(run.findings.length, 1);
  assert.deepEqual(run.usage, { used: 10, budget: 10 });
  assert.deepEqual(left(docker), []);
});

test('the time limit ends a scan that does not finish', async () => {
  const { run } = await go({ artex: fakeArtex({ script: ['running'] }), p: plan({ minutes: 5 }) });
  assert.equal(run.status, 'stopped');
  assert.equal(run.reason, 'time_limit');
});

test('Ctrl-C (an aborted signal) stops, collects and cleans up; the scanner dying or failing is a failed run, still cleaned up', async () => {
  const ac = new AbortController(); ac.abort();
  const a = await go({ signal: ac.signal, artex: fakeArtex({ script: ['running'], findings: [F('y')] }) });
  assert.equal(a.run.reason, 'cancelled');
  assert.equal(a.run.status, 'stopped');
  assert.equal(a.run.findings.length, 1);
  assert.deepEqual(left(a.docker), []);

  const dead = await go({ docker: new FakeDocker({ running: false }) });
  assert.equal(dead.run.status, 'failed');
  assert.equal(dead.run.reason, 'instance_stopped');
  assert.deepEqual(left(dead.docker), []);

  const bad = await go({ artex: fakeArtex({ script: ['failed'] }) });
  assert.equal(bad.run.reason, 'backend_failed');
});

test('a scan that cannot start (sign-in never works) fails with start_failed and leaves nothing behind', async () => {
  const { run, docker } = await go({ artex: fakeArtex({ failSignIn: 1000 }), extra: { readyMs: 6000 } });
  assert.equal(run.status, 'failed');
  assert.equal(run.reason, 'start_failed');
  assert.deepEqual(left(docker), []);
});

test('a docker failure half way (the scanner container cannot be created) still removes the network and the proxy', async () => {
  const docker = new FakeDocker();
  const real = docker.create.bind(docker);
  docker.create = async (n, a) => { if (n.includes('artex')) throw new Error('docker create failed: no space left on device'); return real(n, a); };
  const { run, logs } = await go({ docker });
  assert.equal(run.status, 'failed');
  assert.deepEqual(left(docker), []);
  assert.ok(logs.some((l) => /no space left/.test(l)));
});

test('findings that cannot be read end the run as failed with what is known, not as a crash', async () => {
  const { run } = await go({ artex: fakeArtex({ failFindings: true }) });
  assert.equal(run.reason, 'collect_failed');
  assert.equal(run.status, 'failed');
  assert.deepEqual(run.findings, []);
});

test('a model proxy that does not start (or dies later) fails the run at once with its last log line, instead of letting the scanner run without a model; everything is removed', async () => {
  const a = await go({ docker: new FakeDocker({ proxyRunning: false }) });
  assert.equal(a.run.status, 'failed');
  assert.equal(a.run.reason, 'start_failed');
  assert.ok(a.logs.some((l) => /model proxy did not start: Error: EACCES/.test(l)));
  assert.deepEqual(left(a.docker), []);
  const b = await go({ docker: new FakeDocker({ proxyPort: null }) });
  assert.equal(b.run.reason, 'start_failed');

  const docker = new FakeDocker();
  let checks = 0;
  docker.isRunning = async (n) => (n.includes('artex') ? true : (checks += 1) <= 1); // alive at start, dead on the first poll
  const c = await go({ docker, artex: fakeArtex({ script: ['running'] }) });
  assert.equal(c.run.reason, 'proxy_failed');
  assert.equal(c.run.status, 'failed');
  assert.deepEqual(left(docker), []);
});

test('--keep stops the scanner and the proxy but removes nothing, tells where to read their logs, and still deletes the key file; without it everything is removed', async () => {
  const before = new Set(readdirSync(tmpdir()));
  const k = await go({ artex: fakeArtex({ script: ['failed'] }), extra: { keep: true } });
  assert.equal(k.run.reason, 'backend_failed');
  assert.deepEqual(k.docker.calls.filter(([c]) => c === 'stop').map(([, n]) => n).sort(), ['lanscan-artex-abc123', 'lanscan-llm-abc123']);
  assert.ok(!k.docker.calls.some(([c]) => c.startsWith('remove')), 'nothing removed');
  assert.deepEqual([...left(k.docker)].sort(), ['lanscan-artex-abc123', 'lanscan-data-abc123', 'lanscan-llm-abc123', 'lanscan-net-abc123', 'lanscan-ws-abc123'], 'containers, network and volumes kept');
  assert.ok(k.logs.some((l) => /docker logs lanscan-llm-abc123/.test(l) && /lanscan clean --yes/.test(l)));
  assert.ok(!k.logs.some((l) => /Removing the scanner/.test(l)));
  assert.deepEqual([...readdirSync(tmpdir())].filter((f) => f.startsWith('lanscan-') && !before.has(f)), [], 'the temporary key folder is gone');
  const r = await go({ artex: fakeArtex({ script: ['failed'] }) });
  assert.deepEqual(left(r.docker), []);
  assert.ok(!r.docker.calls.some(([c]) => c === 'stop'));
});

test('the run carries the commands the scanner ran and the model tokens ARTEX counted, and a command list that cannot be read is null, not a failure', async () => {
  const commands = { total: 2, commands: [{ tool: 'Bash', command: '{"command":"nmap -sn 192.168.1.0/24"}', output: 'ok', created_at: '2026-12-25T00:00:02Z' }, { tool: 'Bash', command: '{"command":"id"}', output: '', created_at: '2026-12-25T00:00:01Z' }] };
  const a = await go({ artex: fakeArtex({ commands }) });
  assert.equal(a.run.status, 'done');
  assert.deepEqual(a.run.commands.items.map((c) => c.command), ['id', 'nmap -sn 192.168.1.0/24']);
  assert.deepEqual(a.run.activity, { toolCalls: 2, wallSeconds: 40 });
  assert.deepEqual(a.run.modelUsage, { input: 1000, cached: 900, output: 50 });
  const b = await go({ artex: fakeArtex() });
  assert.equal(b.run.commands, null); assert.deepEqual(b.run.activity, { toolCalls: 9, wallSeconds: 40 });
});

test('with a progress function the loop reports samples to it and prints no line per poll; without one it still logs a line per poll', async () => {
  const samples = [];
  const a = await go({ artex: fakeArtex({ script: ['running', 'running', 'running', 'finished'] }), reads: [{ used: 10, budget: 100, exhausted: false }, { used: 50, budget: 100, exhausted: false }], extra: { progress: (x) => samples.push(x) } });
  assert.equal(a.run.status, 'done');
  assert.ok(samples.length >= 2 && samples.every((x) => x.budget === 100 && x.elapsedMs >= 0), JSON.stringify(samples));
  assert.deepEqual(samples.map((x) => x.used).slice(0, 2), [10, 50]);
  assert.ok(!a.logs.some((l) => /tokens used/.test(l)), 'no per-poll lines');
  const b = await go({ artex: fakeArtex({ script: ['running', 'running', 'finished'] }) });
  assert.ok(b.logs.some((l) => /… 10 of 1,050,000 tokens used/.test(l)));
});
