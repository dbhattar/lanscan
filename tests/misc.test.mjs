// Configuration (the key), the task text, the report files, the Docker guard and the ARTEX client's sign-in, each against its hostile inputs.
import test from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, readFileSync, statSync, writeFileSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ConfigError, resolveLlm } from '../src/config.js';
import { Docker } from '../src/docker.js';
import { ArtexClient, stateOf } from '../src/artex.js';
import { writeResults } from '../src/report.js';
import { buildTask } from '../src/task.js';
import { parseTargets } from '../src/targets.js';
import { KEY } from './helpers.mjs';

const throwsConfig = (fn, re) => assert.throws(fn, (e) => e instanceof ConfigError && re.test(e.message));

test('the model settings: a provider or URL and a model are required, the key comes from the environment or a private file, https is required unless the model is local', () => {
  const env = { LANSCAN_API_KEY: KEY };
  const ok = resolveLlm({ flags: { provider: 'openai', model: 'gpt-x' }, env });
  assert.equal(ok.baseUrl, 'https://api.openai.com/v1');
  assert.equal(ok.key, KEY);
  throwsConfig(() => resolveLlm({ flags: { model: 'm' }, env }), /Say which model service/);
  throwsConfig(() => resolveLlm({ flags: { provider: 'evil', model: 'm' }, env }), /Unknown provider/);
  throwsConfig(() => resolveLlm({ flags: { provider: 'openai' }, env }), /Say which model/);
  throwsConfig(() => resolveLlm({ flags: { provider: 'openai', model: 'bad name!' }, env }), /Say which model/);
  throwsConfig(() => resolveLlm({ flags: { provider: 'openai', model: 'm' }, env: {} }), /No API key/);
  throwsConfig(() => resolveLlm({ flags: { baseUrl: 'http://api.example.com/v1', model: 'm' }, env }), /https/);
  throwsConfig(() => resolveLlm({ flags: { baseUrl: `https://user:${KEY}@api.example.com/v1`, model: 'm' }, env }), /Do not put a key/);
  throwsConfig(() => resolveLlm({ flags: { baseUrl: 'not a url', model: 'm' }, env }), /not a valid URL/);
  throwsConfig(() => resolveLlm({ flags: { provider: 'openai', model: 'm' }, env: { LANSCAN_API_KEY: 'has space' } }), /spaces/);
  const local = resolveLlm({ flags: { baseUrl: 'http://localhost:11434/v1', model: 'llama3' }, env: {} });
  assert.equal(local.local, true);
  assert.equal(local.key, 'not-needed');
  assert.equal(resolveLlm({ flags: { baseUrl: 'http://192.168.1.50:8000/v1', model: 'm' }, env: {} }).local, true);
  throwsConfig(() => resolveLlm({ flags: { baseUrl: 'http://8.8.8.8/v1', model: 'm' }, env }), /https/);
});

test('a key file must be a file only its owner can read', () => {
  const d = mkdtempSync(join(tmpdir(), 'lanscan-t-'));
  const f = join(d, 'key'); writeFileSync(f, `${KEY}\n`); chmodSync(f, 0o644);
  throwsConfig(() => resolveLlm({ flags: { provider: 'openai', model: 'm', keyFile: f }, env: {} }), /can be read by other users/);
  chmodSync(f, 0o600);
  assert.equal(resolveLlm({ flags: { provider: 'openai', model: 'm', keyFile: f }, env: {} }).key, KEY, 'trimmed');
  throwsConfig(() => resolveLlm({ flags: { provider: 'openai', model: 'm', keyFile: join(d, 'nope') }, env: {} }), /cannot be read/);
  throwsConfig(() => resolveLlm({ flags: { provider: 'openai', model: 'm', keyFile: d }, env: {} }), /not a file/);
});

test('the task text is built only from validated addresses and a fixed menu, with the exclusions written in', () => {
  const p = parseTargets(['192.168.1.0/24', '10.0.0.5'], ['192.168.1.1']);
  const t = buildTask({ targets: p.targets, excludes: p.excludes, depth: 'standard', minutes: 30 });
  assert.equal(t.timeout_seconds, 1800);
  assert.match(t.goal, /192\.168\.1\.0\/24, 10\.0\.0\.5/);
  assert.match(t.goal, /Never touch these addresses: 192\.168\.1\.1\./);
  assert.match(t.goal, /do not run denial-of-service tests/);
  assert.equal(t.turbo, true);
  assert.throws(() => buildTask({ targets: p.targets, depth: 'nope', minutes: 30 }), /unknown depth/);
  assert.throws(() => buildTask({ targets: p.targets, depth: '__proto__', minutes: 30 }), /unknown depth/);
  for (const m of [4, 481, 1.5, '30', NaN]) assert.throws(() => buildTask({ targets: p.targets, depth: 'quick', minutes: m }), /minutes/);
});

test('result files are private to the person, carry the findings, report and activity, and never the key', () => {
  const d = mkdtempSync(join(tmpdir(), 'lanscan-t-'));
  const run = { id: 'abc123', status: 'done', reason: null, targetsText: '192.168.1.0/24', excludesText: '', depth: 'quick', depthLabel: 'Quick', minutes: 10, raw: false, model: 'm', modelHost: 'api.example.com', usage: { used: 5, budget: 10 }, startedAt: 1_700_000_000_000, finishedAt: 1_700_000_600_000, findings: [], report: '# R\n```\ninjected\n```', activity: { toolCalls: 3, wallSeconds: 9 } };
  const dir = writeResults(d, run);
  assert.equal(statSync(dir).mode & 0o777, 0o700);
  assert.deepEqual(readdirSync(dir).sort(), ['findings.json', 'report.md', 'run.json', 'scanner-report.txt']);
  for (const f of readdirSync(dir)) assert.equal(statSync(join(dir, f)).mode & 0o777, 0o600, f);
  const md = readFileSync(join(dir, 'report.md'), 'utf8');
  assert.match(md, /No findings were recorded/);
  assert.match(md, /3 commands and requests over 9 seconds/);
  assert.match(md, /````text/, 'the report sits in a longer fence than the one inside it');
  assert.ok(!readdirSync(dir).some((f) => readFileSync(join(dir, f), 'utf8').includes(KEY)));
  assert.equal(JSON.parse(readFileSync(join(dir, 'run.json'), 'utf8')).tokens.used, 5);
  assert.equal(readdirSync(writeResults(d, { ...run, id: 'def456', report: null })).includes('scanner-report.txt'), false, 'no report, no file');
});

test('the Docker wrapper only touches lanscan objects and never builds a shell command', async () => {
  const seen = [];
  const dk = new Docker(async (args) => { seen.push(args); return { stdout: 'true\n', stderr: '' }; });
  for (const bad of ['dshcloud-gateway-1', 'lanscan', 'lanscan-', 'lanscan-A', '../lanscan-x', 'lanscan-x;rm -rf /', 'lanscan-x y', '', 'LANSCAN-x']) {
    await assert.rejects(dk.remove(bad), /not a lanscan object/, bad);
    await assert.rejects(dk.copyIn(bad, '/a', '/b'), /not a lanscan object/);
    await assert.rejects(dk.createNetwork(bad), /not a lanscan object/);
  }
  assert.equal(seen.length, 0, 'nothing was run');
  await dk.create('lanscan-llm-ab12', ['--network', 'x', 'img']);
  assert.deepEqual(seen[0].slice(0, 6), ['create', '--name', 'lanscan-llm-ab12', '--label', 'lanscan=1', '--network']);
  assert.equal(await dk.isRunning('lanscan-artex-ab12'), true);
});

test('the ARTEX client signs in with the setup token from the log the first time and with the password afterwards, and refuses a malformed token', async () => {
  const JWT = 'aaa.bbb.ccc';
  const calls = [];
  const mk = (initialized, tokenBody = { token: JWT }) => new ArtexClient({ port: 1, request: async (m, p, b) => { calls.push([m, p, b]); if (p === '/api/auth/status') return { status: 200, json: { initialized } }; return { status: 200, json: tokenBody }; } });
  const a = mk(false); await a.signIn({ password: 'pw', readLogs: async () => 'x\nSetup token for the /setup page: abcdef0123456789abcdef\n' });
  assert.deepEqual(calls.at(-1), ['POST', '/api/auth/init', { password: 'pw', setup_token: 'abcdef0123456789abcdef' }]);
  const b = mk(true); await b.signIn({ password: 'pw', readLogs: async () => '' });
  assert.deepEqual(calls.at(-1), ['POST', '/api/auth/login', { username: 'ARTEX', password: 'pw' }]);
  await assert.rejects(mk(false).signIn({ password: 'pw', readLogs: async () => 'no token here' }), /not printed its setup token/);
  await assert.rejects(mk(true, { token: 'not a jwt' }).signIn({ password: 'pw', readLogs: async () => '' }), /sign-in returned/);
  assert.equal(stateOf({ status: 'running' }), 'running');
  assert.equal(stateOf({ status: 'weird-new-status' }), 'running', 'an unknown status is never "finished"');
  assert.equal(stateOf({ status: 'error' }), 'failed');
  assert.equal(stateOf({ status: 'completed' }), 'finished');
  assert.equal(stateOf({ status: 'x', completed_unix: 5 }), 'finished');
});
