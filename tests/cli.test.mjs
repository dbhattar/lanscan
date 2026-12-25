// The command line from the outside: refusals come before anything is started, the confirmation is real, and the output never carries the key.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { CONFIRM, main } from '../src/cli.js';
import { IMAGES } from '../src/scan.js';
import { FakeDocker, KEY } from './helpers.mjs';

const ENV = { LANSCAN_API_KEY: KEY };
const ARGS = ['scan', '192.168.1.0/24', '--provider', 'openai', '--model', 'm-1'];

function harness(over = {}) {
  const out = []; const err = []; const runs = [];
  const docker = over.docker ?? new FakeDocker();
  const cwd = mkdtempSync(`${tmpdir()}/lanscan-cli-`);
  const runner = async (plan) => { runs.push(plan); return { id: 'abc123', status: 'done', reason: null, targetsText: plan.targetsText, excludesText: '', depth: plan.depth, depthLabel: plan.depthLabel, minutes: plan.minutes, raw: plan.raw, model: 'm-1', modelHost: 'api.openai.com', usage: { used: 1, budget: 2 }, startedAt: 1_700_000_000_000, finishedAt: 1_700_000_001_000, findings: [], report: null, activity: null }; };
  return { out, err, runs, docker, cwd, call: (argv, extra = {}) => main(argv, { out: (s) => out.push(s), err: (s) => err.push(s), docker, env: ENV, runner, cwd, ...extra }) };
}

test('bad targets, options and settings are refused with exit 2 before Docker is touched or anything is asked', async () => {
  for (const argv of [['scan'], ['scan', '8.8.8.8'], ['scan', 'example.com'], ['scan', '192.168.1.0/24', '--exclude', '10.0.0.1'], ['scan', '192.168.1.0/24', '--depth', 'insane', '--provider', 'openai', '--model', 'm'], ['scan', '192.168.1.0/24', '--minutes', '3', '--provider', 'openai', '--model', 'm'], ['scan', '192.168.1.0/24', '--budget', 'abc', '--provider', 'openai', '--model', 'm'], ['scan', '192.168.1.0/24'], ['scan', '192.168.1.0/24', '--nope'], ['frobnicate']]) {
    const h = harness();
    const code = await h.call(argv, { ask: async () => { throw new Error('asked'); } });
    assert.equal(code, 2, argv.join(' '));
    assert.equal(h.runs.length, 0);
    assert.equal(h.docker.calls.length, 0, 'Docker untouched');
  }
});

test('without the confirmation nothing starts: a wrong answer, or no terminal and no flag; the right words, or the flag, start it', async () => {
  let h = harness();
  assert.equal(await h.call(ARGS, { ask: async () => 'yes' }), 2);
  assert.equal(h.runs.length, 0);
  h = harness();
  assert.equal(await h.call(ARGS), 2);
  assert.match(h.err.join('\n'), /--i-am-authorised/);
  h = harness();
  assert.equal(await h.call(ARGS, { ask: async () => CONFIRM }), 0);
  assert.equal(h.runs.length, 1);
  h = harness();
  assert.equal(await h.call([...ARGS, '--i-am-authorised', '--exclude', '192.168.1.1', '--depth', 'deep', '--raw']), 0);
  assert.equal(h.runs[0].depth, 'deep');
  assert.equal(h.runs[0].raw, true);
  assert.equal(h.runs[0].minutes, 60);
  assert.equal(h.runs[0].excludesText, '192.168.1.1');
});

test('the summary tells the person where the data goes, and results land in a private folder; the key is in no output', async () => {
  const h = harness();
  assert.equal(await h.call([...ARGS, '--i-am-authorised']), 0);
  const text = [...h.out, ...h.err].join('\n');
  assert.match(text, /sent to api\.openai\.com/);
  assert.match(text, /Scan only a network you own/);
  assert.ok(!text.includes(KEY));
  assert.equal(readdirSync(`${h.cwd}/lanscan-reports`).length, 1);
});

test('Docker missing or the image not built gives a plain instruction and exit 1', async () => {
  const noDocker = new FakeDocker(); noDocker.version = async () => { throw new Error('x'); };
  let h = harness({ docker: noDocker });
  assert.equal(await h.call([...ARGS, '--i-am-authorised']), 1);
  assert.match(h.err.join('\n'), /Docker is not running/);
  const noImage = new FakeDocker(); noImage.hasImage = async () => false;
  h = harness({ docker: noImage });
  assert.equal(await h.call([...ARGS, '--i-am-authorised']), 1);
  assert.match(h.err.join('\n'), /lanscan setup/);
});

test('clean removes only what lanscan made and only with --yes; doctor reports problems with a non-zero exit', async () => {
  const dk = new FakeDocker();
  dk.leftovers = async () => ({ containers: ['lanscan-artex-aa'], networks: ['lanscan-net-aa'], volumes: ['lanscan-data-aa'] });
  let h = harness({ docker: dk });
  assert.equal(await h.call(['clean']), 0);
  assert.equal(dk.calls.filter(([c]) => c === 'remove').length, 0, 'listing only');
  assert.equal(await h.call(['clean', '--yes']), 0);
  assert.deepEqual(dk.calls.map(([c, n]) => `${c}:${n}`).filter((s) => /^(remove|removeVolume|removeNetwork):/.test(s)), ['remove:lanscan-artex-aa', 'removeVolume:lanscan-data-aa', 'removeNetwork:lanscan-net-aa']);
  h = harness();
  assert.equal(await h.call(['doctor'], { env: {} }), 1);
  assert.match(h.out.join('\n'), /PROBLEM .*Say which model service/);
  h = harness();
  assert.equal(await h.call(['doctor', '--provider', 'openai', '--model', 'm']), 0);
  assert.ok(!h.out.join('\n').includes(KEY));
});

test('--keep is passed to the runner, and without it the runner is told to remove everything', async () => {
  let kept; const h = harness();
  const call = (extra) => main([...ARGS, '--i-am-authorised', ...extra], { out: (s) => h.out.push(s), err: (s) => h.err.push(s), docker: h.docker, env: ENV, cwd: h.cwd, runner: async (plan, deps) => { kept = deps.keep; return { id: 'a', status: 'done', reason: null, targetsText: plan.targetsText, excludesText: '', depth: plan.depth, depthLabel: plan.depthLabel, minutes: plan.minutes, raw: false, model: 'm-1', modelHost: 'x', usage: null, startedAt: 1, finishedAt: 2, findings: [], report: null, activity: null }; } });
  await call(['--keep']); assert.equal(kept, true);
  await call([]); assert.equal(kept, false);
});

const LAN = () => ({ en0: [{ family: 'IPv4', internal: false, address: '192.168.254.20', netmask: '255.255.255.0' }] });

test('doctor --target tries TCP from a container: reached, not reached, could not run; flags a target on another network; refuses ranges and public addresses without starting anything', async () => {
  const run = async (target, result) => { const dk = new FakeDocker(); if (result) dk.probeResult = result; const h = harness({ docker: dk }); const code = await h.call(['doctor', '--provider', 'openai', '--model', 'm', '--target', target], { interfaces: LAN }); return { code, text: h.out.join('\n'), dk }; };
  let r = await run('192.168.254.254');
  assert.equal(r.code, 0); assert.match(r.text, /ok +the scanner container reaches 192\.168\.254\.254 \(port 80 open\)/);
  assert.deepEqual(r.dk.calls.find(([c]) => c === 'probe').slice(1, 4), ['192.168.254.254', [80, 443, 53, 22, 445, 8080], IMAGES.scanner]);
  r = await run('192.168.254.254', { reached: false });
  assert.equal(r.code, 1); assert.match(r.text, /PROBLEM .*no answer from 192\.168\.254\.254/);
  r = await run('192.168.254.254', { reached: null, detail: 'docker run failed: boom' });
  assert.equal(r.code, 1); assert.match(r.text, /could not run: docker run failed: boom/);
  r = await run('192.168.1.1');
  assert.equal(r.code, 1); assert.match(r.text, /PROBLEM 192\.168\.1\.1 is not on a network this computer is on \(192\.168\.254\.0\/24\)/);
  for (const bad of ['192.168.1.0/24', '8.8.8.8', '127.0.0.1', '1.1.1.1; rm -rf /', 'router.local']) {
    r = await run(bad);
    assert.equal(r.code, 1, bad); assert.match(r.text, /PROBLEM --target/, bad); assert.ok(!r.dk.calls.some(([c]) => c === 'probe'), `${bad}: nothing started`);
  }
  const none = harness(); await none.call(['doctor', '--provider', 'openai', '--model', 'm']);
  assert.match(none.out.join('\n'), /doctor --target ROUTER_ADDRESS/);
});

test('scan names a target that is not on any network this computer is on, but still goes ahead; no note when it is', async () => {
  let h = harness(); await h.call([...ARGS, '--i-am-authorised'], { interfaces: LAN });
  assert.match(h.out.join('\n'), /Note: this computer is on 192\.168\.254\.0\/24, not on 192\.168\.1\.0\/24/);
  assert.equal(h.runs.length, 1, 'a note, not a refusal');
  h = harness(); await main(['scan', '192.168.254.0/24', '--provider', 'openai', '--model', 'm-1', '--i-am-authorised'], { out: (s) => h.out.push(s), err: () => {}, docker: h.docker, env: ENV, cwd: h.cwd, interfaces: LAN, runner: async (plan) => { h.runs.push(plan); return { id: 'a', status: 'done', reason: null, targetsText: '', excludesText: '', depth: 'quick', depthLabel: 'Quick', minutes: 10, raw: false, model: 'm', modelHost: 'x', usage: null, startedAt: 1, finishedAt: 2, findings: [], report: null, activity: null }; } });
  assert.ok(!h.out.join('\n').includes('Note: this computer is on'));
});

test('scan gives the runner a progress function and ends the in-place line before anything else is printed', async () => {
  const written = []; const lines = []; let deps;
  const h = harness();
  await main([...ARGS, '--i-am-authorised'], { out: (s) => lines.push(s), err: () => {}, docker: h.docker, env: ENV, cwd: h.cwd, tty: true, columns: 80, write: (s) => written.push(s),
    runner: async (plan, d) => { deps = d; d.progress({ used: 5, budget: 10, elapsedMs: 1000 }); d.progress({ used: 6, budget: 10, elapsedMs: 2000 }); d.log('Collecting the results…'); return { id: 'a', status: 'done', reason: null, targetsText: plan.targetsText, excludesText: '', depth: 'quick', depthLabel: 'Quick', minutes: 10, raw: false, model: 'm', modelHost: 'x', usage: null, startedAt: 1, finishedAt: 2, findings: [], report: null, activity: null }; } });
  assert.equal(typeof deps.progress, 'function');
  assert.equal(written.filter((w) => w.startsWith('\r')).length, 2);
  assert.equal(written.filter((w) => w === '\n').length, 1, 'the bar line is finished before the next message');
  assert.ok(lines.includes('Collecting the results…'));
});
