// One scan, start to finish. Makes a private Docker network, a model-proxy container (which holds the person's key) and a scanner container (which
// holds only a random token for the proxy), gives the scanner one task, watches it, reads the results, and ALWAYS removes everything it made, whether the
// scan finished, was stopped, failed or was interrupted.
//
// What this does and does not limit (docs/design.md): the targets were validated as private addresses and are the only addresses written into the task;
// the model token is capped by the proxy; the scanner has no Docker socket, no host mount and no key. It does NOT firewall the scanner: on a normal Docker
// network the container can reach the rest of the LAN and the internet, and staying inside the given addresses is something the model is asked to do.
import { randomBytes } from 'node:crypto';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { stateOf } from './artex.js';
import { devicesFrom } from './devices.js';
import { activityOf, modelUsageOf, sanitiseCommands, sanitiseFindings, sanitiseReport } from './findings.js';
import { DEPTHS, SKILLS, buildTask } from './task.js';
import { textOf } from './targets.js';

export const IMAGES = Object.freeze({ scanner: 'lanscan-artex:local', proxy: 'node:24-slim' });
const HERE = dirname(fileURLToPath(import.meta.url));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

/** Everything that differs between runs, from validated pieces. */
export function planOf({ parsed, depth, minutes, budget, llm, raw = false }) {
  const d = DEPTHS[depth];
  return { targets: parsed.targets, excludes: parsed.excludes, depth, depthLabel: d.label, minutes: minutes ?? d.minutes, budget: budget ?? d.tokens, llm, raw, targetsText: textOf(parsed.targets), excludesText: textOf(parsed.excludes), total: parsed.total };
}

export async function runScan(plan, deps) {
  const { docker, makeArtex, makeBudget, keep = false, progress = null, onPoll = null, log = () => {}, sleep = wait, now = Date.now, signal, pollMs = 5000, readyMs = 180_000, newId = () => randomBytes(3).toString('hex') } = deps;
  const id = newId();
  const names = { net: `lanscan-net-${id}`, llm: `lanscan-llm-${id}`, sbx: `lanscan-artex-${id}`, vData: `lanscan-data-${id}`, vWs: `lanscan-ws-${id}` };
  const scanToken = randomBytes(24).toString('hex');
  const password = randomBytes(24).toString('hex');
  const startedAt = now();
  const run = { id, ...planFields(plan), status: 'failed', reason: null, findings: [], report: null, activity: null, commands: null, modelUsage: null, usage: null, startedAt, finishedAt: startedAt };
  const tmp = mkdtempSync(join(tmpdir(), 'lanscan-'));
  let cleaned = false;
  const cleanup = async () => {
    if (cleaned) return; cleaned = true;
    rmSync(tmp, { recursive: true, force: true });
    if (keep) { await docker.stop(names.sbx); await docker.stop(names.llm); return; } // stopped, not removed: their logs stay readable; `lanscan clean` removes them
    await docker.remove(names.sbx); await docker.remove(names.llm);
    await docker.removeVolume(names.vData); await docker.removeVolume(names.vWs); await docker.removeNetwork(names.net);
  };
  try {
    log('Starting a private network and the model proxy…');
    await docker.createNetwork(names.net);
    await docker.createVolume(names.vData); await docker.createVolume(names.vWs);
    // `docker cp` keeps the host user's ownership, and the proxy runs as root with every capability dropped (so it cannot read another user's 0600 file):
    // the file is world-readable INSIDE the container and on the host only inside this private (0700) folder, for the few seconds until it is copied.
    const keyFile = join(tmp, 'key'); writeFileSync(keyFile, plan.llm.key, { mode: 0o600 }); chmodSync(keyFile, 0o444);
    await docker.create(names.llm, [
      '--network', names.net, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--memory', '256m', '--pids-limit', '128', '-p', '127.0.0.1::9000',
      '--add-host', 'host.docker.internal:host-gateway', '-e', `LLM_UPSTREAM=${plan.llm.baseUrl}`, '-e', `SCAN_TOKEN=${scanToken}`, '-e', `BUDGET=${plan.budget}`, '-e', `LLM_MODEL=${plan.llm.model}`,
      '-e', 'LLM_KEY_FILE=/llm-key', IMAGES.proxy, 'node', '/llm-proxy.mjs',
    ]);
    await docker.copyIn(names.llm, join(HERE, 'proxy', 'llm-proxy.mjs'), '/llm-proxy.mjs');
    await docker.copyIn(names.llm, keyFile, '/llm-key');
    rmSync(keyFile, { force: true });
    await docker.start(names.llm);

    log('Starting the scanner (first start takes a few seconds)…');
    await docker.create(names.sbx, scannerArgs(plan, names, scanToken));
    await docker.start(names.sbx);
    const port = await untilTruthy(() => docker.hostPort(names.sbx, 8787), { until: now() + 30_000, sleep, now });
    if (!port) throw new Failure('start_failed', 'the scanner container did not publish its port');
    const artex = makeArtex(port);
    const proxyPort = await untilTruthy(() => docker.hostPort(names.llm, 9000), { until: now() + 30_000, sleep, now });
    if (!proxyPort || !(await docker.isRunning(names.llm))) throw new Failure('start_failed', `the model proxy did not start${await tail(docker, names.llm)}`);
    const budget = makeBudget(proxyPort, scanToken);
    await untilOk(() => artex.signIn({ password, readLogs: () => docker.logs(names.sbx, 300) }), { until: now() + readyMs, sleep, now, what: 'the scanner to be ready', alive: () => docker.isRunning(names.sbx) });
    // The agents can still read a skill's file with a shell command, so a failure here only costs a few wasted calls; say so instead of staying silent.
    const skillsOn = await artex.enableSkills(SKILLS).catch(() => []);
    if (skillsOn.length < SKILLS.length) log('Note: the scanner would not switch on its lan-services skill; the agents will read its file instead.');

    await artex.createTask(buildTask({ targets: plan.targets, excludes: plan.excludes, depth: plan.depth, minutes: plan.minutes }));
    run.startedAt = now();
    log(`Scanning ${plan.targetsText} (${plan.depthLabel}, up to ${plan.minutes} minutes, ${plan.budget.toLocaleString('en')} model tokens)…`);

    const deadline = run.startedAt + plan.minutes * 60_000 + 30_000;
    let task = null; let ending = null;
    for (;;) {
      if (signal?.aborted) { ending = 'cancelled'; break; }
      if (!(await docker.isRunning(names.sbx))) { ending = 'instance_stopped'; break; }
      if (!(await docker.isRunning(names.llm))) { ending = 'proxy_failed'; break; }
      try { task = await artex.task(); } catch { /* retried next time */ }
      const b = await budget.read().catch(() => null);
      if (b) run.usage = { used: b.used, budget: b.budget };
      if (onPoll && task?.id !== undefined) { try { await onPoll({ artex, task }); } catch { /* live view only: never stops the scan */ } }
      const st = task ? stateOf(task) : 'running';
      if (st === 'finished') break;
      if (st === 'failed') { ending = 'backend_failed'; break; }
      if (b?.exhausted) { ending = 'budget'; break; }
      if (now() > deadline) { ending = 'time_limit'; break; }
      const sample = b ? { used: b.used, budget: b.budget, elapsedMs: now() - run.startedAt } : { working: true, elapsedMs: now() - run.startedAt };
      if (progress) progress(sample);
      else log(`  … ${b ? `${b.used.toLocaleString('en')} of ${b.budget.toLocaleString('en')} tokens used` : 'working'}`);
      await sleep(pollMs);
    }
    if (ending && ending !== 'instance_stopped' && task?.id !== undefined) await artex.pause(task.id);
    log('Collecting the results…');
    if (ending !== 'instance_stopped') {
      try {
        task ??= await artex.task();
        if (task?.id !== undefined) {
          run.findings = sanitiseFindings(await artex.findings(task.id));
          const ex = await artex.extras(task.id);
          run.report = sanitiseReport(ex.report); run.commands = sanitiseCommands(ex.commands); run.activity = activityOf(ex.outcome, run.commands?.total ?? null);
          run.modelUsage = modelUsageOf(task);
          run.devices = devicesFrom({ commands: run.commands?.items ?? [], findings: run.findings, targets: plan.targets });
        }
      } catch (e) { ending ??= 'collect_failed'; log(`  The results could not be read completely (${e.message}).`); }
    }
    const last = await budget.read().catch(() => null);
    if (last) run.usage = { used: last.used, budget: last.budget };
    run.reason = ending;
    run.status = ending === null ? 'done' : ['cancelled', 'time_limit', 'budget'].includes(ending) ? 'stopped' : 'failed';
  } catch (e) {
    run.status = 'failed';
    run.reason = e instanceof Failure ? e.reason : 'start_failed';
    log(`The scan could not run: ${e.message}`);
  } finally {
    run.finishedAt = now();
    if (keep) log(`Keeping the stopped containers for you to read their logs:\n  docker logs ${names.llm}   (the model proxy: one line per refused or failed model call)\n  docker logs ${names.sbx}   (the scanner)\nWhen done: lanscan clean --yes`);
    else log('Removing the scanner and the proxy…');
    await cleanup();
  }
  return run;
}

/** The last line the container printed, for an error message (the proxy never prints requests or keys), or ''. */
async function tail(docker, name) { try { const l = (await docker.logs(name, 5)).trim().split('\n').filter(Boolean).at(-1) ?? ''; return l ? `: ${l.slice(0, 160)}` : ''; } catch { return ''; } }

class Failure extends Error { constructor(reason, message) { super(message); this.reason = reason; } }

const planFields = (p) => ({ targetsText: p.targetsText, excludesText: p.excludesText, depth: p.depth, depthLabel: p.depthLabel, minutes: p.minutes, raw: p.raw, model: p.llm.model, modelHost: p.llm.provider });

/** The scanner container's options. Default: no capabilities at all, no-new-privileges (connect scans only). With `raw`: the two capabilities raw packets need and no no-new-privileges. */
export function scannerArgs(plan, names, scanToken) {
  const proxy = `${names.llm}:9000`;
  return [
    '--network', names.net, '--read-only', '--cap-drop', 'ALL',
    ...(plan.raw ? ['--cap-add', 'NET_RAW', '--cap-add', 'NET_ADMIN', '-e', 'NMAP_PRIVILEGED=1'] : ['--security-opt', 'no-new-privileges']),
    '--memory', '4g', '--cpus', '2', '--pids-limit', '512', '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=512m',
    '-v', `${names.vData}:/data/artex`, '-v', `${names.vWs}:/app/data`, '-p', '127.0.0.1::8787',
    '-e', 'ARTEX_LLM_PROVIDER=openai', '-e', `ARTEX_LLM_BASE_URL=http://${proxy}/v1`, '-e', `OPENAI_API_KEY=${scanToken}`, '-e', `ARTEX_LLM_MODEL=${plan.llm.model}`, '-e', `ARTEX_LLM_PRIVATE_ENDPOINTS=${proxy}`,
    IMAGES.scanner,
  ];
}

async function untilTruthy(fn, { until, sleep, now }) { for (;;) { const v = await fn(); if (v) return v; if (now() > until) return null; await sleep(500); } }
async function untilOk(fn, { until, sleep, now, what, alive }) {
  let last = '';
  for (;;) {
    try { await fn(); return; } catch (e) { last = e.message; }
    if (alive && !(await alive())) throw new Failure('start_failed', `the scanner stopped while starting (${last})`);
    if (now() > until) throw new Failure('start_failed', `timed out waiting for ${what} (${last})`);
    await sleep(2000);
  }
}
