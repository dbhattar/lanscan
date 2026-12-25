// The command line: scan, setup, doctor, clean. `main` takes its input and output as arguments so tests can drive it without a terminal or a Docker.
import { spawn } from 'node:child_process';
import { parseArgs } from 'node:util';
import { networkInterfaces } from 'node:os';
import { createInterface } from 'node:readline/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { addAdvice } from './advisor.js';
import { makeBudgetReader } from './budget.js';
import { createUi } from './ui/server.js';
import { ArtexClient } from './artex.js';
import { CONFIRM, ConfigError, resolveLlm } from './config.js';
import { randomBytes } from 'node:crypto';
import { Docker } from './docker.js';
import { localNetworks, offNetwork } from './lan.js';
import { makeProgress } from './progress.js';
import { writeResults } from './report.js';
import { IMAGES, planOf, runScan } from './scan.js';
import { DEPTHS } from './task.js';
import { TargetError, parseTargets } from './targets.js';

export const VERSION = '0.0.1';
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SCANNER_BASE = 'ghcr.io/baarai/artex:0.7.2@sha256:0ce5e399e215a98cc071cca93f26eeb44fbcf2636aad65e6566e7b35770e3dae';
export { CONFIRM, makeBudgetReader };

const HELP = `lanscan ${VERSION}: scan your own home or office network for weaknesses, with an AI scanner (ARTEX) in a local container and your own model key.

Usage:
  lanscan scan TARGET... [options]    scan private addresses, e.g. 192.168.1.0/24 or 10.0.0.5
  lanscan setup                       build the scanner image once (downloads about 9 GB of base layers, then keeps 1.5 GB)
  lanscan doctor [--target ADDR]      check that Docker, the image and the model settings are in place; with --target (one private address, such as your
                                      router) also check that the scanner container can reach it
  lanscan ui [--port N] [--out DIR] [--open]
                                      open the web interface on this computer (127.0.0.1 only): settings, start a scan, watch it, read and manage reports
  lanscan clean [--yes]               remove containers, networks and volumes a stopped run left behind

scan options:
  --exclude ADDR      leave this address or range out (repeatable; must be inside a target)
  --depth quick|standard|deep         10, 30 or 60 minutes and 1.05M, 3M or 6M model tokens (default standard)
  --minutes N         time limit, 5 to 480          --budget N   model tokens allowed
  --provider openai|openrouter        or --base-url URL for another OpenAI-compatible API (a local model works)
  --model NAME        the model to use              --key-file FILE   a file only you can read (or set LANSCAN_API_KEY)
  --out DIR           where results go (default ./lanscan-reports)
  --keep              do not remove the containers when the scan ends (they are stopped, so docker logs works); lanscan clean --yes removes them
  --no-advice         skip the mitigation step (by default one extra model call, after the scan, writes fix steps for each finding)
  --raw               allow SYN and ARP scans: adds two Linux capabilities and drops one hardening option for the scanner container
  --i-am-authorised   do not ask for the confirmation (for scripts); you are still responsible for the network you name

Only private address ranges (10/8, 172.16/12, 192.168/16, fc00::/7) are accepted. Scan only networks you own or have written permission to test.`;

export async function main(argv, { ui = createUi, advise = addAdvice, out = (s) => process.stdout.write(`${s}\n`), err = (s) => process.stderr.write(`${s}\n`), ask, signal, docker = new Docker(), env = process.env, runner = runScan, cwd = process.cwd(), interfaces = networkInterfaces, tty = process.stdout.isTTY === true, columns = process.stdout.columns, write = (s) => process.stdout.write(s) } = {}) {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv, allowPositionals: true, strict: true,
      options: {
        help: { type: 'boolean', short: 'h' }, version: { type: 'boolean' }, yes: { type: 'boolean' }, raw: { type: 'boolean' }, keep: { type: 'boolean' }, port: { type: 'string' }, open: { type: 'boolean' }, 'no-advice': { type: 'boolean' }, target: { type: 'string' }, 'i-am-authorised': { type: 'boolean' },
        exclude: { type: 'string', multiple: true }, depth: { type: 'string' }, minutes: { type: 'string' }, budget: { type: 'string' }, provider: { type: 'string' },
        'base-url': { type: 'string' }, model: { type: 'string' }, 'key-file': { type: 'string' }, out: { type: 'string' },
      },
    });
  } catch (e) { err(`${e.message}\n\nRun: lanscan --help`); return 2; }
  const { values: v, positionals: [cmd, ...rest] } = parsed;
  if (v.version) { out(VERSION); return 0; }
  if (v.help || !cmd || cmd === 'help') { out(HELP); return cmd || v.help ? 0 : 2; }
  try {
    if (cmd === 'scan') return await scanCommand(rest, v, { advise, out, err, ask, signal, docker, env, runner, cwd, interfaces, tty, columns, write });
    if (cmd === 'setup') return await setupCommand(docker, out);
    if (cmd === 'doctor') return await doctorCommand(docker, v, env, out, interfaces);
    if (cmd === 'ui') return await uiCommand(v, { docker, env, cwd, interfaces, out, err, signal, ui });
    if (cmd === 'clean') return await cleanCommand(docker, v, out);
    err(`Unknown command "${String(cmd).slice(0, 20)}".\n\n${HELP}`); return 2;
  } catch (e) {
    if (e instanceof TargetError || e instanceof ConfigError) { err(e.message); return 2; }
    err(`Failed: ${e.message}`); return 1;
  }
}

const whole = (s, name, lo, hi) => { if (s === undefined) return undefined; if (!/^[1-9]\d{0,9}$/.test(s) || Number(s) < lo || Number(s) > hi) throw new ConfigError(`${name} must be a whole number from ${lo} to ${hi}.`); return Number(s); };

async function scanCommand(targets, v, { advise, out, err, ask, signal, docker, env, runner, cwd, interfaces, tty, columns, write }) {
  const parsed = parseTargets(targets, v.exclude ?? []);
  const depth = v.depth ?? 'standard';
  if (!Object.hasOwn(DEPTHS, depth)) throw new ConfigError('The depth must be quick, standard or deep.');
  const llm = resolveLlm({ flags: { provider: v.provider, baseUrl: v['base-url'], model: v.model, keyFile: v['key-file'] }, env });
  const plan = planOf({ parsed, depth, minutes: whole(v.minutes, '--minutes', 5, 480), budget: whole(v.budget, '--budget', 10_000, 100_000_000), llm, raw: v.raw === true });
  try { await docker.version(); } catch { err('Docker is not running or not installed. Start Docker and try again (lanscan doctor shows more).'); return 1; }
  if (!(await docker.hasImage(IMAGES.scanner))) { err('The scanner image is not built yet. Run: lanscan setup'); return 1; }

  out(`About to scan ${plan.targetsText} (${plan.total} address${plan.total === 1 ? '' : 'es'})${plan.excludes.length ? `, leaving out ${plan.excludesText}` : ''}.`);
  out(`  depth ${plan.depthLabel}: up to ${plan.minutes} minutes and ${plan.budget.toLocaleString('en')} model tokens, model ${llm.model} at ${llm.provider}`);
  out(`  The scanner will probe these devices actively, and what it sees (addresses, service banners, page text) is sent to ${llm.provider}.`);
  const mine = localNetworks(interfaces); const off = offNetwork(plan.targets, mine);
  if (mine.length && off.length) out(`  Note: this computer is on ${mine.map((n) => n.text).join(', ')}, not on ${off.map((t) => t.text).join(', ')}; the scanner may find nothing there. Is that the right network?`);
  if (plan.raw) out('  --raw: the scanner container gets NET_RAW and NET_ADMIN and runs without no-new-privileges.');
  out('  Some devices (old routers, printers, cameras) misbehave when scanned. Scan only a network you own or may test.');
  if (v['i-am-authorised'] !== true) {
    if (!ask) { err('This needs your confirmation but there is no terminal. Re-run with --i-am-authorised if you are allowed to scan this network.'); return 2; }
    const answer = (await ask(`Type "${CONFIRM}" to continue: `)).trim();
    if (answer !== CONFIRM) { err('Not confirmed. Nothing was started.'); return 2; }
  }
  const bar = makeProgress({ out, write, tty, columns });
  const run = await runner(plan, { docker, makeArtex: (port) => new ArtexClient({ port }), makeBudget: makeBudgetReader, keep: v.keep === true, progress: bar.update, log: (s) => { bar.end(); out(s); }, signal });
  bar.end();
  if (run.findings.length && v['no-advice'] !== true) {
    out('Writing mitigation steps for each finding (one model call, counted apart from the scan budget)…');
    const r = await advise(run.findings, llm, { signal });
    run.advice = r;
    out(r.answered ? `  Steps written for ${r.answered} of ${run.findings.length} finding${run.findings.length === 1 ? '' : 's'}${r.tokens ? ` (${r.tokens.toLocaleString('en')} tokens)` : ''}.` : `  No specific steps (${r.error}); the report has general guidance instead.`);
  }
  const dir = writeResults(resolve(cwd, v.out ?? 'lanscan-reports'), run);
  out(`\n${run.status === 'done' ? 'Finished' : run.status === 'stopped' ? `Stopped (${run.reason})` : `Failed (${run.reason})`}: ${run.findings.length} finding${run.findings.length === 1 ? '' : 's'}${run.usage ? `, ${run.usage.used.toLocaleString('en')} model tokens used` : ''}.`);
  out(`Results: ${dir}${run.report ? '' : '  (the scanner wrote no report)'}`);
  return run.status === 'done' ? 0 : run.status === 'stopped' ? 0 : 1;
}

async function setupCommand(docker, out) {
  await docker.version();
  out(`Building ${IMAGES.scanner} from the ARTEX 0.7.2 image (pinned by digest). The first build downloads about 9 GB and takes several minutes; the image kept is about 1.5 GB.`);
  await docker.build({ tag: IMAGES.scanner, dir: join(ROOT, 'docker'), file: join(ROOT, 'docker', 'Dockerfile.min'), args: { FULL: SCANNER_BASE } });
  out('Done. Next: lanscan doctor');
  return 0;
}

async function doctorCommand(docker, v, env, out, interfaces) {
  let bad = 0;
  const line = (ok, msg) => { out(`${ok ? 'ok     ' : 'PROBLEM'} ${msg}`); if (!ok) bad += 1; };
  let version = null;
  try { version = await docker.version(); } catch { /* reported below */ }
  line(version !== null, version ? `Docker ${version}` : 'Docker is not running or not installed');
  line(version !== null && await docker.hasImage(IMAGES.scanner), `scanner image ${IMAGES.scanner}${version !== null && await docker.hasImage(IMAGES.scanner) ? '' : ' (run: lanscan setup)'}`);
  line(version !== null && await docker.hasImage(IMAGES.proxy), `proxy image ${IMAGES.proxy}${version !== null && await docker.hasImage(IMAGES.proxy) ? '' : ' (pulled on the first scan)'}`);
  try { const l = resolveLlm({ flags: { provider: v.provider, baseUrl: v['base-url'], model: v.model, keyFile: v['key-file'] }, env }); line(true, `model ${l.model} at ${l.provider}${l.local ? ' (local)' : ', key found'}`); } catch (e) { line(false, e.message); }
  if (v.target !== undefined) await reachCheck(docker, v.target, version !== null, line, out, interfaces);
  else out('note    to test that the scanner container can reach your network: lanscan doctor --target ROUTER_ADDRESS');
  if (version !== null) { const l = await docker.leftovers(); if (l.containers.length + l.networks.length + l.volumes.length) out(`note    leftovers from an earlier run: ${l.containers.length} containers, ${l.networks.length} networks, ${l.volumes.length} volumes (lanscan clean)`); }
  return bad === 0 ? 0 : 1;
}

const PROBE_PORTS = [80, 443, 53, 22, 445, 8080];

/** Is `target` on a network this computer is on, and does a throwaway container reach it (TCP to a few common ports: a VM on a user-space network answers ping for anything)? */
async function reachCheck(docker, target, dockerUp, line, out, interfaces) {
  let t;
  try {
    const p = parseTargets([target]);
    if (p.total !== 1) throw new TargetError('Give one address for --target, not a range.');
    t = p.targets[0];
  } catch (e) { line(false, `--target: ${e.message}`); return; }
  const mine = localNetworks(interfaces);
  if (offNetwork([t], mine).length) line(false, `${t.text} is not on a network this computer is on (${mine.map((n) => n.text).join(', ') || 'none found'}); a scan of it will only time out. Is the address a typo?`);
  if (!dockerUp || !(await docker.hasImage(IMAGES.scanner))) { line(false, `cannot test reach of ${t.text}: needs Docker and the scanner image (lanscan setup)`); return; }
  const r = await docker.probe(t.text, PROBE_PORTS, IMAGES.scanner, randomBytes(3).toString('hex'));
  if (r.reached === true) line(true, `the scanner container reaches ${t.text} (${r.via})`);
  else if (r.reached === false) line(false, `the scanner container got no answer from ${t.text} on ports ${PROBE_PORTS.join(', ')} (none opened: the address may be unused, the device may filter or close these ports, or Docker's network may not reach it)`);
  else line(false, `the reach test could not run: ${r.detail}`);
  out('note    the test is a TCP connection to a few common ports. on macOS and Windows Docker runs in a VM behind NAT: ARP discovery sees only the subnet of the VM, and some VM networks answer for hosts that do not exist (scripts/lima-vm.sh makes one that does not).');
}

async function cleanCommand(docker, v, out) {
  const l = await docker.leftovers();
  const n = l.containers.length + l.networks.length + l.volumes.length;
  if (n === 0) { out('Nothing to clean.'); return 0; }
  out(`${l.containers.length} containers, ${l.networks.length} networks, ${l.volumes.length} volumes made by lanscan:\n  ${[...l.containers, ...l.networks, ...l.volumes].join('\n  ')}`);
  if (v.yes !== true) { out('Run again with --yes to remove them.'); return 0; }
  for (const c of l.containers) await docker.remove(c);
  for (const x of l.volumes) await docker.removeVolume(x);
  for (const x of l.networks) await docker.removeNetwork(x);
  out('Removed.');
  return 0;
}

export async function interactiveAsk(q) { const rl = createInterface({ input: process.stdin, output: process.stdout }); try { return await rl.question(q); } finally { rl.close(); } }

async function uiCommand(v, { docker, env, cwd, interfaces, out, err, signal, ui }) {
  const want = v.port === undefined ? 8788 : (/^\d{1,5}$/.test(v.port) ? Number(v.port) : -1);
  if (want < 0 || want > 65535) throw new ConfigError('--port must be a number from 0 to 65535.');
  const app = ui({ docker, reportsDir: resolve(cwd, v.out ?? 'lanscan-reports'), env, interfaces, version: VERSION });
  let port;
  try { port = await app.listen(want); } catch (e) { err(e.code === 'EADDRINUSE' ? `Port ${want} is already in use. Try --port 0 for a free one.` : `The interface could not start: ${e.code ?? e.message}`); return 1; }
  const url = app.url();
  out(`lanscan interface: ${url}\nIt listens on 127.0.0.1 port ${port} only. The address holds a one-time access token: do not share it. Press Ctrl+C to stop.`);
  if (v.open === true) openBrowser(url);
  await new Promise((r) => { if (signal) signal.addEventListener('abort', r, { once: true }); process.once('SIGINT', r); process.once('SIGTERM', r); });
  await app.close();
  return 0;
}

function openBrowser(url) {
  const [cmd, args] = process.platform === 'darwin' ? ['open', [url]] : process.platform === 'win32' ? ['cmd', ['/c', 'start', '', url]] : ['xdg-open', [url]];
  try { spawn(cmd, args, { stdio: 'ignore', detached: true }).on('error', () => {}).unref(); } catch { /* the address is printed anyway */ }
}
