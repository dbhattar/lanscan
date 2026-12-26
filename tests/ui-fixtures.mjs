// A fake Docker and a scripted scan for the web interface: used by the tests and by scripts/ui-demo.mjs (which lets a person look at the UI without Docker or a key).
import { writeResults } from '../src/report.js';
import { sanitiseCommands, sanitiseFindings } from '../src/findings.js';
import { devicesFrom } from '../src/devices.js';

export const fakeDocker = (over = {}) => ({ async version() { return 'x'; }, async hasImage() { return true; }, ...over });

const nmap = (ip, name, ports, mac) => `Nmap scan report for ${name ? `${name} (${ip})` : ip}\nHost is up (0.004s latency).\nPORT   STATE SERVICE\n${ports.map(([p, sv, v]) => `${p}/tcp open ${sv} ${v ?? ''}`).join('\n')}\n${mac ? `MAC Address: ${mac}\n` : ''}\n`;
export const DEVICE_OUTPUT = [
  nmap('192.168.1.1', 'router.lan', [[53, 'domain'], [80, 'http'], [443, 'https'], [1900, 'upnp']], 'AA:BB:CC:00:00:01 (Netgear)'),
  nmap('192.168.1.27', '', [[80, 'http'], [631, 'ipp'], [9100, 'jetdirect']], '3C:2A:F4:AA:BB:CC (Hewlett Packard)'),
  nmap('192.168.1.40', 'nas.lan', [[445, 'microsoft-ds'], [5000, 'http', 'Synology DiskStation']]),
  nmap('192.168.1.55', '', [[554, 'rtsp'], [80, 'http', 'Hikvision camera']]),
  nmap('192.168.1.60', '', [[8008, 'http', 'Chromecast']]),
  nmap('192.168.1.71', 'johns-iphone', []),
  nmap('192.168.1.80', '', [[22, 'ssh', 'OpenSSH 9.6'], [3306, 'mysql']]),
  nmap('192.168.1.90', '', [[1883, 'mqtt']]),
  nmap('192.168.1.132', '', [[80, 'http'], [443, 'https'], [5000, 'http'], [5432, 'postgresql']]),
];
const rawCommands = () => DEVICE_OUTPUT.map((out, i) => ({ id: i + 1, worker: 'worker-1', tool: 'Bash', command: JSON.stringify({ command: i === 0 ? 'nmap -sT -Pn --top-ports 100 192.168.1.0/24' : `nmap -sV -Pn 192.168.1.${[1, 27, 40, 55, 60, 71, 80, 90, 132][i]}` }), output: out, created_at: `2026-12-25T10:0${i}:00Z`, is_error: false }));
export const RAW_FINDINGS = [
  { name: 'SNMP default community public accepted', vulnclass: 'weak-credentials', severity: 'medium', summary: 'The printer answers SNMPv1 with community public and discloses its model and serial number.', evidence: 'snmpwalk -v1 -c public 192.168.1.27\niso.3.6.1.2.1.1.1.0 = STRING: "HP OfficeJet Pro 6978"', assets: ['192.168.1.27'], status: 'pending', verification_status: 'unverified' },
  { name: 'PostgreSQL reachable from the whole LAN', vulnclass: 'exposure', severity: 'low', summary: 'Port 5432 accepts connections from any address on the network.', evidence: '5432/tcp open postgresql', assets: ['192.168.1.132'], status: 'pending', verification_status: 'unverified' },
];

/** A runner that plays a scan: devices and a finding appear over a few polls, then it finishes and saves a report like the real one. */
/** `burst`: that many more commands, each printing one `OPEN 192.168.1.N:80` line of an agent's own sweep script, all shown at once (more than one page of 50). */
export function scriptedRunner({ steps = 4, stepMs = 20, hold = null, failWith = null, burst = 0 } = {}) {
  return async (plan, deps) => {
    const raw = rawCommands(); let shown = 0;
    for (let i = 0; i < burst; i += 1) raw.push({ id: 1000 + i, worker: 'worker-2', tool: 'Bash', command: JSON.stringify({ command: `python3 sweep.py ${i}` }), output: `OPEN 192.168.1.${101 + i}:80\n`, is_error: false, created_at: new Date(1_700_000_000_000 + (100 + i) * 1000).toISOString() });
    deps.log('Starting a private network and the model proxy…');
    for (let i = 1; i <= steps; i += 1) {
      if (deps.signal?.aborted) { return finish(plan, 'stopped', 'cancelled'); }
      shown = Math.ceil((raw.length * i) / steps);
      const artex = { async findings() { return i >= 2 ? RAW_FINDINGS.slice(0, i >= 3 ? 2 : 1) : []; }, async recentCommands(_id, page = 0) { return { commands: raw.slice(0, shown).reverse().slice(page * 50, page * 50 + 50), total: shown }; } };
      deps.progress?.({ used: Math.round((plan.budget * i) / (steps + 1)), budget: plan.budget, elapsedMs: i * 30_000 });
      await deps.onPoll?.({ artex, task: { id: '1' } });
      if (hold) await hold(i);
      await new Promise((r) => setTimeout(r, stepMs));
    }
    if (failWith) return finish(plan, 'failed', failWith);
    deps.log('Collecting the results…');
    return finish(plan, 'done', null);
  };
  function finish(plan, status, reason) {
    const commands = sanitiseCommands({ commands: rawCommands(), total: 9 }); const findings = sanitiseFindings(RAW_FINDINGS);
    return { id: 'abc123', status, reason, targetsText: plan.targetsText, excludesText: '', depth: plan.depth, depthLabel: plan.depthLabel, minutes: plan.minutes, raw: false, model: plan.llm.model, modelHost: plan.llm.provider, usage: { used: 400_000, budget: plan.budget }, startedAt: Date.now() - 60_000, finishedAt: Date.now(), findings, report: 'The scanner found two issues.', commands, activity: { toolCalls: 9, wallSeconds: 60 }, modelUsage: null, devices: devicesFrom({ commands: commands.items, findings, targets: plan.targets }) };
  }
}

/** A saved report on disk, as the real scan leaves it. */
export function seedReport(reportsDir, { id = 'seed01', status = 'done', reason = null, finishedAt = Date.now() } = {}) {
  const commands = sanitiseCommands({ commands: rawCommands(), total: 9 }); const findings = sanitiseFindings(RAW_FINDINGS);
  findings[0].advice = { steps: ['Open the printer’s web page and go to Network, then SNMP.', 'Turn SNMP off, or switch it to SNMPv3 with a password.', 'Save and restart the printer.'], verify: 'Run snmpwalk -v1 -c public against the printer again; it should time out.' };
  return writeResults(reportsDir, { id, status, reason, targetsText: '192.168.1.0/24', excludesText: '', depth: 'quick', depthLabel: 'Quick', minutes: 10, raw: false, model: 'm-1', modelHost: 'openrouter.ai', usage: { used: 500_754, budget: 500_000 }, startedAt: finishedAt - 60_000, finishedAt, findings, report: 'Scanner report text.', commands, activity: { toolCalls: 9, wallSeconds: 60 }, modelUsage: null, devices: devicesFrom({ commands: commands.items, findings, targets: null }) });
}
