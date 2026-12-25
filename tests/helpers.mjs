// Fakes shared by the tests: a Docker that records every call, an ARTEX that follows a script, and a clock that jumps.
export const KEY = 'sk-REAL-key-never-in-argv-0123456789';

export class FakeDocker {
  constructor({ running = true, scannerStops = false, proxyRunning = true, proxyPort = 40002 } = {}) { this.calls = []; this.objects = new Set(); this.running = running; this.scannerStops = scannerStops; this.copied = []; this.copiedContent = []; this.copiedModes = {}; this.proxyRunning = proxyRunning; this.proxyPort = proxyPort; }
  #rec(c, ...a) { this.calls.push([c, ...a]); }
  async version() { this.#rec('version'); return '29.0.0'; }
  async hasImage() { return true; }
  async createNetwork(n) { this.#rec('createNetwork', n); this.objects.add(n); }
  async removeNetwork(n) { this.#rec('removeNetwork', n); this.objects.delete(n); }
  async createVolume(n) { this.#rec('createVolume', n); this.objects.add(n); }
  async removeVolume(n) { this.#rec('removeVolume', n); this.objects.delete(n); }
  async create(n, args) { this.#rec('create', n, args); this.objects.add(n); return 'id'; }
  async copyIn(n, host, dest) { this.#rec('copyIn', n, dest); this.copied.push(dest); const { readFileSync, statSync } = await import('node:fs'); this.copiedModes[dest] = statSync(host).mode & 0o777; this.copiedContent.push([dest, readFileSync(host, 'utf8')]); }
  async start(n) { this.#rec('start', n); }
  async stop(n) { this.#rec('stop', n); }
  async remove(n) { this.#rec('remove', n); this.objects.delete(n); }
  async isRunning(n) { return n.includes('artex') ? this.running : this.proxyRunning; }
  async hostPort(n) { return n.includes('artex') ? 40001 : this.proxyPort; }
  async logs(n) { return n.includes('llm') ? 'Error: EACCES: permission denied, open /llm-key' : 'Setup token for the /setup page: aaaaaaaaaaaaaaaaaaaaaaaa'; }
  async probe(addr, ports, image, id) { this.#rec('probe', addr, ports, image, id); return this.probeResult ?? { reached: true, via: 'port 80 open' }; }
  async leftovers() { return { containers: [], networks: [], volumes: [] }; }
  /** Every argument vector passed to `create`, flattened to text. */
  argvText() { return this.calls.filter(([c]) => c === 'create').map(([, , a]) => a.join(' ')).join('\n'); }
}

/** `script` is a list of states the task goes through, one per poll: 'running', 'finished', 'failed'. */
export function fakeArtex({ script = ['running', 'finished'], findings = [], report = '# Report\n\nTried 192.168.1.1', outcome = { tool_calls: 9, wall_seconds: 40 }, failSignIn = 0, failFindings = false, commands = null, tokens = { input_tokens: 1000, output_tokens: 50, cache_read_tokens: 900 } } = {}) {
  let i = 0; let signIns = 0;
  const a = {
    paused: false, created: null,
    async signIn() { signIns += 1; if (signIns <= failSignIn) throw new Error('not ready'); },
    skills: null,
    async enableSkills(names) { a.skills = names; return names; },
    async createTask(body) { a.created = body; },
    async task() { const st = script[Math.min(i++, script.length - 1)]; return { id: '1', status: st === 'finished' ? 'done' : st === 'failed' ? 'error' : 'running', tokens }; },
    async findings() { if (failFindings) throw new Error('boom'); return findings; },
    async extras() { return { report, outcome, commands }; },
    async pause() { a.paused = true; },
  };
  return a;
}

export function fakeClock() { let t = 1_700_000_000_000; return { now: () => t, sleep: async (ms) => { t += ms; } }; }
export const budgetOf = (reads) => { let i = 0; return () => ({ read: async () => reads[Math.min(i++, reads.length - 1)] }); };
