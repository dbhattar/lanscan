// A thin wrapper over the `docker` command line, so the tool follows whatever Docker is current (Docker Desktop, Colima, Linux, a remote context).
// Only objects whose names start with `lanscan-` are ever touched, and everything the tool creates carries the label `lanscan=1`, so `lanscan clean`
// can find leftovers. The program runs commands with an argument list (never through a shell), so a name or a value cannot become a command.
import { execFile } from 'node:child_process';

export const LABEL = 'lanscan';
const NAME = /^lanscan-[a-z0-9][a-z0-9-]{0,62}$/;

/** The default runner: `docker <args>`; resolves { stdout, stderr } and rejects with the command's stderr in the message. */
export function dockerExec(args, { timeoutMs = 600_000 } = {}) {
  return new Promise((resolve, reject) => {
    execFile('docker', args, { maxBuffer: 32 * 1024 * 1024, timeout: timeoutMs }, (err, stdout, stderr) => {
      if (err) return reject(Object.assign(new Error(`docker ${args[0]} failed: ${String(stderr || err.message).trim().split('\n')[0].slice(0, 300)}`), { code: err.code }));
      resolve({ stdout: String(stdout), stderr: String(stderr) });
    });
  });
}

export class Docker {
  constructor(exec = dockerExec) { this.exec = exec; }
  #name(n) { if (!NAME.test(n)) throw new Error(`refusing to touch "${String(n).slice(0, 40)}": not a lanscan object`); return n; }

  async version() { return (await this.exec(['version', '--format', '{{.Server.Version}}'], { timeoutMs: 20_000 })).stdout.trim(); }
  async hasImage(ref) { try { await this.exec(['image', 'inspect', '--format', '{{.Id}}', ref], { timeoutMs: 20_000 }); return true; } catch { return false; } }
  async pull(ref) { await this.exec(['pull', ref], { timeoutMs: 3_600_000 }); }
  async build({ tag, dir, file, args = {} }) {
    await this.exec(['build', '-f', file, ...Object.entries(args).flatMap(([k, v]) => ['--build-arg', `${k}=${v}`]), '-t', tag, dir], { timeoutMs: 3_600_000 });
  }

  async createNetwork(name) { await this.exec(['network', 'create', '--label', `${LABEL}=1`, this.#name(name)]); }
  async removeNetwork(name) { await this.exec(['network', 'rm', this.#name(name)]).catch(() => {}); }
  async removeVolume(name) { await this.exec(['volume', 'rm', '-f', this.#name(name)]).catch(() => {}); }

  /** Create (not start) a container; `args` are the options and image and command after `docker create --name NAME`. Returns the id. */
  async create(name, args) { return (await this.exec(['create', '--name', this.#name(name), '--label', `${LABEL}=1`, ...args])).stdout.trim(); }
  async copyIn(name, hostPath, containerPath) { await this.exec(['cp', hostPath, `${this.#name(name)}:${containerPath}`]); }
  async start(name) { await this.exec(['start', this.#name(name)]); }
  async stop(name) { await this.exec(['stop', '-t', '10', this.#name(name)]).catch(() => {}); }
  async remove(name) { await this.exec(['rm', '-f', '-v', this.#name(name)]).catch(() => {}); }
  async isRunning(name) { try { return (await this.exec(['inspect', '--format', '{{.State.Running}}', this.#name(name)], { timeoutMs: 20_000 })).stdout.trim() === 'true'; } catch { return false; } }
  async logs(name, tail = 200) { const r = await this.exec(['logs', '--tail', String(tail), this.#name(name)], { timeoutMs: 30_000 }); return r.stdout + r.stderr; }
  /** The host port a container port is published on (127.0.0.1 only), or null. */
  async hostPort(name, containerPort) {
    try {
      const out = (await this.exec(['port', this.#name(name), `${containerPort}/tcp`], { timeoutMs: 20_000 })).stdout;
      const m = /127\.0\.0\.1:(\d+)/.exec(out);
      return m ? Number(m[1]) : null;
    } catch { return null; }
  }

  /** Everything this tool made and left behind: { containers, networks, volumes }. */
  async leftovers() {
    const list = async (kind, fmt) => (await this.exec([kind, 'ls', ...(kind === 'container' ? ['-a'] : []), '--filter', `label=${LABEL}=1`, '--format', fmt])).stdout.split('\n').map((s) => s.trim()).filter((n) => NAME.test(n));
    return { containers: await list('container', '{{.Names}}'), networks: await list('network', '{{.Name}}'), volumes: await list('volume', '{{.Name}}') };
  }
}
