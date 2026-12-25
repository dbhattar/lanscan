// A thin wrapper over the `docker` command line, so the tool follows whatever Docker is current (Docker Desktop, Colima, Linux, a remote context).
// Only objects whose names start with `lanscan-` are ever touched, and everything the tool creates carries the label `lanscan=1`, so `lanscan clean`
// can find leftovers. The program runs commands with an argument list (never through a shell), so a name or a value cannot become a command.
import { execFile } from 'node:child_process';

export const LABEL = 'lanscan';
const NAME = /^lanscan-[a-z0-9][a-z0-9-]{0,62}$/;
const OLD_VOLUME = /^lanscan-(?:data|ws)-[0-9a-f]{6}$/;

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
  /** Volumes are made here, with the label, because `docker run -v NAME:/path` would create them without one and `lanscan clean` could not find them. */
  async createVolume(name) { await this.exec(['volume', 'create', '--label', `${LABEL}=1`, this.#name(name)]); }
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

  /**
   * Can a container reach `addr` (a validated private address)? Tries a TCP connection to each of `ports` from a throwaway container made from `image`,
   * on the default network, with every capability dropped. Only a connection that OPENS proves a device answered.
   * Not ping (a Lima VM on its default user-space network answers ping for any address, even one that does not exist) and not "refused" (it also answers a refusal for an unused LAN
   * address, where the Mac itself says "No route to host"); both found in live runs in a Lima VM on macOS (docs/design.md), and gone on a VM with a vmnet network.
   * { reached: true, via: 'port 80 open' }, { reached: false }, or { reached: null, detail } when the test itself could not run.
   */
  async probe(addr, ports, image, id) {
    const name = this.#name(`lanscan-check-${id}`);
    try {
      const r = await this.exec(['run', '--rm', '--name', name, '--label', `${LABEL}=1`, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only', '--memory', '64m', '--pids-limit', '32',
        '--entrypoint', 'sh', image, '-c', 'a=$1; shift; for p in "$@"; do nc -zv -w 2 "$a" "$p" 2>&1 | tail -n 1 | sed "s/^/$p: /"; done; exit 0', 'sh', addr, ...ports.map(String)], { timeoutMs: 60_000 });
      for (const line of r.stdout.split('\n')) {
        const m = /^(\d+): .*(succeeded|\bopen\b)/i.exec(line.trim());
        if (m) return { reached: true, via: `port ${m[1]} open` };
      }
      return { reached: false };
    } catch (e) {
      await this.exec(['rm', '-f', name]).catch(() => {});
      return { reached: null, detail: String(e.message).slice(0, 200) };
    }
  }

  /**
   * Everything this tool made and left behind: { containers, networks, volumes }. Volumes are found by label and, because runs before the label was
   * added left unlabelled ones, also by the exact names a run gives them (lanscan-data-ID and lanscan-ws-ID, ID six hex digits).
   */
  async leftovers() {
    const list = async (kind, fmt, filtered = true) => (await this.exec([kind, 'ls', ...(kind === 'container' ? ['-a'] : []), ...(filtered ? ['--filter', `label=${LABEL}=1`] : []), '--format', fmt])).stdout.split('\n').map((s) => s.trim());
    const named = (await list('volume', '{{.Name}}', false)).filter((n) => OLD_VOLUME.test(n));
    const volumes = [...new Set([...(await list('volume', '{{.Name}}')).filter((n) => NAME.test(n)), ...named])];
    return { containers: (await list('container', '{{.Names}}')).filter((n) => NAME.test(n)), networks: (await list('network', '{{.Name}}')).filter((n) => NAME.test(n)), volumes };
  }
}
