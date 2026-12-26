// The client of one ARTEX instance's HTTP API (published on 127.0.0.1 only). It signs in to the instance's single account with a password made for this run,
// makes the one task, and reads results back as parsed JSON or text; everything it returns is untrusted and goes through findings.js before anyone sees it.
import http from 'node:http';

const DONE = new Set(['done', 'completed', 'complete', 'finished', 'succeeded', 'timeout', 'timed_out']);

/** ARTEX task status to the tool's three words. An unknown status is 'running': a scan is never called finished on a guess; the time limit bounds it. */
export function stateOf(task) {
  const s = String(task?.status ?? '').toLowerCase();
  if (/error|fail|crash/.test(s)) return 'failed';
  if (DONE.has(s) || Number(task?.completed_unix) > 0) return 'finished';
  return 'running';
}

const MAX_PAGES = 25;
export class ArtexClient {
  constructor({ port, host = '127.0.0.1', request }) { this.port = port; this.host = host; this.token = null; this.request = request ?? this.#http.bind(this); }

  #http(method, path, body, token) {
    return new Promise((resolve, reject) => {
      const data = body === undefined ? null : Buffer.from(JSON.stringify(body));
      const req = http.request({ host: this.host, port: this.port, method, path, timeout: 20_000, headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...(data ? { 'content-type': 'application/json', 'content-length': data.length } : {}) } }, (res) => {
        const chunks = []; let size = 0;
        res.on('data', (c) => { size += c.length; if (size <= 8 * 1024 * 1024) chunks.push(c); });
        res.on('end', () => { const text = Buffer.concat(chunks).toString(); let json = null; try { json = JSON.parse(text); } catch { /* text */ } resolve({ status: res.statusCode, json, text }); });
      });
      req.on('timeout', () => req.destroy(new Error(`${method} ${path} timed out`)));
      req.on('error', reject);
      req.end(data);
    });
  }

  /** Signed in: first-run setup with the token ARTEX printed (read by `readLogs`), then sign-in. Safe to call again. */
  async signIn({ password, readLogs }) {
    const st = await this.request('GET', '/api/auth/status');
    if (st.status !== 200) throw new Error(`ARTEX status returned ${st.status}`);
    let r;
    if (!st.json?.initialized) {
      const m = [...(await readLogs()).matchAll(/Setup token for the \/setup page: ([0-9a-f]{16,128})/g)].at(-1);
      if (!m) throw new Error('ARTEX has not printed its setup token yet');
      r = await this.request('POST', '/api/auth/init', { password, setup_token: m[1] });
    } else {
      r = await this.request('POST', '/api/auth/login', { username: 'ARTEX', password });
    }
    const token = r.json?.token;
    if (r.status !== 200 || typeof token !== 'string' || !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(token)) throw new Error(`ARTEX sign-in returned ${r.status}`);
    this.token = token;
  }

  async #get(path) { return this.request('GET', path, undefined, this.token); }
  async createTask(body) {
    const r = await this.request('POST', '/api/tasks', body, this.token);
    if (r.status !== 200 && r.status !== 201) throw new Error(`ARTEX refused the task (${r.status})`);
  }
  /** The instance's one task, or null. */
  async task() {
    const r = await this.#get('/api/tasks');
    if (r.status !== 200) throw new Error(`ARTEX task list returned ${r.status}`);
    const list = Array.isArray(r.json) ? r.json : (Array.isArray(r.json?.tasks) ? r.json.tasks : []);
    return list[0] ?? null;
  }
  async findings(taskId) {
    const r = await this.#get(`/api/exploration/findings?task_id=${encodeURIComponent(String(taskId))}`);
    if (r.status !== 200 || r.json === null) throw new Error(`ARTEX findings returned ${r.status}`);
    return r.json;
  }
  /** One page (50, newest first; page 0 is the newest) of the commands as { commands, total } or null, for the live view (one request, unlike #commands which reads every page). */
  async recentCommands(taskId, page = 0) {
    if (!Number.isInteger(page) || page < 0 || page >= MAX_PAGES) return null;
    const r = await this.#get(`/api/commands?task_id=${encodeURIComponent(String(taskId))}&page=${page}`);
    return r.status === 200 && Array.isArray(r.json?.commands) ? { commands: r.json.commands, total: Number.isInteger(r.json.total) ? r.json.total : r.json.commands.length } : null;
  }
  /** Best effort: the report text, the outcome and the commands the agents ran (with their output), each null when they cannot be read. */
  async extras(taskId) {
    const id = encodeURIComponent(String(taskId));
    let report = null; let outcome = null;
    try { const r = await this.#get(`/api/report?task_id=${id}`); if (r.status === 200) report = r.text; } catch { /* kept null */ }
    try { const r = await this.#get(`/api/tasks/${id}/outcome`); if (r.status === 200) outcome = r.json; } catch { /* kept null */ }
    let commands = null;
    try { commands = await this.#commands(id); } catch { /* kept null */ }
    return { report, outcome, commands };
  }
  /**
   * Every command of the task as { commands, total }, newest first, or null. ARTEX answers 50 at a time and ignores `limit` and `offset`: only `page` works
   * (seen in a live run: 198 commands, `limit=500` still returned 50). Pages count from 0 (69 commands: no page or page=0 gives the newest 50, page=1 the other 19). At most MAX_PAGES pages, so a runaway task cannot make this loop for long.
   */
  async #commands(id) {
    const all = []; let total = null;
    for (let page = 0; page < MAX_PAGES; page += 1) {
      const r = await this.#get(`/api/commands?task_id=${id}&page=${page}`);
      if (r.status !== 200 || !Array.isArray(r.json?.commands)) { if (page === 0) return null; break; }
      all.push(...r.json.commands);
      total = Number.isInteger(r.json.total) ? r.json.total : all.length;
      if (r.json.commands.length === 0 || all.length >= total) break;
    }
    return { commands: all, total };
  }
  /**
   * Makes skills visible to the agents that do the work. ARTEX seeds visibility once, at first start, and only for `api-recon`, so a skill added to the
   * image is listed by the `Skill` tool as "unknown" until it is switched on (seen in a live run). Best effort: returns the names it switched on.
   * The body is { agent_id (a STRING), skill_name, visible }; a number for agent_id is a 400, and a wrong key name is a 500 or a silent row with no name.
   */
  async enableSkills(names, agentKeys = ['worker', 'planner', 'mainagent']) {
    const r = await this.#get('/api/agents');
    const agents = Array.isArray(r.json?.agents) ? r.json.agents : [];
    // ARTEX 0.7.2 answers ids as strings ("id":"4"); accept a number too.
    const ids = agentKeys.map((k) => agents.find((a) => a?.key === k)?.id).map((id) => (typeof id === 'string' && /^[1-9]\d{0,5}$/.test(id) ? id : (Number.isInteger(id) && id > 0 ? String(id) : null))).filter((id) => id !== null);
    const done = [];
    for (const name of names) {
      let ok = ids.length > 0;
      for (const id of ids) {
        const t = await this.request('POST', '/api/visibility/skill/toggle', { agent_id: id, skill_name: name, visible: true }, this.token);
        if (t.status !== 200) ok = false;
      }
      if (ok) done.push(name);
    }
    return done;
  }
  async pause(taskId) { await this.request('POST', `/api/tasks/${encodeURIComponent(String(taskId))}/control`, { action: 'pause' }, this.token).catch(() => {}); }
}
