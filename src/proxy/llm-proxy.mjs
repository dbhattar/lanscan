// The model proxy: a small program that runs in its own container next to the scanner. The scanner talks to it as if it were an OpenAI-compatible API,
// with a random token made for this one scan; the proxy holds the person's real API key and adds it to the request it passes on. So:
//  - the scanner (and anything an AI agent runs inside it, or a device on the network manages to make it run) never sees the real key;
//  - the scan has a token budget the scanner cannot change: when it is spent the proxy answers 429 and the scan is stopped;
//  - nothing about the requests is logged (no bodies, no headers, no key), only counters.
// No dependencies; Node 22 or later. Settings come from the environment (the key from a file named by LLM_KEY_FILE, so it is never on a command line):
//   LLM_UPSTREAM  base URL of the real API, e.g. https://api.openai.com/v1      SCAN_TOKEN  the token the scanner must present
//   LLM_KEY_FILE  file holding the real key                                     BUDGET      tokens allowed for this scan (a whole number)
//   PORT          default 9000                                                  LLM_MODEL   if set, requests naming another model are refused
import http from 'node:http';
import https from 'node:https';
import { readFileSync } from 'node:fs';
import { timingSafeEqual } from 'node:crypto';

const MAX_BODY = 8 * 1024 * 1024;
const MAX_JSON_RESPONSE = 8 * 1024 * 1024;

/** Input tokens the provider served from its cache count one tenth, about what they cost: an agent re-sends its whole conversation on every call. */
export const CACHED_DIVISOR = 10;

/**
 * Tokens a response reports as used, or null: the larger of the provider's total and prompt plus completion, with the cached part of the prompt
 * (`prompt_tokens_details.cached_tokens`, which OpenAI and OpenRouter report) counted at 1/CACHED_DIVISOR. A live scan counted 999,574 input tokens of
 * which 919,552 were cache reads: counted in full the 1M budget bought about 35 model calls; counted like this it buys about five times as many.
 */
export function usageOf(obj) {
  const u = obj?.usage;
  if (u === null || typeof u !== 'object') return null;
  const whole = (v) => (Number.isInteger(v) && v >= 0 ? v : 0);
  const total = whole(u.total_tokens);
  const prompt = whole(u.prompt_tokens);
  const n = Math.max(total, prompt + whole(u.completion_tokens));
  const d = u.prompt_tokens_details;
  const cached = Math.min(whole(d !== null && typeof d === 'object' ? d.cached_tokens : 0), prompt, n);
  const counted = n - cached + Math.ceil(cached / CACHED_DIVISOR);
  return counted > 0 ? counted : null;
}

/** The usage inside a Server-Sent Events stream (the last chunk that carries it), or null. */
export function usageOfStream(text) {
  let found = null;
  for (const line of text.split('\n')) {
    if (!line.startsWith('data:')) continue;
    const data = line.slice(5).trim();
    if (!data || data === '[DONE]') continue;
    try { const n = usageOf(JSON.parse(data)); if (n !== null) found = n; } catch { /* a partial line */ }
  }
  return found;
}

export function createProxy({ upstream, key, token, budget, model = '', request = defaultRequest, log = () => {} }) {
  const base = new URL(upstream);
  const state = { used: 0, budget, requests: 0, refused: 0, upstreamErrors: 0 };
  const same = (a, b) => { const x = Buffer.from(String(a)); const y = Buffer.from(String(b)); return x.length === y.length && timingSafeEqual(x, y); };
  const authed = (req) => { const m = /^Bearer (.+)$/.exec(req.headers.authorization ?? ''); return m !== null && same(m[1], token); };
  const send = (res, code, obj) => { const b = JSON.stringify(obj); res.writeHead(code, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(b) }).end(b); };

  const server = http.createServer(async (req, res) => {
    if (!authed(req)) return send(res, 401, { error: 'unauthorized' });
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/_budget' && req.method === 'GET') return send(res, 200, { used: state.used, budget: state.budget, exhausted: state.used >= state.budget, requests: state.requests, refused: state.refused, upstreamErrors: state.upstreamErrors });
    if (!url.pathname.startsWith('/v1/')) return send(res, 404, { error: 'not found' });
    if (state.used >= state.budget) { state.refused += 1; return send(res, 429, { error: { message: 'The token budget for this scan is spent.', type: 'budget_exhausted' } }); }

    const chunks = [];
    let size = 0;
    for await (const c of req) { size += c.length; if (size > MAX_BODY) { req.destroy(); return; } chunks.push(c); }
    const body = Buffer.concat(chunks);
    if (model && body.length > 0) {
      let named = null;
      try { named = JSON.parse(body.toString()).model; } catch { /* not JSON: passed on as is */ }
      if (typeof named === 'string' && named !== model) { state.refused += 1; log('[llm-proxy] refused a call naming another model than the one chosen for this scan'); return send(res, 400, { error: { message: 'This scan may use one model only.', type: 'model_not_allowed' } }); }
    }
    state.requests += 1;
    const path = base.pathname.replace(/\/$/, '') + url.pathname.slice(3) + url.search; // /v1/chat/completions -> <upstream path>/chat/completions
    const headers = { authorization: `Bearer ${key}`, 'content-type': req.headers['content-type'] ?? 'application/json', accept: req.headers.accept ?? 'application/json', 'content-length': body.length };
    let up;
    try { up = await request({ protocol: base.protocol, hostname: base.hostname, port: base.port, method: req.method, path, headers, body }); } catch { state.upstreamErrors += 1; log('[llm-proxy] upstream unreachable'); return send(res, 502, { error: 'upstream unreachable' }); }
    if (up.statusCode === 401 || up.statusCode === 403) state.upstreamErrors += 1;
    if (up.statusCode >= 400) log(`[llm-proxy] upstream answered ${up.statusCode}`); // the status code only, never the request, the key or the reply
    const out = { ...(up.headers['content-type'] ? { 'content-type': up.headers['content-type'] } : {}) };
    const streaming = /text\/event-stream/.test(String(up.headers['content-type']));
    if (streaming) {
      res.writeHead(up.statusCode, out);
      let seen = '';
      let fallback = 0;
      up.on('data', (c) => { res.write(c); fallback += c.length; seen = (seen + c.toString()).slice(-65536); });
      up.on('end', () => { state.used += usageOfStream(seen) ?? Math.ceil((body.length + fallback) / 4); res.end(); });
      up.on('error', () => res.destroy());
      return;
    }
    const parts = [];
    let got = 0;
    up.on('data', (c) => { got += c.length; if (got <= MAX_JSON_RESPONSE) parts.push(c); });
    up.on('end', () => {
      const data = Buffer.concat(parts);
      let used = null;
      try { used = usageOf(JSON.parse(data.toString())); } catch { /* not JSON */ }
      if (up.statusCode < 400) state.used += used ?? Math.ceil((body.length + data.length) / 4);
      res.writeHead(up.statusCode, { ...out, 'content-length': data.length }).end(data);
    });
    up.on('error', () => res.destroy());
  });
  return { server, state };
}

function defaultRequest({ protocol, hostname, port, method, path, headers, body }) {
  return new Promise((resolve, reject) => {
    const mod = protocol === 'https:' ? https : http;
    const r = mod.request({ hostname, port: port || undefined, method, path, headers, timeout: 600_000 }, resolve);
    r.on('timeout', () => r.destroy(new Error('timeout')));
    r.on('error', reject);
    r.end(body);
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const need = (n) => { const v = process.env[n]; if (!v) { console.error(`missing ${n}`); process.exit(2); } return v; };
  const budget = Number(need('BUDGET'));
  if (!Number.isInteger(budget) || budget <= 0) { console.error('BUDGET must be a positive whole number'); process.exit(2); }
  const key = readFileSync(need('LLM_KEY_FILE'), 'utf8').trim();
  const { server } = createProxy({ upstream: need('LLM_UPSTREAM'), key, token: need('SCAN_TOKEN'), budget, model: process.env.LLM_MODEL ?? '', log: console.log });
  server.listen(Number(process.env.PORT ?? 9000), '0.0.0.0', () => console.log('[llm-proxy] ready'));
  for (const s of ['SIGTERM', 'SIGINT']) process.on(s, () => process.exit(0));
}
