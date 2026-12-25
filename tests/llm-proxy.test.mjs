// The model proxy against a fake upstream: the real key is added and never returned, the scanner's token is required, the budget is enforced by the proxy
// and counted from the response's own usage (JSON and streamed), nothing is logged, and the one allowed model is enforced.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createProxy, usageOf, usageOfStream } from '../src/proxy/llm-proxy.mjs';

const KEY = 'sk-REAL-upstream-key-0123456789';
const TOKEN = 'scan-token-abcdef0123456789';

async function world({ budget = 1000, model = '' } = {}) {
  const seen = [];
  const up = http.createServer((req, res) => {
    let b = ''; req.on('data', (d) => (b += d));
    req.on('end', () => {
      seen.push({ url: req.url, auth: req.headers.authorization, body: b });
      if (req.url.endsWith('/stream')) { res.writeHead(200, { 'content-type': 'text/event-stream' }); res.write('data: {"choices":[]}\n\n'); res.write('data: {"usage":{"prompt_tokens":40,"completion_tokens":10}}\n\n'); return res.end('data: [DONE]\n\n'); }
      if (req.url.endsWith('/nousage')) return res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: true, pad: 'x'.repeat(396) }));
      if (req.url.endsWith('/cached')) return res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ usage: { prompt_tokens: 20000, completion_tokens: 500, total_tokens: 20500, prompt_tokens_details: { cached_tokens: 19000 } } }));
      if (req.url.endsWith('/denied')) return res.writeHead(403, { 'content-type': 'application/json' }).end('{"error":"no"}');
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ id: 'r', usage: { prompt_tokens: 300, completion_tokens: 100, total_tokens: 400 } }));
    });
  });
  await new Promise((r) => up.listen(0, '127.0.0.1', r));
  const { server, state } = createProxy({ upstream: `http://127.0.0.1:${up.address().port}/api/v1`, key: KEY, token: TOKEN, budget, model });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const call = (path, { token = TOKEN, method = 'POST', body = '{"model":"m"}' } = {}) => new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: server.address().port, path, method, headers: { connection: 'close', ...(token ? { authorization: `Bearer ${token}` } : {}), 'content-type': 'application/json' } }, (res) => {
      let t = ''; res.on('data', (d) => (t += d)); res.on('end', () => resolve({ status: res.statusCode, text: t, headers: res.headers }));
    });
    req.on('error', reject); req.end(method === 'GET' ? undefined : body);
  });
  return { call, seen, state, close: () => { server.closeAllConnections(); up.closeAllConnections(); server.close(); up.close(); } };
}

test('the real key is added upstream, the path is mapped onto the upstream base, and the key never comes back', async () => {
  const w = await world();
  try {
    const r = await w.call('/v1/chat/completions');
    assert.equal(r.status, 200);
    assert.equal(w.seen[0].url, '/api/v1/chat/completions');
    assert.equal(w.seen[0].auth, `Bearer ${KEY}`);
    assert.ok(!r.text.includes(KEY) && !JSON.stringify(r.headers).includes(KEY));
    assert.ok(!w.seen[0].auth.includes(TOKEN), 'the scan token does not go upstream');
  } finally { w.close(); }
});

test('without the scan token, or with another, nothing is forwarded and the budget is not readable', async () => {
  const w = await world();
  try {
    for (const token of [null, 'wrong', TOKEN + 'x', TOKEN.slice(1), '']) {
      assert.equal((await w.call('/v1/chat/completions', { token })).status, 401, String(token));
      assert.equal((await w.call('/_budget', { token, method: 'GET' })).status, 401);
    }
    assert.equal(w.seen.length, 0);
  } finally { w.close(); }
});

test('the budget is counted from the usage the provider reports, in JSON and in a stream, and a spent budget answers 429 without calling upstream', async () => {
  const w = await world({ budget: 900 });
  try {
    await w.call('/v1/chat/completions'); // 400
    await w.call('/v1/stream'); // 50
    assert.equal(w.state.used, 450);
    await w.call('/v1/nousage'); // estimated from sizes: (13 + 416) / 4 rounded up
    assert.ok(w.state.used > 450 && w.state.used < 700);
    await w.call('/v1/chat/completions'); await w.call('/v1/chat/completions');
    const before = w.seen.length;
    const r = await w.call('/v1/chat/completions');
    assert.equal(r.status, 429);
    assert.match(r.text, /budget/);
    assert.equal(w.seen.length, before, 'not forwarded');
    const b = JSON.parse((await w.call('/_budget', { method: 'GET' })).text);
    assert.equal(b.exhausted, true);
    assert.equal(b.budget, 900);
  } finally { w.close(); }
});

test('an upstream refusal costs nothing and is counted; an unreachable upstream is a 502, never the key', async () => {
  const w = await world();
  try {
    const r = await w.call('/v1/denied');
    assert.equal(r.status, 403);
    assert.equal(w.state.used, 0);
    assert.equal(w.state.upstreamErrors, 1);
  } finally { w.close(); }
  const { server } = createProxy({ upstream: 'http://127.0.0.1:1/v1', key: KEY, token: TOKEN, budget: 10 });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const r = await new Promise((resolve) => http.request({ host: '127.0.0.1', port: server.address().port, path: '/v1/x', method: 'POST', headers: { authorization: `Bearer ${TOKEN}` } }, (res) => { let t = ''; res.on('data', (d) => (t += d)); res.on('end', () => resolve({ status: res.statusCode, text: t })); }).end('{}'));
  assert.equal(r.status, 502);
  assert.ok(!r.text.includes(KEY));
  server.closeAllConnections(); server.close();
});

test('only the configured model is allowed, and only /v1 paths are served', async () => {
  const w = await world({ model: 'only-this' });
  try {
    assert.equal((await w.call('/v1/chat/completions', { body: '{"model":"other"}' })).status, 400);
    assert.equal((await w.call('/v1/chat/completions', { body: '{"model":"only-this"}' })).status, 200);
    assert.equal((await w.call('/admin')).status, 404);
    assert.equal((await w.call('/v2/x')).status, 404);
    assert.equal(w.seen.length, 1);
  } finally { w.close(); }
});

test('usage readers take whole numbers only and the largest of total and the sum', () => {
  assert.equal(usageOf({ usage: { prompt_tokens: 10, completion_tokens: 5 } }), 15);
  assert.equal(usageOf({ usage: { total_tokens: 20, prompt_tokens: 10, completion_tokens: 5 } }), 20);
  assert.equal(usageOf({ usage: { prompt_tokens: '10', completion_tokens: -5 } }), null);
  assert.equal(usageOf(null), null);
  assert.equal(usageOfStream('data: {"usage":{"total_tokens":7}}\n\ndata: [DONE]\n'), 7);
  assert.equal(usageOfStream('data: not json\n'), null);
});

test('the proxy logs the status code of a failed model call and nothing else: no key, token, request or reply', async () => {
  const lines = [];
  const up = http.createServer((req, res) => { req.resume(); res.writeHead(403, { 'content-type': 'application/json' }).end(`{"error":"bad key ${KEY}"}`); });
  await new Promise((r) => up.listen(0, '127.0.0.1', r));
  const { server } = createProxy({ upstream: `http://127.0.0.1:${up.address().port}/v1`, key: KEY, token: TOKEN, budget: 10, model: 'm', log: (l) => lines.push(l) });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const post = (body) => new Promise((resolve) => http.request({ host: '127.0.0.1', port: server.address().port, path: '/v1/chat/completions', method: 'POST', headers: { connection: 'close', authorization: `Bearer ${TOKEN}` } }, (res) => { res.resume(); res.on('end', resolve); }).end(body));
  await post('{"model":"m","messages":[{"content":"SECRET-PROMPT"}]}');
  await post('{"model":"other"}');
  server.closeAllConnections(); server.close(); up.closeAllConnections(); up.close();
  assert.deepEqual(lines, ['[llm-proxy] upstream answered 403', '[llm-proxy] refused a call naming another model than the one chosen for this scan']);
  assert.ok(!lines.join('\n').match(new RegExp(`${KEY}|${TOKEN}|SECRET-PROMPT`)));
});

test('input tokens served from the provider cache count one tenth, in a response and in a stream; hostile or impossible figures never count more than the full amount', async () => {
  const u = (o) => usageOf({ usage: o });
  assert.equal(u({ prompt_tokens: 1000, completion_tokens: 100, prompt_tokens_details: { cached_tokens: 900 } }), 100 + 90 + 100);
  assert.equal(u({ prompt_tokens: 1000, completion_tokens: 100, total_tokens: 1100, prompt_tokens_details: { cached_tokens: 900 } }), 290);
  assert.equal(u({ prompt_tokens: 1000, completion_tokens: 100, prompt_tokens_details: { cached_tokens: 0 } }), 1100, 'nothing cached, nothing discounted');
  assert.equal(u({ prompt_tokens: 1000, completion_tokens: 100, prompt_tokens_details: { cached_tokens: 5000 } }), 100 + 100, 'more cached than prompt: only the prompt is discounted');
  for (const bad of [-5, '900', 1.5, null, {}, [], NaN]) assert.equal(u({ prompt_tokens: 1000, completion_tokens: 100, prompt_tokens_details: { cached_tokens: bad } }), 1100, `cached_tokens ${JSON.stringify(bad)}`);
  assert.equal(u({ prompt_tokens: 1000, completion_tokens: 100, prompt_tokens_details: 'x' }), 1100);
  assert.equal(u({ prompt_tokens: 10, prompt_tokens_details: { cached_tokens: 10 } }), 1);
  assert.equal(usageOfStream('data: {"usage":{"prompt_tokens":1000,"completion_tokens":100,"prompt_tokens_details":{"cached_tokens":900}}}\n\ndata: [DONE]\n'), 290);
  const w = await world({ budget: 100_000 });
  try {
    await w.call('/v1/cached');
    assert.equal(w.state.used, 1000 + 1900 + 500, '1,000 fresh + 19,000 cached at a tenth + 500 out, not 20,500');
  } finally { w.close(); }
});
