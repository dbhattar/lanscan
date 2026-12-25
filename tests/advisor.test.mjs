// The mitigation advisor: what it sends, who gets the key, and what a hostile or broken reply can and cannot do to the report.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ADVICE_LIMITS, addAdvice, adviceInput, parseAdvice, safeLine } from '../src/advisor.js';
import { CONFIRM, main } from '../src/cli.js';
import { writeResults } from '../src/report.js';
import { FakeDocker, KEY } from './helpers.mjs';

const LLM = { baseUrl: 'https://api.example.com/v1', model: 'm-1', key: 'sk-test-0123456789abcdef', local: false };
const F = (n, over = {}) => ({ severity: 'medium', name: `finding ${n}`, vulnclass: 'x', summary: 'summary', evidence: 'evidence', status: 'pending', verification: 'unverified', assets: ['192.168.1.27'], ...over });
const reply = (content, usage = { total_tokens: 321 }) => async () => ({ ok: true, status: 200, json: async () => ({ choices: [{ message: { content } }], usage }) });

test('the call goes to the chosen model service only, with the key in the header, no tools, a capped output, and the findings as untrusted data', async () => {
  let seen;
  const fetchFn = async (url, init) => { seen = { url, init }; return reply('{"advice":[{"finding":1,"steps":["Turn SNMP off in the printer web page."],"verify":"Scan again."}]}')(); };
  const fs = [F(1)];
  const r = await addAdvice(fs, LLM, { fetchFn });
  assert.equal(seen.url, 'https://api.example.com/v1/chat/completions');
  assert.equal(seen.init.headers.authorization, `Bearer ${LLM.key}`);
  assert.equal(seen.init.redirect, 'error', 'a redirect cannot carry the key somewhere else');
  const body = JSON.parse(seen.init.body);
  assert.equal(body.max_tokens, ADVICE_LIMITS.maxTokens); assert.equal(body.model, 'm-1');
  assert.ok(!('tools' in body) && !('functions' in body), 'it can only return text');
  assert.match(body.messages[0].content, /UNTRUSTED DATA/); assert.ok(!JSON.stringify(body).includes(LLM.key), 'the key is never in the body');
  assert.deepEqual(r, { answered: 1, tokens: 321 });
  assert.deepEqual(fs[0].advice, { steps: ['Turn SNMP off in the printer web page.'], verify: 'Scan again.' });
});

test('a hostile or broken reply never reaches the report: links, HTML, fences, bad numbers, extra fields, and non-JSON are dropped or cleaned', () => {
  assert.equal(safeLine('see https://evil.example/x and <script>alert(1)</script> `rm -rf /` [click](http://e.example)', 300).includes('http'), false);
  assert.ok(!/[<>`[\]]/.test(safeLine('<b>x</b> `y` [z](w)', 300)));
  assert.match(safeLine('password=hunter2hunter2 and AWS_SECRET_ACCESS_KEY=abcdefghijklmnopqrstuvwx', 300), /redacted/);
  assert.equal(safeLine('a'.repeat(1000), 50).length, 50);
  assert.equal(safeLine({ toString() { return 'x'; } }, 50), '', 'a non-string is nothing');
  const ok = '{"advice":[{"finding":1,"steps":["a"],"verify":"v"}]}';
  assert.equal(parseAdvice(ok, 1).size, 1);
  assert.equal(parseAdvice(`Sure! Here you go:\n\`\`\`json\n${ok}\n\`\`\``, 1).size, 1, 'prose around the JSON is tolerated');
  for (const bad of ['', 'no json', '{"advice":"x"}', '[]', 'null', '{"advice":[null,1,"x",[]]}',
    '{"advice":[{"finding":0,"steps":["a"]},{"finding":2,"steps":["a"]},{"finding":"1","steps":["a"]},{"finding":1.5,"steps":["a"]},{"finding":1,"steps":"a"},{"finding":1,"steps":[]},{"finding":1,"steps":[7,null]}]}']) assert.equal(parseAdvice(bad, 1).size, 0, bad);
  assert.equal(parseAdvice('{"advice":[{"finding":1,"steps":["a"]},{"finding":1,"steps":["b"]}]}', 1).get(1).steps[0], 'a', 'the first answer for a finding wins');
  const many = parseAdvice(JSON.stringify({ advice: [{ finding: 1, steps: Array.from({ length: 50 }, (_, i) => `s${i}`), verify: 'v', __proto__x: 1, extra: 'ignored' }] }), 1).get(1);
  assert.equal(many.steps.length, ADVICE_LIMITS.steps); assert.deepEqual(Object.keys(many).sort(), ['steps', 'verify']);
});

test('what is sent is bounded: at most 30 findings, text cut to length, and the least severe dropped when the input is too big', () => {
  const big = Array.from({ length: 100 }, (_, i) => F(i, { evidence: 'e'.repeat(5000), summary: 's'.repeat(5000) }));
  const { items, json } = adviceInput(big);
  assert.ok(items.length <= ADVICE_LIMITS.findings && json.length <= ADVICE_LIMITS.input);
  assert.ok(items.every((x) => x.evidence.length <= ADVICE_LIMITS.evidence && x.summary.length <= ADVICE_LIMITS.summary));
  assert.equal(items[0].finding, 1, 'the most severe (first) stay');
});

test('every failure is a short reason with no response text and no key, and leaves the findings without advice', async () => {
  const cases = [
    [async () => { throw Object.assign(new Error(`connect ${LLM.key}`), { name: 'TypeError' }); }, /could not be reached/],
    [async () => { throw Object.assign(new Error('t'), { name: 'TimeoutError' }); }, /in time/],
    [async () => ({ ok: false, status: 429, json: async () => ({}) }), /answered 429/],
    [async () => ({ ok: true, status: 200, json: async () => { throw new Error('bad'); } }), /unreadable/],
    [reply('I cannot help'), /not in the expected form/],
  ];
  for (const [fetchFn, re] of cases) {
    const fs = [F(1)]; const r = await addAdvice(fs, LLM, { fetchFn });
    assert.equal(r.answered, 0); assert.match(r.error, re); assert.ok(!r.error.includes(LLM.key)); assert.equal(fs[0].advice, undefined);
  }
  assert.deepEqual(await addAdvice([], LLM, { fetchFn: () => { throw new Error('must not be called'); } }), { answered: 0, tokens: 0 });
});

test('report.md shows the device-specific steps (and no general block) where there is advice, the general block where there is not, and the AI label either way', () => {
  const d = mkdtempSync(join(tmpdir(), 'lanscan-a-'));
  const withAdvice = F(1, { name: 'SNMP default community public accepted' }); withAdvice.advice = { steps: ['Open the printer web page, then Network, then SNMP, and turn it off.', 'Save and reboot.'], verify: 'Run snmpwalk again; it should time out.' };
  const dir = writeResults(d, { id: 'adv', status: 'done', reason: null, targetsText: '192.168.1.0/24', excludesText: '', depth: 'quick', depthLabel: 'Quick', minutes: 10, raw: false, model: 'm', modelHost: 'h', usage: null, startedAt: 1, finishedAt: 2, findings: [withAdvice, F(2, { name: 'Redis open' })], report: null, commands: null, activity: null, advice: { answered: 1, tokens: 321, error: null } });
  const md = readFileSync(join(dir, 'report.md'), 'utf8');
  assert.match(md, /Mitigation for this device:\n\n1\. Open the printer web page/); assert.match(md, /To check it worked: Run snmpwalk/); assert.match(md, /Written by an AI model/);
  assert.equal((md.match(/Mitigation \(SNMP\)/g) ?? []).length, 0, 'no generic SNMP block next to the specific one');
  assert.match(md, /Mitigation \(Redis\):/, 'a finding the model did not answer keeps the general guidance');
  const js = JSON.parse(readFileSync(join(dir, 'findings.json'), 'utf8')); assert.equal(js.findings[0].advice.steps.length, 2); assert.equal(js.findings[1].advice, undefined);
  assert.equal(JSON.parse(readFileSync(join(dir, 'run.json'), 'utf8')).advice.tokens, 321);
});

test('lanscan scan runs the advisor after the scan when there are findings, never when there are none or with --no-advice, and a failed advisor still writes the report', async () => {
  const mk = (findings) => async (plan) => ({ id: 'a', status: 'done', reason: null, targetsText: plan.targetsText, excludesText: '', depth: 'quick', depthLabel: 'Quick', minutes: 10, raw: false, model: 'm', modelHost: 'x', usage: null, startedAt: 1, finishedAt: 2, findings, report: null, activity: null });
  const go = async (findings, extra, advise) => {
    const out = []; const cwd = mkdtempSync(join(tmpdir(), 'lanscan-cli-'));
    const code = await main(['scan', '192.168.1.0/24', '--provider', 'openai', '--model', 'm-1', '--i-am-authorised', ...extra], { out: (s) => out.push(s), err: () => {}, docker: new FakeDocker(), env: { LANSCAN_API_KEY: KEY }, cwd, runner: mk(findings), advise });
    return { code, out: out.join('\n') };
  };
  let calls = 0; let gotLlm;
  const good = async (fs, llm) => { calls += 1; gotLlm = llm; fs[0].advice = { steps: ['do it'], verify: '' }; return { answered: 1, tokens: 50 }; };
  const a = await go([F(1)], [], good);
  assert.equal(calls, 1); assert.equal(a.code, 0); assert.match(a.out, /Steps written for 1 of 1 finding \(50 tokens\)/); assert.equal(gotLlm.model, 'm-1');
  await go([], [], good); assert.equal(calls, 1, 'no findings, no call');
  await go([F(1)], ['--no-advice'], good); assert.equal(calls, 1, '--no-advice, no call');
  const b = await go([F(1)], [], async () => ({ answered: 0, tokens: 0, error: 'the model service answered 429' }));
  assert.equal(b.code, 0); assert.match(b.out, /No specific steps \(the model service answered 429\)/); assert.match(b.out, /Results: /);
  assert.ok(!(a.out + b.out).includes(KEY), 'the key is never printed');
});
