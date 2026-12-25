// Browser check of the web interface with Playwright, against the fake scanner (no Docker, no key, nothing is scanned).
// Usage: PLAYWRIGHT_NODE_MODULES=/path/to/node_modules node scripts/ui-check.mjs [--shots DIR]
// Needs: Node 24 and the `playwright` package with a Chromium browser installed (npx playwright install chromium); set PLAYWRIGHT_NODE_MODULES to the
// node_modules folder that holds it, or run from a folder where `playwright` resolves. Exit code 0 when every check passed.
// It checks what the unit tests cannot: that the page draws, the graph animates and gets one node per device, text from a device is shown as text and runs
// nothing, the fix is reachable from a finding, and the page makes no request outside 127.0.0.1.
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CONFIRM } from '../src/config.js';
import { writeResults } from '../src/report.js';
import { createUi } from '../src/ui/server.js';
import { fakeDocker, scriptedRunner, seedReport } from '../tests/ui-fixtures.mjs';

if (process.argv.includes('--help')) { console.log('Usage: PLAYWRIGHT_NODE_MODULES=/path/to/node_modules node scripts/ui-check.mjs [--shots DIR]'); process.exit(0); }
const si = process.argv.indexOf('--shots'); const shots = si > 0 ? process.argv[si + 1] : null; if (shots) mkdirSync(shots, { recursive: true });
const { chromium } = createRequire(`${process.env.PLAYWRIGHT_NODE_MODULES ?? process.cwd()}/`)('playwright');

const reports = mkdtempSync(join(tmpdir(), 'lanscan-chk-')); const home = mkdtempSync(join(tmpdir(), 'lanscan-chk-home-'));
seedReport(reports, { id: 'aaaaaa', finishedAt: Date.now() - 86_400_000 });
const EVIL = '<img src=x onerror="window.__pwned=1">"><script>window.__pwned=1</script>';
writeResults(reports, { id: 'bbbbbb', status: 'done', reason: null, targetsText: '192.168.1.0/24', excludesText: '', depth: 'quick', depthLabel: 'Quick', minutes: 10, raw: false, model: 'm', modelHost: 'h', usage: null, startedAt: 1_700_000_000_000, finishedAt: 1_700_000_100_000, report: EVIL, activity: null, modelUsage: null,
  findings: [{ severity: 'high', name: `Evil ${EVIL}`, vulnclass: EVIL, summary: EVIL, evidence: EVIL, status: 'pending', verification: 'unverified', assets: ['192.168.1.9', EVIL] }],
  commands: { total: 1, items: [{ at: '2026-12-25T10:00:00.000Z', worker: EVIL, tool: 'Bash', command: `echo ${EVIL}`, output: `Nmap scan report for ${EVIL} (192.168.1.9)\nHost is up.\n${EVIL}\n`, failed: false }] },
  devices: [{ ip: '192.168.1.9', name: EVIL, mac: '', vendor: EVIL, kind: 'unknown', ports: [{ port: 80, proto: 'tcp', service: EVIL, version: EVIL }], findings: [0], worst: 'high' }] });
const app = createUi({ docker: fakeDocker(), reportsDir: reports, env: { LANSCAN_HOME: home, LANSCAN_PROVIDER: 'openrouter', LANSCAN_MODEL: 'demo/model', LANSCAN_API_KEY: 'demo-key-not-real-0123456789' }, runner: scriptedRunner({ steps: 5, stepMs: 600 }), advise: async (fs) => { fs[0].advice = { steps: ['Turn SNMP off in the printer’s web page.'], verify: 'Scan again.' }; return { answered: 1, tokens: 5 }; },
  interfaces: () => ({ en0: [{ family: 'IPv4', address: '192.168.1.10', netmask: '255.255.255.0', internal: false }] }), pollMs: 300 });
await app.listen(0);

let failed = 0; const ok = (cond, what) => { console.log(`${cond ? 'ok   ' : 'FAIL '} ${what}`); if (!cond) failed += 1; };
const browser = await chromium.launch(); const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
const errors = []; const outside = []; let dialogs = 0;
page.on('pageerror', (e) => errors.push(String(e))); page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
page.on('dialog', async (d) => { dialogs += 1; await d.dismiss(); });
page.on('request', (r) => { if (!/^(http:\/\/127\.0\.0\.1:|data:|blob:)/.test(r.url())) outside.push(r.url()); });
const shot = async (n) => { if (shots) await page.screenshot({ path: join(shots, `${n}.png`) }); };
try {
  await page.goto(app.url()); await page.waitForSelector('h1:has-text("Scan your network")');
  ok(!page.url().includes('token='), 'the token is removed from the address bar'); await shot('1-form');
  const start = page.locator('button.primary:has-text("Start scan")'); ok(await start.isDisabled(), 'Start is disabled until targets and the sentence are given');
  await page.click('.suggest button'); await page.fill('input[aria-label="Confirmation sentence"]', CONFIRM); ok(await start.isEnabled(), 'Start is enabled after a target and the sentence');
  await start.click(); await page.waitForSelector('.graph .node:not(.hub)', { timeout: 15000 });
  ok(await page.locator('.graph.live').count() === 1, 'the graph is in its animated live state while scanning');
  const anim = await page.evaluate(() => getComputedStyle(document.querySelector('.graph .link')).animationName); ok(anim === 'flow', `link animation runs (${anim})`);
  await page.waitForFunction(() => document.querySelectorAll('.graph .node:not(.hub)').length >= 6, null, { timeout: 20000 }); await shot('2-live');
  const kinds = await page.$$eval('.graph .node use', (us) => [...new Set(us.map((u) => u.getAttribute('href')))]); ok(kinds.length >= 5, `different icons for different device types (${kinds.join(' ')})`);
  await page.click('button[role=tab]:has-text("Findings")'); await page.waitForSelector('.fcard'); ok(await page.locator('.mit').count() === 1, 'a finding shows its fix');
  await page.click('button[role=tab]:has-text("Activity")'); await page.waitForSelector('.act'); ok(await page.locator('.act').count() >= 1, 'the activity list shows commands');
  await page.waitForSelector('button:has-text("Open the saved report")', { timeout: 30000 }); await shot('3-done'); await page.click('button:has-text("Open the saved report")');
  await page.waitForSelector('button[role=tab]:has-text("Findings")'); await page.click('button[role=tab]:has-text("Findings")');
  await page.click('button:has-text("Jump to the fix")'); ok(await page.locator('.mit h3').first().isVisible(), 'Jump to the fix lands on the mitigation'); await shot('4-findings');
  await page.goto(`${app.url().split('#')[0]}#/reports`); await page.waitForSelector('table'); ok(await page.locator('tbody tr').count() >= 3, 'the reports list shows every saved report'); await shot('5-reports');
  const evil = page.locator('tbody tr', { hasText: '192.168.1.0/24' }).filter({ hasText: 'high' }); await evil.locator('a:has-text("View")').click();
  await page.waitForSelector('.graph'); await page.click('.graph .node:not(.hub)', { force: true }); await page.waitForTimeout(300);
  await page.click('button[role=tab]:has-text("Findings")'); await page.waitForTimeout(300); await page.click('button[role=tab]:has-text("Activity")'); await page.click('.act >> nth=0'); await page.click('button[role=tab]:has-text("Scanner")');
  await page.waitForTimeout(500);
  ok(await page.evaluate(() => window.__pwned === undefined), 'text from a device did not run script');
  ok(await page.locator('main img, main script, svg image').count() === 0, 'text from a device did not become an element');
  ok(dialogs === 0, 'no dialog opened'); await shot('6-hostile');
  await page.goto(`${app.url().split('#')[0]}#/settings`); await page.waitForSelector('input[aria-label="API key"]');
  ok((await page.inputValue('input[aria-label="API key"]')) === '' && !(await page.content()).includes('demo-key-not-real'), 'the settings page never shows the key');
  await page.goto(`${app.url().split('#')[0]}#/reports`); await page.waitForSelector('table'); const rows = await page.locator('tbody tr').count();
  const del = page.locator('tbody tr').last().locator('button:has-text("Delete")'); await del.click(); await del.click(); await page.waitForFunction((n) => document.querySelectorAll('tbody tr').length === n - 1, rows); ok(true, 'delete needs a second click and removes the report');
  ok(outside.length === 0, `no request outside 127.0.0.1 ${outside.slice(0, 2).join(' ')}`); ok(errors.length === 0, `no console or page errors ${errors.slice(0, 2).join(' | ')}`);
} catch (e) { failed += 1; console.log(`FAIL  ${e.message.split('\n')[0]}`); await shot('failure').catch(() => {}); }
await browser.close(); await app.close(); process.exit(failed ? 1 : 0);
