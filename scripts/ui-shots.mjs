// Takes the screenshots used on the marketing page: a tour of the web interface against the fake scanner (no Docker, no key, invented demo data).
// Usage: PLAYWRIGHT_NODE_MODULES=/path/to/node_modules node scripts/ui-shots.mjs OUTDIR [--theme light|dark|both]
// Needs: Node 24 and the `playwright` package with Chromium (see scripts/ui-check.mjs). Writes OUTDIR/NAME-light.png and NAME-dark.png at 1280 px wide:
// form, live, done, reports, network, findings, activity, settings. The live and done shots are 1060 px tall so the whole map shows; settings and reports are trimmed to their content. Nothing is scanned and nothing leaves 127.0.0.1.
import { mkdirSync, mkdtempSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CONFIRM } from '../src/config.js';
import { createUi } from '../src/ui/server.js';
import { fakeDocker, scriptedRunner, seedReport } from '../tests/ui-fixtures.mjs';

const args = process.argv.slice(2);
if (args.includes('--help') || !args[0] || args[0].startsWith('--')) { console.log('Usage: PLAYWRIGHT_NODE_MODULES=/path/to/node_modules node scripts/ui-shots.mjs OUTDIR [--theme light|dark|both]'); process.exit(args.includes('--help') ? 0 : 2); }
const out = args[0]; const ti = args.indexOf('--theme'); const theme = ti > 0 ? args[ti + 1] : 'both';
if (!['light', 'dark', 'both'].includes(theme)) { console.error('--theme must be light, dark or both'); process.exit(2); }
mkdirSync(out, { recursive: true });
const { chromium } = createRequire(`${process.env.PLAYWRIGHT_NODE_MODULES ?? process.cwd()}/`)('playwright');

const browser = await chromium.launch(); let bad = 0;
for (const scheme of theme === 'both' ? ['light', 'dark'] : [theme]) {
  const reports = mkdtempSync(join(tmpdir(), 'lanscan-shots-')); const home = mkdtempSync(join(tmpdir(), 'lanscan-shots-home-'));
  seedReport(reports, { id: 'aaaaaa', finishedAt: Date.now() - 86_400_000 });
  const app = createUi({ docker: fakeDocker(), reportsDir: reports, env: { LANSCAN_HOME: home, LANSCAN_PROVIDER: 'openrouter', LANSCAN_MODEL: 'demo/model', LANSCAN_API_KEY: 'demo-key-not-real-0123456789' }, runner: scriptedRunner({ steps: 8, stepMs: 2500 }),
    advise: async (fs) => { fs[0].advice = { steps: ['Turn SNMP off in the printer’s web page.'], verify: 'Scan again.' }; return { answered: 1, tokens: 5 }; },
    interfaces: () => ({ en0: [{ family: 'IPv4', address: '192.168.1.10', netmask: '255.255.255.0', internal: false }] }), pollMs: 1000 });
  await app.listen(0);
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 }, colorScheme: scheme });
  const errors = []; page.on('pageerror', (e) => errors.push(String(e))); page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  const shot = (name, opt = {}) => page.screenshot({ path: join(out, `${name}-${scheme}.png`), ...opt });
  const tall = async (h) => { await page.setViewportSize({ width: 1280, height: h }); await page.waitForTimeout(300); };
  await page.goto(app.url()); await page.waitForSelector('h1:has-text("Scan your network")'); await page.waitForTimeout(500); await shot('form');
  await page.fill('input[aria-label="Confirmation sentence"]', CONFIRM); await page.click('text=192.168.1.0/24'); await page.waitForTimeout(200);
  await page.click('button.primary:has-text("Start scan")'); await tall(1060); await page.waitForTimeout(9000); await shot('live');
  await page.waitForSelector('text=Finished', { timeout: 40_000 }); await page.waitForTimeout(800); await shot('done'); await tall(900);
  await page.click('nav a:has-text("Reports")'); await tall(430); await page.waitForTimeout(500); await shot('reports'); await tall(900);
  await page.click('text=View >> nth=0'); await page.waitForTimeout(600);
  await page.click('.graph .node:nth-of-type(3)', { force: true }); await page.waitForTimeout(500); await shot('network');
  await page.click('button[role=tab]:has-text("Findings")'); await page.waitForTimeout(400); await shot('findings', { fullPage: true });
  await page.click('button[role=tab]:has-text("Activity")'); await page.waitForTimeout(400); await page.click('.act >> nth=0'); await shot('activity');
  await page.click('nav a:has-text("Settings")'); await tall(580); await page.waitForTimeout(500); await shot('settings');
  if (errors.length) { bad += 1; console.error(`${scheme}: page errors: ${JSON.stringify(errors)}`); }
  await page.close(); await app.close();
  console.log(`${scheme}: 8 screenshots in ${out}`);
}
await browser.close(); process.exit(bad ? 1 : 0);
