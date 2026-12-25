// Starts the web interface with a fake Docker, a scripted scan and no model key, so a person (or scripts/ui-check.mjs) can look at it without Docker.
// Usage: node scripts/ui-demo.mjs [--port N]      Needs: Node 24. Nothing is scanned, nothing is sent anywhere, the reports go to a temporary folder.
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createUi } from '../src/ui/server.js';
import { fakeDocker, scriptedRunner, seedReport } from '../tests/ui-fixtures.mjs';

if (process.argv.includes('--help')) { console.log('Usage: node scripts/ui-demo.mjs [--port N]\nStarts the lanscan web interface on 127.0.0.1 with a fake scanner, for looking at the interface.'); process.exit(0); }
const i = process.argv.indexOf('--port'); const want = i > 0 ? Number(process.argv[i + 1]) : 0;
const dir = mkdtempSync(join(tmpdir(), 'lanscan-demo-'));
const home = mkdtempSync(join(tmpdir(), 'lanscan-demo-home-'));
seedReport(join(dir, 'r'), { id: 'aaaaaa', finishedAt: Date.now() - 86_400_000 });
const app = createUi({ docker: fakeDocker(), reportsDir: join(dir, 'r'), env: { LANSCAN_HOME: home, LANSCAN_PROVIDER: 'openrouter', LANSCAN_MODEL: 'demo/model', LANSCAN_API_KEY: 'demo-key-not-real' }, runner: scriptedRunner({ steps: 8, stepMs: 2500 }), advise: async (fs) => { fs[0].advice = { steps: ['Turn SNMP off in the printer’s web page.'], verify: 'Scan again.' }; return { answered: 1, tokens: 321 }; }, interfaces: () => ({ en0: [{ family: 'IPv4', address: '192.168.1.10', netmask: '255.255.255.0', internal: false, cidr: '192.168.1.10/24' }] }), pollMs: 1000 });
await app.listen(want);
console.log(`demo interface: ${app.url()}\nCtrl+C to stop. Reports and settings are in temporary folders.`);
