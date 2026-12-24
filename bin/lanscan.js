#!/usr/bin/env node
import { main, interactiveAsk } from '../src/cli.js';

const ac = new AbortController();
let interrupted = false;
process.on('SIGINT', () => {
  if (interrupted) { console.error('Already stopping; removing the scanner. Please wait.'); return; }
  interrupted = true;
  console.error('\nStopping: the scan will be paused, results collected and everything removed.');
  ac.abort();
});
process.on('SIGTERM', () => ac.abort());
const code = await main(process.argv.slice(2), { ask: process.stdin.isTTY ? interactiveAsk : undefined, signal: ac.signal });
process.exit(code);
