// The first safety rule: only private addresses, in plain spellings, in bounded numbers. Each refusal has a test; the allowed shapes have tests so a rule
// that refuses too much also fails.
import test from 'node:test';
import assert from 'node:assert/strict';
import { MAX_HOSTS, TargetError, parseTarget, parseTargets, textOf } from '../src/targets.js';

const refused = (s, re) => assert.throws(() => parseTarget(s), (e) => e instanceof TargetError && (re ? re.test(e.message) : true), String(s));

test('private addresses and ranges are accepted and normalised', () => {
  assert.equal(parseTarget('192.168.1.20').text, '192.168.1.20');
  assert.equal(parseTarget(' 10.0.0.0/24 ').text, '10.0.0.0/24', 'surrounding spaces from a shell are trimmed');
  assert.equal(parseTarget('172.16.0.0/22').count, 1024);
  assert.equal(parseTarget('172.31.255.255').count, 1);
  assert.equal(parseTarget('192.168.0.0/16'.replace('/16', '/23')).count, 512);
  assert.equal(parseTarget('FD00::1').text, 'fd00:0:0:0:0:0:0:1');
  assert.equal(parseTarget('fd12:3456::/120').count, 256);
  assert.equal(parseTarget('192.168.1.7/32').cidr, false);
});

test('public, loopback, link-local, metadata, CGNAT, multicast, reserved and unspecified addresses are refused', () => {
  for (const a of ['8.8.8.8', '1.1.1.1', '93.184.216.34', '127.0.0.1', '127.0.0.0/8', '169.254.169.254', '169.254.0.0/16', '100.64.0.1', '224.0.0.1', '255.255.255.255', '0.0.0.0', '0.0.0.0/8', '240.0.0.1', '172.15.255.255', '172.32.0.0', '192.167.255.255', '192.169.0.0', '11.0.0.1', '::1', '::', '2001:db8::1', 'fe80::1', 'ff02::1', '2606:4700::1111']) refused(a, /private|not on a network boundary|not an IP/);
  refused('0.0.0.0/0', /private|boundary/);
  refused('10.0.0.0/7', /private/); // reaches 11/8
  refused('172.0.0.0/11', /private/); // reaches 172.0 to 172.31
  refused('192.168.0.0/15', /private/);
});

test('ranges that leave the private space are refused, and ranges not on a boundary say what was meant', () => {
  refused('172.0.0.0/11', /private/);
  refused('172.16.0.0/11', /did you mean 172.0.0.0\/11/);
  refused('192.168.1.5/24', /did you mean 192.168.1.0\/24/);
  refused('10.0.0.1/8', /did you mean 10.0.0.0\/8/);
});

test('names and every other spelling of an address are refused', () => {
  for (const a of ['localhost', 'router.local', 'example.com', 'http://192.168.1.1', '192.168.1.1:80', '192.168.1.1/24/8', '0300.0250.0.1', '010.0.0.1', '192.168.001.1', '0xC0.0xA8.1.1', '3232235777', '192.168.1', '192.168.1.1.', '192.168.1.256', '1.2.3', '192.168.1.1/', '192.168.1.0/+24', '192.168.1.0/024', '192.168.1.0/33', '192.168.1.0/-1', 'fd00::1%eth0', '::ffff:192.168.1.1', 'fd00::g', '[fd00::1]', '192.168.１.1', '192。168。1。1', '']) refused(a);
  refused('192.168.1.1\n8.8.8.8');
  refused('192.168.1.1\u0000');
  refused('x'.repeat(65));
  for (const bad of [null, undefined, 5, {}, ['a'], true]) refused(bad);
});

test('the size is bounded per target and over all targets', () => {
  refused('10.0.0.0/21', /at most 1024/);
  refused('fd00::/64', /at most 1024/);
  assert.throws(() => parseTargets(['10.0.0.0/22', '192.168.1.0/24']), /1280 addresses/);
  assert.equal(parseTargets(['10.0.0.0/23', '192.168.1.0/24', '172.16.0.0/24']).total, 1024);
  assert.equal(MAX_HOSTS, 1024);
  assert.throws(() => parseTargets(Array.from({ length: 21 }, (_, i) => `10.0.0.${i}`)), /At most 20/);
  assert.throws(() => parseTargets([]), /at least one/);
  assert.throws(() => parseTargets('192.168.1.1'), /at least one/);
});

test('duplicates collapse; excludes must be private and inside a target', () => {
  assert.equal(parseTargets(['192.168.1.0/24', '192.168.1.0/24', '192.168.1.5']).targets.length, 2);
  const p = parseTargets(['192.168.1.0/24'], ['192.168.1.1', '192.168.1.128/25']);
  assert.equal(textOf(p.excludes), '192.168.1.1, 192.168.1.128/25');
  assert.throws(() => parseTargets(['192.168.1.0/24'], ['192.168.2.1']), /not inside any target/);
  assert.throws(() => parseTargets(['192.168.1.0/24'], ['8.8.8.8']), /private/);
  assert.throws(() => parseTargets(['192.168.1.0/24'], ['192.168.0.0/22']), /not inside any target/, 'an exclude cannot be wider than a target');
});

test('error text never carries control characters back', () => {
  try { parseTarget('a\u001b[31mb'); assert.fail(); } catch (e) { assert.ok(!/[\u0000-\u001f]/.test(e.message)); }
});
