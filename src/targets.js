// What the tool may be pointed at: private addresses only, written as IP addresses or CIDR ranges, and a bounded number of them.
// This is the first safety rule of the tool (docs/design.md): nothing a person types can name a host on the internet, a cloud metadata address, or
// the machine itself. Hostnames are refused because a name can resolve anywhere, and so are the other spellings of an address (octal, hex, decimal,
// shortened forms) that different programs read differently.
import { isIP } from 'node:net';

export class TargetError extends Error {}

export const MAX_HOSTS = 1024; // addresses over all targets, so a /22 at most
const MAX_TARGETS = 20;
const MAX_TEXT = 64;

const V4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/; // no leading zeros, no other base

function v4ToInt(s) { return s.split('.').reduce((a, o) => (a << 8n) | BigInt(o), 0n); }
function intToV4(n) { return [24n, 16n, 8n, 0n].map((sh) => String((n >> sh) & 255n)).join('.'); }

/** An IPv6 text (no zone, no embedded IPv4) as a 128-bit number, or null. */
function v6ToInt(s) {
  if (!/^[0-9a-f:]+$/i.test(s) || isIP(s) !== 6) return null;
  const [head, tail] = s.split('::');
  const h = head ? head.split(':') : [];
  const t = tail === undefined ? [] : (tail ? tail.split(':') : []);
  if (tail === undefined && h.length !== 8) return null;
  const fill = tail === undefined ? [] : new Array(8 - h.length - t.length).fill('0');
  const groups = [...h, ...fill, ...t];
  if (groups.length !== 8) return null;
  return groups.reduce((a, g) => (a << 16n) | BigInt(parseInt(g || '0', 16)), 0n);
}
function intToV6(n) { return Array.from({ length: 8 }, (_, i) => ((n >> BigInt((7 - i) * 16)) & 0xffffn).toString(16)).join(':'); }

// Blocks that may be scanned. Everything else is refused, whatever it is: loopback (127/8: from inside the scanner's container it is not your machine),
// link-local (169.254/16 holds cloud metadata), CGNAT (100.64/10: shared provider space), multicast, 0/8, reserved and public ranges.
const ALLOWED_V4 = [['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16]].map(([a, p]) => ({ base: v4ToInt(a), prefix: p }));
const ALLOWED_V6 = [{ base: 0xfc00n << 112n, prefix: 7 }]; // unique local addresses

const inBlock = (n, bits, b) => (n >> BigInt(bits - b.prefix)) === (b.base >> BigInt(bits - b.prefix));

/**
 * One target text: `10.0.0.5`, `192.168.1.0/24`, `fd00::1` or `fd00::/120`. Returns { text, family, first, last, count, cidr }.
 * Refuses anything that is not wholly inside a private block, and ranges that are not on their network boundary (192.168.1.5/24 is a mistake, not a request).
 */
export function parseTarget(raw) {
  if (typeof raw !== 'string') throw new TargetError('A target must be text.');
  const text = raw.trim();
  if (text.length === 0 || text.length > MAX_TEXT) throw new TargetError('A target must be an IP address or a range, up to 64 characters.');
  if (/[\s\u0000-\u001f\u007f-\u009f]/.test(text)) throw new TargetError(`"${show(text)}" contains spaces or control characters.`);
  const [addr, len, extra] = text.split('/');
  if (extra !== undefined) throw new TargetError(`"${show(text)}" is not an address or a range.`);
  const fam = V4.test(addr) ? 4 : (v6ToInt(addr) !== null ? 6 : 0);
  if (fam === 0) throw new TargetError(`"${show(text)}" is not an IP address. Use a private IP address such as 192.168.1.20 or a range such as 192.168.1.0/24; names and other spellings of an address are not accepted.`);
  const bits = fam === 4 ? 32 : 128;
  let prefix = bits;
  if (len !== undefined) {
    if (!/^(0|[1-9]\d{0,2})$/.test(len) || Number(len) > bits) throw new TargetError(`"${show(text)}" has an invalid prefix length.`);
    prefix = Number(len);
  }
  const n = fam === 4 ? v4ToInt(addr) : v6ToInt(addr);
  const size = 1n << BigInt(bits - prefix);
  const first = n & ~(size - 1n);
  if (first !== n) throw new TargetError(`"${show(text)}" is not on a network boundary; did you mean ${fam === 4 ? intToV4(first) : intToV6(first)}/${prefix}?`);
  const last = first + size - 1n;
  const blocks = fam === 4 ? ALLOWED_V4 : ALLOWED_V6;
  if (!blocks.some((b) => inBlock(first, bits, b) && inBlock(last, bits, b))) {
    throw new TargetError(`"${show(text)}" is not a private address range. Only 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 and fc00::/7 can be scanned; this tool is for networks you own.`);
  }
  if (size > BigInt(MAX_HOSTS)) throw new TargetError(`"${show(text)}" holds ${size} addresses; at most ${MAX_HOSTS} can be scanned in one run.`);
  const fmt = fam === 4 ? intToV4 : intToV6;
  return { text: prefix === bits ? fmt(first) : `${fmt(first)}/${prefix}`, family: fam, first, last, count: Number(size), cidr: prefix !== bits };
}

const show = (s) => s.replace(/[^\x20-\x7e]/g, '?').slice(0, 40);

/** The plan's targets: at least one, at most 20 and 1024 addresses over all; `exclude` removes addresses and must itself be private. */
export function parseTargets(list, exclude = []) {
  if (!Array.isArray(list) || list.length === 0) throw new TargetError('Name at least one target, for example: lanscan scan 192.168.1.0/24');
  if (list.length > MAX_TARGETS) throw new TargetError(`At most ${MAX_TARGETS} targets can be given.`);
  const targets = dedupe(list.map(parseTarget));
  const excludes = dedupe((exclude ?? []).slice(0, MAX_TARGETS).map(parseTarget));
  const total = targets.reduce((a, t) => a + t.count, 0);
  if (total > MAX_HOSTS) throw new TargetError(`The targets hold ${total} addresses; at most ${MAX_HOSTS} can be scanned in one run.`);
  const covered = (t) => targets.some((x) => x.family === t.family && t.first >= x.first && t.last <= x.last);
  const stray = excludes.find((e) => !covered(e));
  if (stray) throw new TargetError(`The excluded address ${stray.text} is not inside any target.`);
  return { targets, excludes, total };
}

function dedupe(items) {
  const seen = new Set();
  return items.filter((t) => { const k = `${t.family}:${t.first}:${t.last}`; if (seen.has(k)) return false; seen.add(k); return true; });
}

/** The plain-text list of targets for display and for the task: `a, b`. */
export const textOf = (items) => items.map((t) => t.text).join(', ');
