// Which private networks THIS computer is on, so a target on another one (a typo such as 192.168.1.x on a 192.168.254.x network) can be pointed out
// before a scan that would only time out. Reads the interface list the operating system gives; it sends nothing.
import { networkInterfaces } from 'node:os';

const v4 = (s) => s.split('.').reduce((a, o) => (a << 8n) | BigInt(o), 0n);
const PRIVATE = [['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16]].map(([a, p]) => [v4(a), p]);
const isPrivate = (n) => PRIVATE.some(([base, p]) => (n >> BigInt(32 - p)) === (base >> BigInt(32 - p)));

/** [{ text: '192.168.254.0/24', first, last }] for each private IPv4 network this computer has an address on. */
export function localNetworks(interfaces = networkInterfaces) {
  const found = [];
  for (const list of Object.values(interfaces())) {
    for (const i of list ?? []) {
      if (i.family !== 'IPv4' || i.internal || !/^\d+\.\d+\.\d+\.\d+$/.test(i.address ?? '') || !/^\d+\.\d+\.\d+\.\d+$/.test(i.netmask ?? '')) continue;
      const a = v4(i.address); const m = v4(i.netmask);
      if (!isPrivate(a)) continue;
      const first = a & m; const last = first | (~m & 0xffffffffn);
      const prefix = m.toString(2).split('1').length - 1;
      found.push({ text: `${[24, 16, 8, 0].map((s) => Number((first >> BigInt(s)) & 255n)).join('.')}/${prefix}`, first, last });
    }
  }
  return found;
}

/** The targets (as parseTarget returns them) that lie outside every network in `nets`; IPv6 targets are not judged. */
export const offNetwork = (targets, nets) => targets.filter((t) => t.family === 4 && !nets.some((n) => t.first >= n.first && t.last <= n.last));
