/**
 * The devices a scan saw, for the graph in the UI, worked out from what the scanner printed (nmap, arp-scan, fping, nbtscan, onesixtyone output, plus the lines
 * the AI agents' own scripts and common tools print and the facts and assets they record as JSON: `OPEN ip:port`, http status lines, `ip neigh`, `arp -a`, masscan, nmap greppable) and from the addresses in the findings. This is a best-effort reading of text that devices and an AI model wrote, so:
 *  - only private IPv4 addresses inside the scan's targets become devices (a banner cannot add a node for an address the scan was not pointed at);
 *  - the kind (router, printer, ...) is a guess from ports and words, shown as a guess, and never decides anything but the icon;
 *  - every piece of text is cut to length, and the UI draws it with textContent only.
 * Each command carries `scan`, the device-bearing lines of its whole output (up to 8,000 characters; not saved), because the shown `output` is cut to 1,500 characters
 * and a long sweep would lose its later hosts. A format this file does not know is not read: add it here, with a test.
 */
export const KINDS = Object.freeze(['router', 'printer', 'nas', 'camera', 'media', 'phone', 'computer', 'server', 'iot', 'unknown']);
export const MAX_DEVICES = 256;
const MAX_PORTS = 40; const MAX_HINT = 600;

const IPV4 = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;
const isPrivate = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
const toInt = (ip) => ip.split('.').reduce((a, o) => a * 256 + Number(o), 0);
const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const word = (s, n) => clip(String(s ?? '').replace(/[^\x20-\x7e]/g, '').trim(), n);

const IP = '((?:\\d{1,3}\\.){3}\\d{1,3})';
const PORT_NAMES = { 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'domain', 80: 'http', 139: 'netbios-ssn', 443: 'https', 445: 'microsoft-ds', 515: 'printer', 554: 'rtsp', 631: 'ipp', 1883: 'mqtt', 1900: 'upnp', 3389: 'ms-wbt-server', 5900: 'vnc', 8008: 'http', 8080: 'http-proxy', 8443: 'https-alt', 9100: 'jetdirect' };

/**
 * An agent records what it saw as one JSON line {"facts":[{summary, evidence, confidence, outcome}]}, with the address inside a sentence. The addresses in the summary and
 * evidence of a fact that is observed or verified are devices; a range (192.168.64.0/24) is not an address. Anything that is not that shape gives [].
 */
function factHosts(raw) {
  if (!raw.startsWith('{"facts"') || raw.length > 60_000) return [];
  let j; try { j = JSON.parse(raw); } catch { return []; }
  if (!Array.isArray(j?.facts)) return [];
  const out = [];
  for (const f of j.facts.slice(0, 50)) {
    if (f === null || typeof f !== 'object' || !(f.confidence === 'observed' || f.outcome === 'verified')) continue;
    const text = `${typeof f.summary === 'string' ? f.summary : ''} ${typeof f.evidence === 'string' ? f.evidence : ''}`;
    for (const ip of text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b(?![\d/])/g) ?? []) out.push([ip, typeof f.summary === 'string' ? f.summary : '']);
  }
  return out;
}

/**
 * An agent also records {"assets":[{type:"ip", ip, open_ports:[{port, service}], description}, {type:"service", ip, port, service_name | url}]}. Each asset with a private
 * address is a device, and its open ports and service entries are ports. Anything that is not that shape gives [].
 */
function assetHosts(raw) {
  if (!raw.startsWith('{"assets"') || raw.length > 120_000) return [];
  let j; try { j = JSON.parse(raw); } catch { return []; }
  if (!Array.isArray(j?.assets)) return [];
  const isPort = (n) => Number.isInteger(n) && n >= 1 && n <= 65535;
  const out = [];
  for (const a of j.assets.slice(0, 400)) {
    if (a === null || typeof a !== 'object' || typeof a.ip !== 'string' || !/^(?:\d{1,3}\.){3}\d{1,3}$/.test(a.ip)) continue;
    const ports = [];
    for (const p of Array.isArray(a.open_ports) ? a.open_ports.slice(0, MAX_PORTS) : []) if (p !== null && typeof p === 'object' && isPort(p.port)) ports.push([p.port, typeof p.service === 'string' && p.service !== 'unknown' ? p.service : '']);
    if (isPort(a.port)) ports.push([a.port, typeof a.service_name === 'string' && a.service_name !== 'unknown' ? a.service_name : '']);
    out.push({ ip: a.ip, ports, why: typeof a.description === 'string' ? a.description : '' });
  }
  return out;
}

/** Rules in order; the first that matches wins. `ports` is a Set of numbers, `t` the lower-cased words seen for the device. */
const RULES = [
  ['printer', (p, t) => p.has(9100) || p.has(631) || p.has(515) || /printer|officejet|laserjet|deskjet|inkjet|brother |epson|canon pixma|jetdirect|\bipp\b|cups/.test(t)],
  ['camera', (p, t) => p.has(554) || p.has(8554) || /camera|ipcam|hikvision|dahua|axis comm|reolink|onvif|rtsp|foscam|amcrest/.test(t)],
  ['nas', (p, t) => /synology|qnap|diskstation|\bnas\b|readynas|drobo|freenas|truenas|western digital|my cloud/.test(t) || ((p.has(445) || p.has(139)) && (p.has(5000) || p.has(5001) || p.has(548) || p.has(2049)))],
  ['router', (p, t, g) => /router|gateway|modem|openwrt|mikrotik|ubiquiti|unifi|netgear|tp-link|asus rt|linksys|fritz|orbi|eero|internetgatewaydevice|wan ?ipconnection|cable modem|dd-wrt|pfsense|opnsense/.test(t) || (g && (p.has(53) || p.has(1900) || p.has(80) || p.has(443)))],
  ['media', (p, t) => p.has(8008) || p.has(8009) || p.has(8060) || p.has(7000) || /chromecast|roku|apple ?tv|smart ?tv|samsung tv|lg webos|sonos|airplay|dlna|bravia|fire ?tv|kodi|plex|spotify/.test(t)],
  ['phone', (p, t) => /iphone|ipad|android|pixel|galaxy|phone|tablet/.test(t)],
  ['iot', (p, t) => p.has(1883) || p.has(8883) || p.has(5683) || /mqtt|zigbee|hue bridge|philips hue|tasmota|esphome|shelly|tuya|smart plug|thermostat|nest |ring |homekit|home assistant|sensor|bulb/.test(t)],
  ['computer', (p, t) => p.has(3389) || p.has(5900) || /macbook|imac|windows|desktop|laptop|\bpc\b|workstation|ubuntu desktop|mac os/.test(t)],
  ['server', (p) => [22, 21, 25, 3306, 5432, 6379, 27017, 389, 1433, 8080, 8443, 80, 443].some((x) => p.has(x))],
];

/** The icon name for a device from its open ports, the words seen near it, and whether it looks like the gateway. */
export function classify(ports, words, gateway) {
  const p = new Set(ports); const t = words.toLowerCase();
  for (const [kind, test] of RULES) if (test(p, t, gateway)) return kind;
  return 'unknown';
}

/** 192.168.001.010 and 192.168.1.10 are one host; an octet over 255 is not an address. */
function canon(ip) {
  const o = String(ip).split('.').map((x) => (/^\d{1,3}$/.test(x) ? Number(x) : NaN));
  return o.length === 4 && o.every((n) => n <= 255) ? o.join('.') : null;
}
function entry(map, raw) {
  const ip = canon(raw); if (ip === null) return null;
  let d = map.get(ip);
  if (!d && map.size < MAX_DEVICES) { d = { ip, name: '', mac: '', vendor: '', ports: new Map(), hint: [], alive: false }; map.set(ip, d); }
  return d ?? null;
}
function addPort(d, port, proto, service = '', version = '') {
  if (!d || d.ports.size >= MAX_PORTS || !(port >= 1 && port <= 65535)) return;
  d.alive = true;
  const key = `${port}/${proto}`; const old = d.ports.get(key);
  d.ports.set(key, { port, proto, service: word(service || old?.service || PORT_NAMES[port] || '', 30), version: word(version || old?.version || '', 80) });
}
const addHint = (d, line) => { if (d && d.hint.join(' ').length < MAX_HINT) d.hint.push(clip(line.trim(), 160)); };

/**
 * { ip, name, mac, vendor, kind, ports: [{ port, proto, service, version }], findings: [index...], worst } for every device seen, sorted by address.
 * `commands` is sanitiseCommands().items, `findings` sanitiseFindings(), `targets` parseTargets().targets (each { family, first, last }) or null to accept any private address.
 */
export function devicesFrom({ commands = [], findings = [], targets = null } = {}) {
  const inScope = (raw) => { const ip = canon(raw); return ip !== null && isPrivate(ip) && (!targets || targets.some((t) => t.family === 4 && BigInt(toInt(ip)) >= BigInt(t.first) && BigInt(toInt(ip)) <= BigInt(t.last))); };
  const map = new Map();
  for (const c of commands) {
    const lines = String(c.scan ?? c.output ?? '').split('\n');
    let cur = null; let pend = null;
    for (const raw of lines) {
      const line = raw.slice(0, 300);
      if (raw.startsWith('{"assets"')) { for (const a of assetHosts(raw)) { if (inScope(a.ip)) { const dev = entry(map, a.ip); if (dev) { dev.alive = true; for (const [p, sv] of a.ports) addPort(dev, p, 'tcp', sv); addHint(dev, a.why); } } } continue; }
      if (raw.startsWith('{"facts"')) { for (const [ip, why] of factHosts(raw)) { if (inScope(ip)) { const dev = entry(map, ip); if (dev) { dev.alive = true; addHint(dev, why); } } } continue; }
      let m = /^Nmap scan report for (?:(\S+) \()?((?:\d{1,3}\.){3}\d{1,3})\)?\s*$/.exec(line);
      if (m) { cur = inScope(m[2]) ? entry(map, m[2]) : null; if (cur) { if (m[1]) cur.name = word(m[1], 80); addHint(cur, m[1] ?? ''); } continue; }
      if (cur) {
        if (/^Host is up/.test(line)) { cur.alive = true; continue; }
        m = /^(\d{1,5})\/(tcp|udp)\s+(open(?:\|filtered)?)\s+(\S+)\s*(.*)$/.exec(line);
        if (m && cur.ports.size < MAX_PORTS) { cur.alive = true; const port = Number(m[1]); if (port >= 1 && port <= 65535) { cur.ports.set(`${port}/${m[2]}`, { port, proto: m[2], service: word(m[4], 30), version: word(m[5], 80) }); addHint(cur, `${m[4]} ${m[5]}`); } continue; }
        m = /^MAC Address: ((?:[0-9A-F]{2}:){5}[0-9A-F]{2})(?: \((.{1,60})\))?/i.exec(line);
        if (m) { cur.mac = m[1].toUpperCase(); cur.vendor = word(m[2], 60); addHint(cur, m[2] ?? ''); continue; }
        if (/^\s*$/.test(line)) { cur = null; continue; }
        if (/^\|/.test(line)) { addHint(cur, line.replace(/^\|[_ ]*/, '')); continue; }
      }
      // what the agents' own scripts and common tools print, one fact per line
      m = new RegExp(`^OPEN\\s+${IP}:(\\d{1,5})\\b`, 'i').exec(line) ?? new RegExp(`^${IP}:(\\d{1,5})\\s+open\\b`, 'i').exec(line);
      if (m) { if (inScope(m[1])) addPort(entry(map, m[1]), Number(m[2]), 'tcp'); continue; }
      m = new RegExp(`^Discovered open port (\\d{1,5})/(tcp|udp) on ${IP}`).exec(line);
      if (m) { if (inScope(m[3])) addPort(entry(map, m[3]), Number(m[1]), m[2]); continue; }
      m = new RegExp(`^Host: ${IP} \\(([^)]{0,80})\\)\\s+(Status: Up|Ports: (.*))`).exec(line);
      if (m) {
        if (inScope(m[1])) {
          const d = entry(map, m[1]);
          if (d) { d.alive = true; if (m[2]) d.name ||= word(m[2], 80); for (const p of (m[4] ?? '').split(',')) { const q = /^\s*(\d{1,5})\/open\/(tcp|udp)\/\/([^/]*)\/\/([^/]*)/.exec(p); if (q) addPort(d, Number(q[1]), q[2], q[3], q[4]); } }
        }
        continue;
      }
      m = new RegExp(`^${IP}\\s+dev\\s+\\S+\\s+lladdr\\s+((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\\s+(\\w+)`, 'i').exec(line);
      if (m) { if (inScope(m[1]) && !/^(FAILED|INCOMPLETE)$/i.test(m[3])) { const d = entry(map, m[1]); if (d) { d.alive = true; d.mac ||= m[2].toUpperCase(); } } continue; }
      m = new RegExp(`\\(${IP}\\) at ((?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2})\\b`, 'i').exec(line);
      if (m) { if (inScope(m[1])) { const d = entry(map, m[1]); if (d) { d.alive = true; d.mac ||= m[2].toUpperCase(); } } continue; }
      m = new RegExp(`^=+\\s*(https?)://${IP}(?::(\\d{1,5}))?\\S*\\s*=+$`).exec(line);
      if (m) { pend = { scheme: m[1], ip: m[2], port: m[3] }; continue; }
      m = /^code=(\d{3})\b/.exec(line);
      if (m && pend) { const p = pend; pend = null; if (m[1] !== '000' && inScope(p.ip)) addPort(entry(map, p.ip), Number(p.port ?? (p.scheme === 'https' ? 443 : 80)), 'tcp', p.scheme === 'https' ? 'https' : 'http'); continue; }
      m = new RegExp(`\\b([1-5]\\d\\d)\\s+(https?)://${IP}(?::(\\d{1,5}))?(?:[/\\s]|$)`).exec(line);
      if (m) { if (inScope(m[3])) addPort(entry(map, m[3]), Number(m[4] ?? (m[2] === 'https' ? 443 : 80)), 'tcp', m[2] === 'https' ? 'https' : 'http'); continue; }
      // one device per line in the other tools: arp-scan "IP<TAB>MAC<TAB>vendor", fping "IP is alive", nbtscan "IP NAME ...", onesixtyone "IP [community] text"
      m = /^((?:\d{1,3}\.){3}\d{1,3})\s+((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\s+(.{1,80})$/i.exec(line);
      if (m && inScope(m[1])) { const d = entry(map, m[1]); if (d) { d.alive = true; d.mac = m[2].toUpperCase(); d.vendor = word(m[3], 60); addHint(d, m[3]); } continue; }
      m = /^((?:\d{1,3}\.){3}\d{1,3}) is alive\b/.exec(line);
      if (m && inScope(m[1])) { const d = entry(map, m[1]); if (d) d.alive = true; continue; }
      m = /^((?:\d{1,3}\.){3}\d{1,3})\s+\[[^\]]{1,40}\]\s+(.{1,200})$/.exec(line);
      if (m && inScope(m[1])) { const d = entry(map, m[1]); if (d) { d.alive = true; addHint(d, m[2]); } continue; }
      m = /^((?:\d{1,3}\.){3}\d{1,3})\s+([A-Za-z0-9_.-]{1,30})\s+(?:<\w+>|[A-Z]{3,}|\d)/.exec(line);
      if (m && inScope(m[1]) && /nbtscan|nmblookup|NetBIOS/i.test(c.command)) { const d = entry(map, m[1]); if (d) { d.alive = true; d.name ||= word(m[2], 80); addHint(d, line); } }
    }
  }
  // addresses named by a finding are devices too, and carry the finding
  findings.forEach((f, i) => {
    for (const a of f.assets ?? []) {
      for (const ip of a.match(IPV4) ?? []) {
        if (!inScope(ip)) continue;
        const d = entry(map, ip); if (!d) continue;
        d.alive = true; (d.fi ??= []).push(i); addHint(d, `${f.name} ${f.vulnclass}`);
      }
    }
  });
  const rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const out = [...map.values()].filter((d) => d.alive || d.ports.size || d.fi).map((d) => {
    const ports = [...d.ports.values()].sort((a, b) => a.port - b.port);
    const last = Number(d.ip.split('.')[3]);
    const text = `${d.name} ${d.vendor} ${d.hint.join(' ')}`;
    const fi = [...new Set(d.fi ?? [])];
    const worst = fi.length ? fi.map((i) => findings[i].severity).sort((a, b) => rank[a] - rank[b])[0] : null;
    return { ip: d.ip, name: d.name, mac: d.mac, vendor: d.vendor, kind: classify(ports.map((x) => x.port), text, last === 1 || last === 254), ports, findings: fi, worst };
  });
  return out.sort((a, b) => toInt(a.ip) - toInt(b.ip));
}
