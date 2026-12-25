/**
 * General mitigation advice for a finding, chosen by keywords in its class, name and summary. ARTEX has no mitigation field and an AI model's
 * free text is not something to copy into a report as advice, so this is a fixed table written by us: it is the same for the same kind of
 * finding, it carries nothing from the scanned device, and the report says it was not tested against the device.
 * First matching topic wins, so list the specific ones before the broad ones.
 */
const TOPICS = Object.freeze([
  { topic: 'SNMP', match: /\bsnmp\b|community string|onesixtyone/, steps: [
    'Turn SNMP off if you do not use it (printers and routers often ship with it on).',
    'If you need it, use SNMPv3 with authentication and encryption, and remove the v1 and v2c communities.',
    'Otherwise replace `public` and `private` with long random community strings and make them read-only.',
    'Allow SNMP (UDP 161) only from the management host, with a firewall or the device\'s access list.',
  ] },
  { topic: 'SMB / NetBIOS', match: /\bsmb\b|netbios|samba|cifs|file share|\bshares?\b/, steps: [
    'Disable SMBv1 and guest or anonymous access; require sign-in for every share.',
    'Remove shares nobody needs and give the rest the least access that works (read-only where possible).',
    'Turn on SMB signing and keep the system patched.',
    'Do not expose SMB (TCP 445, 139) beyond the hosts that need it.',
  ] },
  { topic: 'TLS / certificates', match: /\btls\b|\bssl\b|certificate|cipher|heartbleed|sslv|tlsv1\.[01]\b/, steps: [
    'Allow only TLS 1.2 and 1.3; turn off SSLv3, TLS 1.0 and 1.1.',
    'Remove weak ciphers (RC4, 3DES, export and NULL suites) and prefer forward-secret suites.',
    'Replace an expired, self-signed-in-production or mismatched certificate with a valid one, and renew before it expires.',
    'If the device\'s firmware cannot do this, update it, or put it behind a reverse proxy that can.',
  ] },
  { topic: 'UPnP', match: /upnp|ssdp|igd\b/, steps: [
    'Disable UPnP on the router and on devices that do not need it.',
    'If an application needs it, turn off port mapping from the LAN side and review existing mappings.',
    'Never let UPnP or SSDP (UDP 1900) be reachable from the internet.',
  ] },
  { topic: 'Redis', match: /redis/, steps: [
    'Bind Redis to localhost or a private interface and keep it off every untrusted network.',
    'Set `requirepass` (or ACL users) with a long random password and turn on protected mode.',
    'Disable or rename dangerous commands (`CONFIG`, `FLUSHALL`, `SLAVEOF`) and run Redis as an unprivileged user.',
  ] },
  { topic: 'MQTT', match: /mqtt|mosquitto/, steps: [
    'Require a username and password (or client certificates) and set `allow_anonymous false`.',
    'Use TLS (port 8883) instead of plain 1883.',
    'Add topic access rules so a client can reach only its own topics, and do not expose the broker to the internet.',
  ] },
  { topic: 'LDAP', match: /ldap/, steps: [
    'Turn off anonymous binds and require authentication.',
    'Use LDAPS or StartTLS, never plain LDAP, for anything that carries credentials.',
    'Limit what a normal account may read and allow connections only from the hosts that need the directory.',
  ] },
  { topic: 'Database', match: /mysql|mariadb|postgres|mongodb|database|\bsql server\b/, steps: [
    'Bind the database to localhost or a private interface and firewall its port to the application hosts.',
    'Remove default and empty-password accounts, and give each application its own least-privilege account.',
    'Turn on TLS for connections and keep the server patched.',
  ] },
  { topic: 'SSH / Telnet', match: /\bssh\b|telnet|dropbear/, steps: [
    'Disable Telnet; use SSH.',
    'Use key-based sign-in and turn off password sign-in, and disable root login.',
    'Remove weak algorithms (old key exchange, CBC ciphers, SHA-1 MACs) and update the SSH server.',
    'Limit SSH to the management hosts.',
  ] },
  { topic: 'Default or weak credentials', match: /default (credential|password|login|account)|weak (password|credential)|empty password|no password|unauthenticated|without authentication|anonymous/, steps: [
    'Change every default password at once and use a unique long password (a password manager helps).',
    'Where the device allows it, require sign-in on every service and remove accounts you do not use.',
    'Restrict the management interface to a trusted host or VLAN.',
  ] },
  { topic: 'Web interface', match: /\bhttp\b|web (interface|admin|ui)|admin panel|login page|cleartext|plain ?text|xss|csrf|header/, steps: [
    'Serve the management interface over HTTPS only and redirect plain HTTP.',
    'Put it behind a sign-in, keep it off the internet, and limit it to the management network.',
    'Update the device firmware; add the missing security headers if the device lets you.',
  ] },
]);

const GENERIC = Object.freeze({ topic: 'General', steps: [
  'Update the device firmware or software to the latest version from the vendor.',
  'Turn off the service or feature the finding is about if you do not need it.',
  'Limit who can reach it: firewall it to the hosts that need it, or move the device to its own network (VLAN).',
  'Change default credentials and remove accounts you do not use.',
] });

export const MITIGATION_NOTE = 'General guidance from lanscan for this kind of issue. It was not tested against this device: check the vendor\'s documentation for the exact setting, and scan again afterwards.';

/** { topic, steps, note } for a sanitised finding, never null. Matching uses only the finding's own text and never changes with it beyond the topic. */
export function mitigationFor(f) {
  const text = `${f.vulnclass ?? ''} ${f.name ?? ''} ${f.summary ?? ''}`.toLowerCase();
  const hit = TOPICS.find((t) => t.match.test(text)) ?? GENERIC;
  return { topic: hit.topic, steps: [...hit.steps], note: MITIGATION_NOTE };
}

export const MITIGATION_TOPICS = Object.freeze([...TOPICS.map((t) => t.topic), GENERIC.topic]);
