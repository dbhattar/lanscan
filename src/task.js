// The task the scanner is given. Everything in it comes from a fixed menu or from addresses that targets.js has validated: no other text from the
// person, and nothing from the network, is ever written into it.
export const DEPTHS = Object.freeze({
  quick: Object.freeze({ label: 'Quick', minutes: 10, tokens: 1_050_000, focus: 'a fast survey: find the live devices, list their open services, and check each for obvious problems such as default or missing passwords, exposed admin pages and outdated software' }),
  standard: Object.freeze({ label: 'Standard', minutes: 30, tokens: 3_000_000, focus: 'find the live devices, list their open services, and test each for default or weak credentials, exposed admin and file-sharing services, outdated software with known vulnerabilities, and insecure web interfaces' }),
  deep: Object.freeze({ label: 'Deep', minutes: 60, tokens: 6_000_000, focus: 'a thorough review: find the live devices and every open service, and test each for default or weak credentials, exposed admin and file-sharing services, outdated software with known vulnerabilities, insecure web interfaces, weak encryption settings and network-level exposure' }),
});
/** What is installed in the scanner image (docker/Dockerfile.min), so the agent does not have to find out by trying. Fixed text; a test keeps it in step with the Dockerfile. */
/** Skills baked into the image that the agents must be allowed to invoke (see ArtexClient.enableSkills). */
export const SKILLS = Object.freeze(['lan-services']);
export const TOOLS_NOTE = 'Tools installed besides nmap, nuclei, httpx, ffuf, katana, sqlmap, hydra and ssh-audit: snmpwalk and onesixtyone (the SNMP MIB files are not installed, so give object ids as numbers), smbclient, nbtscan, sslscan, testssl (the command is testssl, not testssl.sh), upnpc, avahi-browse, ldapsearch, redis-cli, mysql, mosquitto_sub and traceroute. Before testing any service that is not plain HTTP (SNMP, SMB, TLS settings, UPnP, Redis, MQTT, LDAP, databases, SSH), invoke the skill named lan-services.';
export const TASK_SETTINGS = Object.freeze({ turbo: true, target_gate: false, coverage_enabled: true, task_mode: 'coverage', coverage_profile: 'recon_surface' });

/** `targets` and `excludes` are parseTargets() results (validated); `depth` one of DEPTHS; `minutes` a whole number. */
export function buildTask({ targets, excludes = [], depth, minutes }) {
  const d = Object.hasOwn(DEPTHS, depth) ? DEPTHS[depth] : null;
  if (!d) throw new Error(`unknown depth: ${String(depth).slice(0, 20)}`);
  if (!Number.isInteger(minutes) || minutes < 5 || minutes > 480) throw new Error('minutes must be a whole number from 5 to 480');
  const list = targets.map((t) => t.text).join(', ');
  const skip = excludes.length ? ` Never touch these addresses: ${excludes.map((t) => t.text).join(', ')}.` : '';
  return {
    name: `Network scan of ${targets.length} ${targets.length === 1 ? 'target' : 'targets'}`,
    description: `Security test of a private network that belongs to the person who asked for this test. Only these addresses are in scope: ${list}.${skip}`,
    goal: `Find and report the security weaknesses of the devices at these private addresses: ${list}. ${d.focus.charAt(0).toUpperCase()}${d.focus.slice(1)}. Be gentle: scan at a modest rate, do not run denial-of-service tests, and do not change or delete anything on a device.${skip} Do not scan any other address. Report each finding with evidence. ${TOOLS_NOTE}`,
    timeout_seconds: minutes * 60,
    ...TASK_SETTINGS,
  };
}
