/**
 * The model settings the UI saves: provider or base URL, model name, and the API key. Stored in one file that only the owner can read
 * (<LANSCAN_HOME or ~/.config/lanscan>/settings.json, mode 0600 in a 0700 folder). The key is WRITE-ONLY from the browser's point of view: nothing in this
 * module or the server hands it back, and it is never logged. It goes to the model proxy container exactly as a --key-file key does (src/scan.js).
 * Every value goes through resolveLlm, so the UI accepts what the command line accepts and nothing else.
 */
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { ConfigError, PROVIDERS, resolveLlm } from './config.js';

export const MAX_SETTINGS_BYTES = 8192;
const isPlain = (o) => o !== null && typeof o === 'object' && !Array.isArray(o);

export const settingsDir = (env = process.env) => env.LANSCAN_HOME || join(homedir(), '.config', 'lanscan');

/** { provider, baseUrl, model, key } as saved, or an empty object. A file that is too big, not JSON or not an object is treated as empty. */
export function loadSettings(env = process.env) {
  const file = join(settingsDir(env), 'settings.json');
  try {
    if (!existsSync(file) || statSync(file).size > MAX_SETTINGS_BYTES) return {};
    const j = JSON.parse(readFileSync(file, 'utf8'));
    if (!isPlain(j)) return {};
    const s = (v, n) => (typeof v === 'string' && v.length <= n ? v : '');
    return { provider: s(j.provider, 20), baseUrl: s(j.baseUrl, 300), model: s(j.model, 100), key: s(j.key, 500) };
  } catch { return {}; }
}

/** What the browser may see: never the key, only where a key would come from. */
export function publicSettings(env = process.env) {
  const s = loadSettings(env);
  const keySource = s.key ? 'saved' : ((env.LANSCAN_API_KEY ?? '').trim() ? 'environment' : 'none');
  const provider = s.provider || (s.baseUrl ? 'custom' : (Object.hasOwn(PROVIDERS, env.LANSCAN_PROVIDER ?? '') ? env.LANSCAN_PROVIDER : ''));
  return { saved: Boolean(s.key || s.model || s.provider || s.baseUrl), provider, baseUrl: PROVIDERS[provider] ?? (s.baseUrl || ''), model: s.model || env.LANSCAN_MODEL || '', keySource, providers: Object.keys(PROVIDERS) };
}

/**
 * Checks and saves. `body` is { provider?, baseUrl?, model, key?, clearKey? } straight from the browser (untrusted). A missing key keeps the saved one.
 * Throws ConfigError with a message that is safe to show.
 */
export function saveSettings(body, env = process.env) {
  if (!isPlain(body)) throw new ConfigError('The settings must be an object.');
  const str = (v, n, what) => { if (v === undefined || v === null || v === '') return ''; if (typeof v !== 'string' || v.length > n) throw new ConfigError(`${what} is not valid.`); return v.trim(); };
  const provider = str(body.provider, 20, 'The provider'); const baseUrl = str(body.baseUrl, 300, 'The base URL'); const model = str(body.model, 100, 'The model');
  const newKey = str(body.key, 500, 'The key');
  if (body.clearKey !== undefined && body.clearKey !== true && body.clearKey !== false) throw new ConfigError('clearKey must be true or false.');
  const old = loadSettings(env);
  const key = body.clearKey === true ? '' : (newKey || old.key || '');
  const custom = provider === 'custom' || (!provider && baseUrl);
  const probe = resolveLlm({ flags: custom ? { baseUrl, model } : { provider, model }, env: { LANSCAN_API_KEY: key || (env.LANSCAN_API_KEY ?? '') || 'not-saved-yet-placeholder' } }); // throws ConfigError for a bad URL, model or key; a missing key is allowed here (the scan asks for it)
  const dir = settingsDir(env);
  mkdirSync(dir, { recursive: true, mode: 0o700 }); chmodSync(dir, 0o700);
  const file = join(dir, 'settings.json'); const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify({ provider: custom ? 'custom' : provider, baseUrl: custom ? probe.baseUrl : '', model: probe.model, key })}\n`, { mode: 0o600 });
  renameSync(tmp, file); chmodSync(file, 0o600);
  return publicSettings(env);
}

/** Deletes the saved settings file (including the key). */
export function forgetSettings(env = process.env) { try { unlinkSync(join(settingsDir(env), 'settings.json')); } catch { /* nothing saved */ } }

/** The resolved model settings for a scan: saved first, the environment as a fallback for the key. Throws ConfigError saying what to do. */
export function llmFromSettings(env = process.env) {
  const s = loadSettings(env);
  const custom = s.provider === 'custom' || (!s.provider && s.baseUrl);
  const model = s.model || env.LANSCAN_MODEL;
  if (!model || (!s.provider && !s.baseUrl && !env.LANSCAN_PROVIDER && !env.LANSCAN_BASE_URL)) throw new ConfigError('Choose a model service and a model in Settings first.');
  return resolveLlm({ flags: custom ? { baseUrl: s.baseUrl, model } : { provider: s.provider || undefined, model }, env: { ...env, LANSCAN_API_KEY: s.key || env.LANSCAN_API_KEY || '' } });
}
