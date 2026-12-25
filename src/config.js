// Where the model comes from. The person brings their own: a base URL (an OpenAI-compatible API), a model name and a key. The key is read from the
// environment (LANSCAN_API_KEY) or from a file that only its owner can read, and it is never printed, never put on a command line, and never given to the
// scanner: only the model proxy container holds it (src/proxy/llm-proxy.mjs).
import { readFileSync, statSync } from 'node:fs';
import { isIP } from 'node:net';

export const PROVIDERS = Object.freeze({ openai: 'https://api.openai.com/v1', openrouter: 'https://openrouter.ai/api/v1' });
export class ConfigError extends Error {}
export const CONFIRM = 'I own this network or may test it';

const LOCAL_NAMES = new Set(['localhost', 'host.docker.internal']);
const isPrivateIp = (h) => isIP(h) === 4 && (/^10\./.test(h) || /^192\.168\./.test(h) || /^127\./.test(h) || /^172\.(1[6-9]|2\d|3[01])\./.test(h));

/** True for a model endpoint on this machine or a private network (a local model): plain http is allowed there and no key is needed. */
export function isLocalEndpoint(url) { return LOCAL_NAMES.has(url.hostname) || isPrivateIp(url.hostname); }

function readKeyFile(path) {
  let st;
  try { st = statSync(path); } catch { throw new ConfigError(`The key file ${path} cannot be read.`); }
  if (!st.isFile()) throw new ConfigError(`${path} is not a file.`);
  if (process.platform !== 'win32' && (st.mode & 0o077) !== 0) throw new ConfigError(`The key file ${path} can be read by other users. Run: chmod 600 ${path}`);
  return readFileSync(path, 'utf8').trim();
}

/** { baseUrl, model, key, local } from flags (provider, baseUrl, model, keyFile) and the environment; throws ConfigError with what to do. */
export function resolveLlm({ flags = {}, env = process.env } = {}) {
  const provider = flags.provider ?? env.LANSCAN_PROVIDER;
  let base = flags.baseUrl ?? env.LANSCAN_BASE_URL;
  if (!base && provider) {
    if (!Object.hasOwn(PROVIDERS, provider)) throw new ConfigError(`Unknown provider "${String(provider).slice(0, 20)}". Use ${Object.keys(PROVIDERS).join(' or ')}, or --base-url for another OpenAI-compatible API.`);
    base = PROVIDERS[provider];
  }
  if (!base) throw new ConfigError('Say which model service to use: --provider openai|openrouter, or --base-url URL for another OpenAI-compatible API (a local one works too).');
  let url;
  try { url = new URL(base); } catch { throw new ConfigError('The base URL is not a valid URL.'); }
  if (url.username || url.password) throw new ConfigError('Do not put a key in the base URL; use LANSCAN_API_KEY.');
  const local = isLocalEndpoint(url);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) throw new ConfigError('The model service must use https (plain http is only accepted for a model on this machine or your private network).');
  const model = flags.model ?? env.LANSCAN_MODEL;
  if (!model || !/^[\w./:@+-]{1,100}$/.test(model)) throw new ConfigError('Say which model to use: --model NAME (or LANSCAN_MODEL).');
  const keyFile = flags.keyFile ?? env.LANSCAN_API_KEY_FILE;
  const key = keyFile ? readKeyFile(keyFile) : (env.LANSCAN_API_KEY ?? '').trim();
  if (!key && !local) throw new ConfigError('No API key. Set LANSCAN_API_KEY, or point LANSCAN_API_KEY_FILE (or --key-file) at a file that only you can read.');
  if (/[\s\u0000-\u001f]/.test(key)) throw new ConfigError('The API key contains spaces or control characters.');
  return { baseUrl: url.toString().replace(/\/$/, ''), model, key: key || 'not-needed', local, provider: url.host };
}
