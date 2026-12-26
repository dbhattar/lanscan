// lanscan web interface. Everything that came from a scanned device or an AI model is put on the page with textContent (never as markup),
// and the page's CSP allows no inline script, so text from a device cannot become markup or code.
const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
const KIND_LABEL = { router: 'Router / gateway', printer: 'Printer', nas: 'Storage (NAS)', camera: 'Camera', media: 'Media / TV', phone: 'Phone / tablet', computer: 'Computer', server: 'Server', iot: 'Smart device', unknown: 'Unknown device' };
const PHASE = { starting: 'Starting the scanner', running: 'Scanning', collecting: 'Collecting the results', advising: 'Writing mitigation steps', done: 'Finished', failed: 'Did not finish' };
const REASON = { budget: 'it used up its model-token budget', time_limit: 'it reached its time limit', cancelled: 'you stopped it', backend_failed: 'the scanner could not continue (often the model service refused a call)', instance_stopped: 'the scanner stopped unexpectedly', proxy_failed: 'the model proxy stopped unexpectedly', start_failed: 'the scanner did not start', collect_failed: 'the results could not be read completely' };
const reduceMotion = matchMedia('(prefers-reduced-motion: reduce)').matches;

/* ---------- small helpers ---------- */
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props ?? {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') el.className = v; else if (k.startsWith('on')) el.addEventListener(k.slice(2), v); else if (k === 'value') el.value = v; else if (k === 'checked' || k === 'disabled' || k === 'open') el[k] = v; else el.setAttribute(k, v === true ? '' : String(v));
  }
  add(el, kids); return el;
}
function add(el, kids) { for (const k of kids.flat(Infinity)) { if (k === null || k === undefined || k === false) continue; el.append(k instanceof Node ? k : document.createTextNode(String(k))); } }
const NS = 'http://www.w3.org/2000/svg';
function s(tag, attrs, ...kids) { const el = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs ?? {})) el.setAttribute(k, String(v)); add(el, kids); return el; }
const icon = (name) => { const e = s('svg', { class: 'ico', 'aria-hidden': 'true' }); e.append(s('use', { href: `#i-${name}` })); return e; };
const sevBadge = (sev) => h('span', { class: `badge sev-${sev}` }, sev);
const clear = (el) => { while (el.firstChild) el.firstChild.remove(); return el; };
const num = (n) => (Number.isFinite(n) ? n.toLocaleString('en') : '–');
const when = (iso) => { const d = new Date(iso); return Number.isFinite(d.getTime()) ? d.toLocaleString() : ''; };
const clock = (iso) => { const d = new Date(iso); return Number.isFinite(d.getTime()) ? d.toLocaleTimeString() : ''; };
const mins = (ms) => `${Math.floor(ms / 60000)}:${String(Math.floor(ms / 1000) % 60).padStart(2, '0')}`;
const idDate = (id) => { const m = /^(\d{4})(\d\d)(\d\d)-(\d\d)(\d\d)(\d\d)/.exec(id); return m ? when(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6])) : id; };
const toolOf = (cmd) => { const w = String(cmd).trim().split(/\s+/).filter((x) => !/^(sudo|timeout|env|nice|stdbuf)$/.test(x) && !/^\d+$/.test(x) && !x.startsWith('-') && !x.includes('='))[0] ?? ''; return w.split('/').pop().slice(0, 24) || 'command'; };

function toast(msg, kind = '') { const t = h('div', { class: `toast ${kind}` }, msg); $('#toasts').append(t); setTimeout(() => t.remove(), 6000); }
const $ = (q, r = document) => r.querySelector(q);

/* ---------- talking to the server ---------- */
const tokenMatch = /token=([0-9a-f]{64})/.exec(location.hash);
if (tokenMatch) { sessionStorage.setItem('lanscan-token', tokenMatch[1]); history.replaceState(null, '', `${location.pathname}#/`); }
async function api(method, path, body) {
  const r = await fetch(path, { method, headers: { 'x-lanscan-token': sessionStorage.getItem('lanscan-token') ?? '', ...(body !== undefined ? { 'content-type': 'application/json' } : {}) }, body: body !== undefined ? JSON.stringify(body) : undefined });
  const ct = r.headers.get('content-type') ?? '';
  const data = ct.includes('json') ? await r.json().catch(() => ({})) : null;
  if (!r.ok) { const e = new Error(r.status === 401 ? 'This page is not signed in. Open the address that "lanscan ui" printed in your terminal.' : (data?.error ?? `Request failed (${r.status})`)); e.status = r.status; throw e; }
  return data ?? r;
}
async function download(path, filename) {
  const r = await api('GET', path); const blob = await r.blob(); const url = URL.createObjectURL(blob);
  const a = h('a', { href: url, download: filename }); document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 2000);
}

/* ---------- router ---------- */
let timers = []; let cleanup = null; let status = null;
const every = (fn, ms) => { const t = setInterval(fn, ms); timers.push(t); return t; };
function route() {
  timers.forEach(clearInterval); timers = []; cleanup?.(); cleanup = null;
  const hash = location.hash.replace(/^#/, '') || '/'; const app = clear($('#app'));
  const m = /^\/reports\/([\w-]{1,40})$/.exec(hash);
  nav(hash.startsWith('/reports') ? 'reports' : hash === '/settings' ? 'settings' : 'scan');
  if (m) return viewReport(app, m[1]);
  if (hash === '/reports') return viewReports(app);
  if (hash === '/settings') return viewSettings(app);
  return viewScan(app);
}
function nav(on) { const n = clear($('#nav')); for (const [k, t, href] of [['scan', 'Scan', '#/'], ['reports', 'Reports', '#/reports'], ['settings', 'Settings', '#/settings']]) n.append(h('a', { href, class: on === k ? 'on' : '' }, t)); }
async function refreshStatus() {
  try {
    status = await api('GET', '/api/status'); const set = await api('GET', '/api/settings');
    const c = clear($('#chips'));
    c.append(h('span', { class: `chip ${status.docker ? 'good' : 'bad'}` }, status.docker ? 'Docker running' : 'Docker not running'));
    c.append(h('span', { class: `chip ${status.image ? 'good' : 'warn'}` }, status.image ? 'Scanner image ready' : 'Scanner image missing'));
    c.append(h('span', { class: `chip ${set.model && set.keySource !== 'none' ? 'good' : 'warn'}` }, set.model ? `${set.model.split('/').pop()}` : 'No model set'));
  } catch (e) { clear($('#chips')).append(h('span', { class: 'chip bad' }, e.status === 401 ? 'Not signed in' : 'Server not reachable')); }
}

/* ---------- scan view: form or live ---------- */
const form = { targets: [], excludes: [], depth: 'standard', minutes: '', budget: '', raw: false, advice: true, confirm: '' };
let dismissed = null; let live = null;

async function viewScan(app) {
  await refreshStatus();
  every(refreshStatus, 10000);
  let sc; try { sc = await api('GET', '/api/scan'); } catch (e) { return app.append(h('div', { class: 'banner bad' }, e.message)); }
  if (sc.phase === 'idle' || (['done', 'failed'].includes(sc.phase) && dismissed === sc.startedAt)) return scanForm(app);
  liveView(app, sc);
}

function tagInput(list, placeholder, label) {
  const box = h('div', { class: 'tags' }); const input = h('input', { type: 'text', placeholder, 'aria-label': label });
  const draw = () => { box.querySelectorAll('.tag').forEach((t) => t.remove()); list.forEach((v, i) => box.insertBefore(h('span', { class: 'tag' }, v, h('button', { type: 'button', 'aria-label': `Remove ${v}`, onclick: () => { list.splice(i, 1); draw(); } }, '×')), input)); };
  const commit = () => { for (const p of input.value.split(/[\s,]+/).filter(Boolean)) if (!list.includes(p)) list.push(p); input.value = ''; draw(); };
  input.addEventListener('keydown', (e) => { if (['Enter', ',', ' '].includes(e.key)) { e.preventDefault(); commit(); } else if (e.key === 'Backspace' && !input.value && list.length) { list.pop(); draw(); } });
  input.addEventListener('blur', commit); box.append(input); draw(); box.addEventListener('click', () => input.focus());
  box.commit = commit; box.redraw = draw; return box;
}

function scanForm(app) {
  const set = {}; const warn = h('div');
  const targetsBox = tagInput(form.targets, 'e.g. 192.168.1.0/24 (Enter to add)', 'Addresses or ranges to scan');
  const excludesBox = tagInput(form.excludes, 'addresses to leave out (optional)', 'Addresses to leave out');
  const depths = h('div', { class: 'depths' });
  const drawDepths = () => { clear(depths); for (const [k, d] of Object.entries(status?.depths ?? {})) depths.append(h('button', { type: 'button', class: `depth ${form.depth === k ? 'on' : ''}`, 'aria-pressed': String(form.depth === k), onclick: () => { form.depth = k; drawDepths(); } }, h('b', null, d.label), h('span', { class: 'small mute' }, `up to ${d.minutes} min · ${num(d.tokens)} model tokens`))); };
  drawDepths();
  const sugg = h('div', { class: 'suggest small mute' }, (status?.networks?.length ? ['This computer is on: ', ...status.networks.map((n) => h('button', { type: 'button', class: 'link', onclick: () => { if (!form.targets.includes(n)) form.targets.push(n); targetsBox.redraw(); sync(); } }, n)).flatMap((b, i) => (i ? [', ', b] : [b]))] : []));
  const phrase = status?.confirm ?? '';
  const start = h('button', { class: 'primary', type: 'button', disabled: true }, 'Start scan');
  const conf = h('input', { type: 'text', placeholder: phrase, value: form.confirm, autocomplete: 'off', 'aria-label': 'Confirmation sentence' });
  const sync = () => { form.confirm = conf.value; start.disabled = conf.value.trim() !== phrase || !(form.targets.length || targetsBox.querySelector('input').value.trim()); };
  conf.addEventListener('input', sync); targetsBox.addEventListener('click', sync); targetsBox.addEventListener('keyup', sync); sync();
  const num2 = (key, ph) => h('input', { type: 'number', placeholder: ph, value: form[key], onchange: (e) => { form[key] = e.target.value; } });
  start.addEventListener('click', async () => {
    targetsBox.commit(); excludesBox.commit(); sync(); if (start.disabled) return;
    start.disabled = true;
    try {
      const body = { targets: form.targets, excludes: form.excludes, depth: form.depth, raw: form.raw, advice: form.advice, confirm: conf.value.trim() };
      if (form.minutes) body.minutes = Number(form.minutes); if (form.budget) body.budget = Number(form.budget);
      await api('POST', '/api/scan/start', body); form.confirm = ''; dismissed = null; route();
    } catch (e) { toast(e.message, 'bad'); sync(); }
  });
  api('GET', '/api/settings').then((st) => {
    if (!status?.docker) warn.append(h('div', { class: 'banner bad' }, 'Docker is not running. Start Docker Desktop (or your Docker engine) and reload.'));
    else if (!status.image) warn.append(h('div', { class: 'banner warn' }, 'The scanner image is not built yet. In a terminal run: lanscan setup'));
    if (!st.model || st.keySource === 'none') warn.append(h('div', { class: 'banner warn' }, 'No model is set up. ', h('a', { href: '#/settings' }, 'Open Settings'), ' to choose a model service and add your key.'));
    else set.summary.append(`${st.model} at ${st.baseUrl.replace(/^https?:\/\//, '')} · key ${st.keySource === 'saved' ? 'saved' : 'from the environment'} · `, h('a', { href: '#/settings' }, 'change'));
  }).catch(() => {});
  set.summary = h('div', { class: 'small mute' }, 'Model: ');
  app.append(h('h1', null, 'Scan your network'), warn,
    h('div', { class: 'card' },
      h('h2', null, '1. What to scan'), h('label', null, 'Addresses or ranges (private networks only)'), targetsBox, sugg,
      h('label', null, 'Leave out (optional)'), excludesBox,
      h('h2', { class: 'pad0' }, '2. How deep'), depths, set.summary),
    h('div', { class: 'card' }, h('details', null, h('summary', null, 'More options'),
      h('div', { class: 'row' }, h('div', { class: 'grow' }, h('label', null, 'Time limit (minutes, 5–480)'), num2('minutes', 'from the depth')), h('div', { class: 'grow' }, h('label', null, 'Model token budget'), num2('budget', 'from the depth'))),
      h('label', null, h('input', { type: 'checkbox', checked: form.raw, onchange: (e) => { form.raw = e.target.checked; } }), ' Allow SYN and ARP scans (--raw: adds two Linux capabilities to the scanner container)'),
      h('label', null, h('input', { type: 'checkbox', checked: form.advice, onchange: (e) => { form.advice = e.target.checked; } }), ' After the scan, write mitigation steps for each finding (one more model call)'))),
    h('div', { class: 'card' }, h('h2', null, '3. Confirm'),
      h('p', { class: 'small' }, 'The scanner probes these devices actively, and what it sees (addresses, banners, page text) is sent to your model provider. Some old routers, printers and cameras misbehave when scanned. Scan only a network you own or may test.'),
      h('label', null, `Type “${phrase}” to continue`), conf, h('div', { class: 'row pad0' }, start)));
}

/* ---------- live view ---------- */
function liveView(app, first) {
  const head = h('div', { class: 'card' }); const body = h('div'); app.append(h('h1', null, 'Scan in progress'), head, body);
  const rv = resultsView({ live: true }); body.append(rv.el);
  let last = null; let busy = false;
  const tick = async () => {
    if (busy) return; busy = true;
    try { const sc = await api('GET', '/api/scan'); if (sc.phase === 'idle') return route(); last = sc; drawHead(sc); rv.update({ devices: sc.devices ?? [], findings: sc.findings ?? [], activity: sc.activity ?? [], activityTotal: sc.activityTotal, live: !['done', 'failed'].includes(sc.phase), log: sc.log ?? [], title: sc.plan?.targets }); if (['done', 'failed'].includes(sc.phase)) timers.forEach(clearInterval); }
    catch (e) { head.append(h('div', { class: 'banner bad' }, e.message)); } finally { busy = false; }
  };
  const drawHead = (sc) => {
    clear(head); const p = sc.plan ?? {}; const pr = sc.progress; const usage = pr ?? (sc.usage ? { used: sc.usage.used, budget: sc.usage.budget } : null);
    const finished = ['done', 'failed'].includes(sc.phase);
    head.append(h('div', { class: 'row' }, h('div', { class: 'grow' }, h('h2', null, `${PHASE[sc.phase] ?? sc.phase}`, finished ? '' : h('span', { class: 'dots' })), h('div', { class: 'small mute' }, `${p.targets} · ${p.depth} · ${p.model} at ${p.host}`)),
      finished ? h('div', { class: 'row' }, sc.reportId ? h('a', { href: `#/reports/${sc.reportId}` }, h('button', { class: 'primary', type: 'button' }, 'Open the saved report')) : null, h('button', { type: 'button', onclick: () => { dismissed = sc.startedAt; route(); } }, 'New scan'))
        : h('button', { class: 'danger', type: 'button', onclick: async (e) => { e.target.disabled = true; try { await api('POST', '/api/scan/cancel'); } catch (er) { toast(er.message, 'bad'); } } }, 'Stop scan')));
    if (usage) { const pct = Math.min(100, Math.round((usage.used / usage.budget) * 100)); const bar = h('i'); bar.style.width = `${pct}%`; head.append(h('div', { class: 'bar', role: 'progressbar', 'aria-valuenow': pct, 'aria-valuemin': 0, 'aria-valuemax': 100 }, bar), h('div', { class: 'stats' }, h('div', { class: 'stat' }, h('b', null, `${pct}%`), 'of the token budget'), h('div', { class: 'stat' }, h('b', null, `${num(usage.used)}`), `of ${num(usage.budget)} tokens`), pr ? h('div', { class: 'stat' }, h('b', null, mins(pr.elapsedMs ?? 0)), `of up to ${p.minutes} min`) : null, h('div', { class: 'stat' }, h('b', null, num(sc.devices?.length ?? 0)), 'devices'), h('div', { class: 'stat' }, h('b', null, num(sc.findings?.length ?? 0)), 'findings'), h('div', { class: 'stat' }, h('b', null, num(sc.activityTotal ?? sc.activityCount ?? 0)), 'commands'))); }
    else head.append(h('div', { class: 'small mute' }, 'Waiting for the scanner to start…'));
    if (sc.phase === 'done' && sc.reason) head.append(h('div', { class: 'banner warn' }, `The scan stopped early: ${REASON[sc.reason] ?? sc.reason}. Having few findings does not mean the network is clean.`));
    if (sc.error) head.append(h('div', { class: 'banner bad' }, sc.error));
  };
  drawHead(first); tick(); every(tick, 2500);
}

/* ---------- results (shared by the live view and saved reports) ---------- */
function resultsView({ live, extraTabs = [] }) {
  const st = { tab: 'network', sel: null, dev: null, filter: 'all', act: '', tool: '', shown: 80, sig: {} };
  let data = { devices: [], findings: [], activity: [], activityTotal: 0, live, log: [] };
  const el = h('div'); const tabs = h('div', { class: 'tabs', role: 'tablist' }); const pane = h('div');
  el.append(tabs, pane);
  const graph = createGraph((ip) => { st.dev = ip; draw(true); });
  const go = (tab, patch = {}) => { Object.assign(st, patch, { tab }); drawTabs(); draw(true); };
  const drawTabs = () => {
    clear(tabs);
    const list = [['network', `Network (${data.devices.length})`], ['findings', `Findings (${data.findings.length})`], ['activity', `Activity (${num(data.activityTotal || data.activity.length)})`], ...extraTabs.map((t) => [t.key, t.label])];
    if (live) list.push(['log', 'Log']);
    for (const [k, t] of list) tabs.append(h('button', { type: 'button', role: 'tab', class: st.tab === k ? 'on' : '', 'aria-selected': String(st.tab === k), onclick: () => go(k) }, t));
  };
  function draw(force) {
    const sig = JSON.stringify([st.tab, st.sel, st.dev, st.filter, st.act, st.tool, st.shown, st.tab === 'network' ? [data.devices, data.findings.length, data.live] : st.tab === 'findings' ? data.findings : st.tab === 'activity' ? [data.activity.length, data.activityTotal] : data.log]);
    if (!force && sig === st.sig.v) return; st.sig.v = sig;
    if (st.tab === 'network') { if (!pane.contains(graph.root)) { clear(pane); pane.append(networkPane()); } graph.update(data.devices, { live: data.live, selected: st.dev }); drawSide(); return; }
    clear(pane);
    if (st.tab === 'findings') pane.append(findingsPane());
    else if (st.tab === 'activity') pane.append(activityPane());
    else if (st.tab === 'log') pane.append(h('pre', null, data.log.join('\n') || 'Nothing yet.'));
    else { const x = extraTabs.find((t) => t.key === st.tab); if (x) pane.append(x.render()); }
  }
  /** A finding's assets with each device once (10.0.0.5, http://10.0.0.5:80/ and 10.0.0.05 are one device) and each other asset once. */
  function affected(assets) {
    const seen = new Set(); const out = [];
    for (const a of assets) {
      const raw = (/(\d{1,3}(?:\.\d{1,3}){3})/.exec(a) ?? [])[1]; const parts = raw ? raw.split('.').map(Number) : [];
      const ip = parts.length === 4 && parts.every((n) => n <= 255) ? parts.join('.') : null; const dv = ip ? data.devices.find((d) => d.ip === ip) : null;
      const key = dv ? ip : a.trim().toLowerCase(); if (seen.has(key)) continue; seen.add(key); out.push({ a, ip, dv });
    }
    return out;
  }
  let side;
  function networkPane() {
    side = h('div', { class: 'card panel' });
    const legend = h('div', { class: 'legend' }, Object.entries(KIND_LABEL).map(([k, t]) => h('span', null, icon(k), t)), SEVS.slice(0, 4).map((x) => h('span', null, sevBadge(x))));
    return h('div', null, h('div', { class: 'graphwrap' }, h('div', null, graph.root, legend), side), deviceTable());
  }
  function deviceTable() {
    if (!data.devices.length) return h('div');
    return h('div', { class: 'card' }, h('h2', null, 'All devices'), h('table', null, h('thead', null, h('tr', null, ['Address', 'Looks like', 'Name', 'Open ports', 'Findings'].map((x) => h('th', null, x)))), h('tbody', null, data.devices.map((d) => h('tr', { class: 'clickable' }, h('td', null, h('button', { class: 'link mono', type: 'button', onclick: () => { st.dev = d.ip; draw(true); window.scrollTo({ top: 0 }); } }, d.ip)), h('td', null, KIND_LABEL[d.kind] ?? d.kind), h('td', null, d.name || d.vendor || ''), h('td', { class: 'mono small' }, d.ports.map((p) => p.port).join(', ')), h('td', null, d.worst ? sevBadge(d.worst) : ''))))));
  }
  function drawSide() {
    if (!side) return; clear(side);
    const d = data.devices.find((x) => x.ip === st.dev);
    if (!d) { add(side, [h('h3', null, 'Devices'), data.devices.length > 51 ? h('p', { class: 'small' }, `The map draws up to 50 devices. All ${data.devices.length} are in the table below.`) : null, h('p', { class: 'small mute' }, data.devices.length ? 'Click a device to see what the scan learned about it, and any findings.' : (data.live ? 'Looking for devices… they appear here as the scanner finds them.' : 'No devices were recorded for this scan.')), data.live ? null : h('p', { class: 'small mute' }, 'Devices are worked out from what the scanner printed; the type of each is a guess.')]); return; }
    add(side, [h('h3', null, h('span', { class: 'mono' }, d.ip)), h('p', { class: 'small mute' }, `Looks like: ${KIND_LABEL[d.kind] ?? d.kind} (a guess from open ports and names)`),
      h('dl', { class: 'kv small' }, ...[['Name', d.name], ['Vendor', d.vendor], ['MAC', d.mac]].filter((x) => x[1]).flatMap(([k, v]) => [h('dt', null, k), h('dd', { class: 'mono' }, v)])),
      d.ports.length ? h('table', { class: 'small' }, h('tbody', null, d.ports.map((p) => h('tr', null, h('td', { class: 'mono' }, `${p.port}/${p.proto}`), h('td', null, `${p.service} ${p.version}`.trim()))))) : h('p', { class: 'small mute' }, 'No open ports recorded.'),
      d.findings.length ? h('div', null, h('h3', null, 'Findings'), d.findings.map((i) => data.findings[i] && h('button', { type: 'button', class: `fcard sev-${data.findings[i].severity}`, onclick: () => go('findings', { sel: i }) }, h('span', { class: 't' }, data.findings[i].name), sevBadge(data.findings[i].severity)))) : null,
      h('button', { type: 'button', onclick: () => go('activity', { act: d.ip }) }, 'What was done to this device')]);
  }
  function findingsPane() {
    const fs = data.findings; if (!fs.length) return h('div', { class: 'empty' }, data.live ? 'No findings yet. They appear here as soon as the scanner records one.' : 'No findings were recorded. If the scan stopped early, that does not mean the network is clean.');
    const filters = h('div', { class: 'filters' }, ['all', ...SEVS.filter((x) => fs.some((f) => f.severity === x))].map((x) => h('button', { type: 'button', class: st.filter === x ? 'on' : '', onclick: () => { st.filter = x; draw(true); } }, x === 'all' ? `All (${fs.length})` : `${x} (${fs.filter((f) => f.severity === x).length})`)));
    const list = h('div', { class: 'flist' }); const idx = fs.map((f, i) => i).filter((i) => st.filter === 'all' || fs[i].severity === st.filter);
    if (st.sel === null || !idx.includes(st.sel)) st.sel = idx[0] ?? null;
    for (const i of idx) { const f = fs[i]; list.append(h('button', { type: 'button', class: `fcard sev-${f.severity} ${st.sel === i ? 'on' : ''}`, onclick: () => { st.sel = i; draw(true); } }, h('span', { class: 't' }, f.name), h('span', { class: 'm' }, sevBadge(f.severity), h('span', null, f.assets.slice(0, 2).join(', ')), (f.advice || f.mitigation) ? h('span', { class: 'fix' }, '✔ Fix available') : null))); }
    const detail = h('div', { class: 'card' }); if (st.sel !== null) add(detail, findingDetail(fs[st.sel]));
    return h('div', null, filters, h('div', { class: 'split' }, list, detail));
  }
  function findingDetail(f) {
    const fix = mitigationCard(f); const rel = relatedActivity(f);
    return [
      h('div', { class: 'row' }, sevBadge(f.severity), h('h2', { class: 'grow' }, f.name), fix ? h('button', { type: 'button', class: 'primary', onclick: () => fix.scrollIntoView({ behavior: reduceMotion ? 'auto' : 'smooth', block: 'start' }) }, 'Jump to the fix') : null),
      h('div', { class: 'row small mute' }, f.vulnclass ? h('span', null, `Class: ${f.vulnclass}`) : null, h('span', null, `Status: ${f.status}`), h('span', null, `Verification: ${f.verification}`)),
      f.summary ? h('div', null, h('h3', null, 'What was found'), h('p', { class: 'pre-wrap' }, f.summary)) : null,
      f.assets.length ? h('div', null, h('h3', null, 'Affected'), h('div', { class: 'row' }, affected(f.assets).map(({ a, ip, dv }) => (dv ? h('button', { type: 'button', onclick: () => go('network', { dev: ip }) }, icon(dv.kind), ` ${a}`) : h('span', { class: 'tag' }, a))))) : null,
      fix,
      f.evidence ? h('div', null, h('h3', null, 'Evidence'), h('p', { class: 'small mute' }, 'Quoted from what the scanner saw. Text from a device is shown as is and is not verified.'), h('pre', null, f.evidence)) : null,
      rel,
    ];
  }
  function mitigationCard(f) {
    const a = f.advice; const m = f.mitigation; if (!a && !m) return null;
    const copy = h('button', { type: 'button', class: 'small', onclick: async () => { try { await navigator.clipboard.writeText((a ?? m).steps.map((x, i) => `${i + 1}. ${x}`).join('\n')); toast('Steps copied.', 'good'); } catch { toast('Could not copy.', 'bad'); } } }, 'Copy steps');
    if (a) return h('div', { class: 'mit', id: 'fix' }, h('h3', null, '✔ How to fix this on your device'), h('ol', null, a.steps.map((x) => h('li', null, x))), a.verify ? h('p', null, h('b', null, 'To check it worked: '), a.verify) : null, h('p', { class: 'small mute' }, 'Written by an AI model from this finding and its evidence, and not tested on your device. Check the steps against the vendor’s documentation before you change a setting, and scan again afterwards.'), copy);
    return h('div', { class: 'mit', id: 'fix' }, h('h3', null, `✔ How to fix this (${m.topic})`), h('ul', null, m.steps.map((x) => h('li', null, x))), h('p', { class: 'small mute' }, m.note), copy);
  }
  function relatedActivity(f) {
    const ips = f.assets.map((a) => (/(\d{1,3}(?:\.\d{1,3}){3})/.exec(a) ?? [])[1]).filter(Boolean); if (!ips.length) return null;
    const hits = data.activity.filter((c) => ips.some((ip) => c.command.includes(ip) || c.output.includes(ip))); if (!hits.length) return null;
    return h('div', null, h('h3', null, `What the scanner did on ${ips[0]} (${hits.length} command${hits.length === 1 ? '' : 's'})`), hits.slice(-4).map(actItem), h('button', { type: 'button', onclick: () => go('activity', { act: ips[0] }) }, 'See all of it in Activity'));
  }
  function actItem(c) { return h('details', { class: `act ${c.failed ? 'failed' : ''}` }, h('summary', null, h('span', { class: 'time' }, clock(c.at)), h('span', { class: 'tool' }, toolOf(c.command)), h('span', { class: 'cmd' }, c.command)), h('div', { class: 'body' }, c.worker ? h('div', { class: 'small mute' }, `Run by: ${c.worker}${c.failed ? ' · the command reported an error' : ''}`) : null, h('pre', null, c.output || '(no output)'))); }
  function activityPane() {
    const all = data.activity; const counts = new Map(); for (const c of all) { const t = toolOf(c.command); counts.set(t, (counts.get(t) ?? 0) + 1); }
    const q = st.act.toLowerCase(); const items = all.filter((c) => (!st.tool || toolOf(c.command) === st.tool) && (!q || c.command.toLowerCase().includes(q) || c.output.toLowerCase().includes(q))).reverse();
    const input = h('input', { type: 'text', placeholder: 'Filter by address, tool or text…', value: st.act, 'aria-label': 'Filter activity' });
    input.addEventListener('input', () => { st.act = input.value; st.shown = 80; const pos = input.selectionStart; draw(true); const n = pane.querySelector('input'); n?.focus(); n?.setSelectionRange(pos, pos); });
    const chips = h('div', { class: 'filters' }, h('button', { type: 'button', class: st.tool ? '' : 'on', onclick: () => { st.tool = ''; draw(true); } }, `All tools`), [...counts].sort((a, b) => b[1] - a[1]).slice(0, 14).map(([t, n]) => h('button', { type: 'button', class: st.tool === t ? 'on' : '', onclick: () => { st.tool = st.tool === t ? '' : t; draw(true); } }, `${t} (${n})`)));
    const total = data.activityTotal || all.length;
    return h('div', null, h('p', { class: 'small mute' }, `What the scanner’s AI agents actually ran, newest first. Output is what the devices sent back, with credential-like values masked. ${all.length < total ? `Showing ${num(all.length)} of ${num(total)} commands${data.live ? ' (the most recent ones while the scan runs)' : ' (the full list is in activity.json)'}.` : ''}`), input, chips,
      items.length ? [items.slice(0, st.shown).map(actItem), items.length > st.shown ? h('button', { type: 'button', onclick: () => { st.shown += 120; draw(true); } }, `Show more (${items.length - st.shown} left)`) : null] : h('div', { class: 'empty' }, all.length ? 'Nothing matches.' : (data.live ? 'No commands yet.' : 'No commands were recorded for this scan.')));
  }
  return { el, update(d) { data = { ...data, ...d }; drawTabs(); draw(false); } };
}

/* ---------- the animated network graph ---------- */
function createGraph(onSelect) {
  const W = 800; const H = 540; const cx = 400; const cy = 270; const RINGS = [[8, 170, 105], [16, 265, 165], [26, 360, 225]]; const MAX = 50;
  const root = s('svg', { class: 'graph', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Map of the devices found on the network' });
  const rings = s('g'); const links = s('g'); const nodes = s('g');
  for (const [, rx, ry] of RINGS) rings.append(s('ellipse', { class: 'ring', cx, cy, rx, ry }));
  const sweep = s('g', { class: 'sweep' }, s('path', { d: `M${cx} ${cy} L${cx + 380} ${cy} A380 380 0 0 0 ${cx + 380 * Math.cos(-0.55)} ${cy + 380 * Math.sin(-0.55)} Z`, fill: 'var(--accent)', 'fill-opacity': '.13' }), s('line', { class: 'sweepline', x1: cx, y1: cy, x2: cx + 380, y2: cy, 'stroke-opacity': '.5' }));
  root.append(rings, sweep, links, nodes);
  const slots = new Map(); const els = new Map(); let hub = null; let first = true;
  const pos = (i) => { let k = 0; let j = i; while (k < RINGS.length - 1 && j >= RINGS[k][0]) { j -= RINGS[k][0]; k += 1; } const [cap, rx, ry] = RINGS[k]; const a = (j / cap) * Math.PI * 2 + k * 0.45 - Math.PI / 2; return [cx + rx * Math.cos(a), cy + ry * Math.sin(a)]; };
  const place = (g, x, y) => { g.style.transform = `translate(${x}px, ${y}px)`; };
  function makeNode(kind, label, sub, ip, fresh) {
    const g = s('g', { class: `node ${fresh ? 'fresh' : ''}`, tabindex: '0', role: 'button', 'aria-label': `${label} ${sub}` });
    const body = s('g', { class: 'body' }, s('circle', { class: 'halo', r: 27 }), s('circle', { class: 'disc', r: 25 }), s('use', { class: 'use', href: `#i-${kind}`, x: -13, y: -13, width: 26, height: 26 }), s('text', { y: 41 }, label), s('text', { class: 'sub', y: 53 }, sub));
    g.append(body); if (ip) { g.addEventListener('click', () => onSelect(ip)); g.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSelect(ip); } }); }
    if (fresh && !reduceMotion) setTimeout(() => g.classList.remove('fresh'), 1800);
    return g;
  }
  function update(devices, { live, selected }) {
    root.classList.toggle('live', !!live);
    const center = devices.find((d) => d.kind === 'router' && /\.(1|254)$/.test(d.ip)) ?? devices.find((d) => d.kind === 'router') ?? null;
    const others = devices.filter((d) => d !== center).slice().sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true })).slice(0, MAX);
    const cKey = center ? center.ip : '__hub__';
    if (hub?.key !== cKey) { hub?.g.remove(); const g = center ? makeNode('router', center.ip, center.name || 'gateway', center.ip, false) : makeNode('hub', 'Your network', `${devices.length} device${devices.length === 1 ? '' : 's'}`, null, false); g.classList.add('hub'); place(g, cx, cy); nodes.append(g); hub = { key: cKey, g }; }
    if (!center) { const t = hub.g.querySelector('text.sub'); if (t) t.textContent = `${devices.length} device${devices.length === 1 ? '' : 's'}`; }
    const seen = new Set();
    for (const d of others) {
      seen.add(d.ip); if (!slots.has(d.ip)) slots.set(d.ip, slots.size); const [x, y] = pos(slots.get(d.ip));
      let e = els.get(d.ip);
      if (!e) { const g = makeNode(d.kind, d.ip, KIND_LABEL[d.kind] ?? d.kind, d.ip, !first || live); const line = s('line', { class: 'link', x1: cx, y1: cy, x2: x, y2: y }); links.append(line); nodes.append(g); e = { g, line, kind: d.kind }; els.set(d.ip, e); }
      if (e.kind !== d.kind) { e.g.querySelector('use').setAttribute('href', `#i-${d.kind}`); e.g.querySelector('text.sub').textContent = KIND_LABEL[d.kind] ?? d.kind; e.kind = d.kind; }
      place(e.g, x, y); e.line.setAttribute('x2', x); e.line.setAttribute('y2', y);
      e.g.setAttribute('class', `node ${e.g.classList.contains('fresh') ? 'fresh' : ''} ${d.worst ? `sev-${d.worst}` : ''} ${selected === d.ip ? 'sel' : ''}`.replace(/\s+/g, ' ').trim());
    }
    for (const [ip, e] of els) if (!seen.has(ip)) { e.g.remove(); e.line.remove(); els.delete(ip); }
    if (center) hub.g.setAttribute('class', `node hub ${center.worst ? `sev-${center.worst}` : ''} ${selected === center.ip ? 'sel' : ''}`.trim());
    first = false;
  }
  return { root, update };
}

/* ---------- reports ---------- */
async function viewReports(app) {
  app.append(h('h1', null, 'Scan reports')); let list;
  try { list = (await api('GET', '/api/reports')).reports; } catch (e) { return app.append(h('div', { class: 'banner bad' }, e.message)); }
  if (!list.length) return app.append(h('div', { class: 'card empty' }, 'No saved reports yet. ', h('a', { href: '#/' }, 'Start a scan'), '.'));
  const tbody = h('tbody');
  for (const r of list) {
    const c = r.counts ?? {}; const del = h('button', { type: 'button', class: 'danger small' }, 'Delete'); let armed = false;
    del.addEventListener('click', async () => { if (!armed) { armed = true; del.textContent = 'Really delete?'; setTimeout(() => { armed = false; del.textContent = 'Delete'; }, 4000); return; } try { await api('DELETE', `/api/reports/${r.id}`); toast('Report deleted.', 'good'); route(); } catch (e) { toast(e.message, 'bad'); } });
    tbody.append(h('tr', null, h('td', null, h('a', { href: `#/reports/${r.id}` }, idDate(r.id))), h('td', { class: 'mono small' }, r.run.targets ?? ''), h('td', null, `${r.run.depth ?? ''}`), h('td', null, h('span', { class: `chip ${r.run.status === 'done' ? 'good' : r.run.status === 'stopped' ? 'warn' : 'bad'}` }, r.run.status === 'stopped' ? `stopped (${r.run.reason})` : r.run.status ?? '')), h('td', null, SEVS.filter((x) => c[x]).map((x) => h('span', null, sevBadge(x), ` ${c[x]} `)), r.findings ? '' : 'none'), h('td', { class: 'row' }, h('a', { href: `#/reports/${r.id}` }, h('button', { type: 'button', class: 'small' }, 'View')), exportMenu(r.id), del)));
  }
  app.append(h('div', { class: 'card' }, h('table', null, h('thead', null, h('tr', null, ['When', 'Scanned', 'Depth', 'Result', 'Findings', ''].map((x) => h('th', null, x)))), tbody)));
}
function exportMenu(id) {
  const d = h('details', { class: 'menu' }, h('summary', { class: 'small' }, 'Export ▾'));
  const box = h('div', { class: 'row' });
  for (const [k, t] of [['md', 'Report (Markdown)'], ['json', 'Findings (JSON)'], ['activity', 'Activity (JSON)'], ['scanner', 'Scanner’s own report']]) box.append(h('button', { type: 'button', class: 'small', onclick: async () => { try { await download(`/api/reports/${id}/export/${k}`, `lanscan-${id}-${k}.${k === 'md' ? 'md' : k === 'scanner' ? 'txt' : 'json'}`); } catch (e) { toast(e.message, 'bad'); } } }, t));
  d.append(box); return d;
}
async function viewReport(app, id) {
  let r; try { r = await api('GET', `/api/reports/${id}`); } catch (e) { return app.append(h('div', { class: 'banner bad' }, e.message), h('a', { href: '#/reports' }, '← All reports')); }
  const run = r.run; const c = r.summary ?? {};
  const del = h('button', { type: 'button', class: 'danger' }, 'Delete'); let armed = false;
  del.addEventListener('click', async () => { if (!armed) { armed = true; del.textContent = 'Really delete?'; setTimeout(() => { armed = false; del.textContent = 'Delete'; }, 4000); return; } try { await api('DELETE', `/api/reports/${id}`); toast('Report deleted.', 'good'); location.hash = '#/reports'; } catch (e) { toast(e.message, 'bad'); } });
  app.append(h('p', null, h('a', { href: '#/reports' }, '← All reports')),
    h('div', { class: 'card' }, h('div', { class: 'row' }, h('div', { class: 'grow' }, h('h1', null, run.targets ?? 'Scan'), h('div', { class: 'small mute' }, `${idDate(id)} · ${run.depth} · ${run.model} at ${run.modelHost} · ${run.status}${run.reason ? ` (${run.reason})` : ''}`)), h('div', { class: 'row' }, exportMenu(id), del)),
      h('div', { class: 'stats' }, SEVS.map((x) => h('div', { class: 'stat' }, h('b', null, num(c[x] ?? 0)), x)), h('div', { class: 'stat' }, h('b', null, num(r.devices.length)), 'devices'), h('div', { class: 'stat' }, h('b', null, num(r.activity?.total ?? 0)), 'commands'), run.tokens ? h('div', { class: 'stat' }, h('b', null, num(run.tokens.used)), 'model tokens') : null),
      run.status !== 'done' && run.reason ? h('div', { class: 'banner warn' }, `This scan did not finish: ${REASON[run.reason] ?? run.reason}. Having few findings does not mean the network is clean.`) : null));
  let scannerText = null; const extraTabs = r.hasScannerReport ? [{ key: 'scanner', label: 'Scanner’s report', render: () => { const pre = h('pre', null, 'Loading…'); if (scannerText === null) api('GET', `/api/reports/${id}/export/scanner`).then((x) => x.text()).then((t) => { scannerText = t; pre.textContent = t; }).catch(() => { pre.textContent = 'Could not load.'; }); else pre.textContent = scannerText; return h('div', null, h('p', { class: 'small mute' }, 'The scanner’s own write-up, as plain text. An AI model wrote it from what the devices returned; it is not verified.'), pre); } }] : [];
  const rv = resultsView({ live: false, extraTabs }); app.append(rv.el);
  rv.update({ devices: r.devices, findings: r.findings, activity: r.activity?.commands ?? [], activityTotal: r.activity?.total ?? 0, live: false });
}

/* ---------- settings ---------- */
async function viewSettings(app) {
  let cur; try { cur = await api('GET', '/api/settings'); } catch (e) { return app.append(h('div', { class: 'banner bad' }, e.message)); }
  const provider = h('select', { 'aria-label': 'Model service' }, ...[['openai', 'OpenAI'], ['openrouter', 'OpenRouter'], ['custom', 'Another OpenAI-compatible API (or a local model)']].map(([v, t]) => h('option', { value: v, selected: (cur.provider || 'openrouter') === v }, t)));
  const base = h('input', { type: 'text', value: cur.provider === 'custom' ? cur.baseUrl : '', placeholder: 'https://host/v1', 'aria-label': 'Base URL' });
  const model = h('input', { type: 'text', value: cur.model, placeholder: 'e.g. deepseek/deepseek-v4.1-flash-1214', 'aria-label': 'Model name' });
  const key = h('input', { type: 'password', autocomplete: 'off', placeholder: cur.keySource === 'saved' ? '•••••••• saved — leave empty to keep it' : (cur.keySource === 'environment' ? 'using LANSCAN_API_KEY from the environment' : 'paste your API key'), 'aria-label': 'API key' });
  const baseRow = h('div'); baseRow.append(h('label', null, 'Base URL'), base);
  const sync = () => { baseRow.style.display = provider.value === 'custom' ? '' : 'none'; }; provider.addEventListener('change', sync); sync();
  const msg = h('div', { class: 'small', role: 'status' });
  const save = h('button', { class: 'primary', type: 'button' }, 'Save');
  const collect = () => { const b = { provider: provider.value, model: model.value.trim() }; if (provider.value === 'custom') b.baseUrl = base.value.trim(); if (key.value) b.key = key.value; return b; };
  save.addEventListener('click', async () => { save.disabled = true; try { await api('PUT', '/api/settings', collect()); key.value = ''; toast('Settings saved.', 'good'); route(); } catch (e) { msg.textContent = e.message; msg.className = 'small banner bad'; } finally { save.disabled = false; } });
  const test = h('button', { type: 'button' }, 'Test the connection');
  test.addEventListener('click', async () => { test.disabled = true; msg.textContent = 'Saving, then asking the model one tiny question…'; msg.className = 'small'; try { await api('PUT', '/api/settings', collect()); key.value = ''; const r = await api('POST', '/api/settings/test'); msg.textContent = r.message; msg.className = `small banner ${r.ok ? '' : 'bad'}`; refreshStatus(); } catch (e) { msg.textContent = e.message; msg.className = 'small banner bad'; } finally { setTimeout(() => { test.disabled = false; }, 5000); } });
  const forget = h('button', { type: 'button', class: 'danger' }, 'Forget saved key and settings');
  forget.addEventListener('click', async () => { try { await api('DELETE', '/api/settings'); toast('Saved settings removed.', 'good'); route(); } catch (e) { toast(e.message, 'bad'); } });
  app.append(h('h1', null, 'Model settings'), h('div', { class: 'card' },
    h('p', { class: 'small mute' }, 'lanscan uses your own model key. The scanner never sees it: only the model proxy container holds it, for the length of a scan. Scan results are sent to the service you choose here.'),
    h('label', null, 'Model service'), provider, baseRow, h('label', null, 'Model'), model, h('label', null, 'API key'), key,
    h('p', { class: 'small mute' }, `Key: ${cur.keySource === 'saved' ? 'saved on this computer' : cur.keySource === 'environment' ? 'from the LANSCAN_API_KEY environment variable' : 'not set'}. A saved key is kept in a file that only your user account can read (mode 0600) and is never shown again. This page cannot read it back.`),
    h('div', { class: 'row' }, save, test, cur.saved ? forget : null), msg));
}

addEventListener('hashchange', route); route();
