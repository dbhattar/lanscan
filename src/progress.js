// The scan's progress as ONE line that is redrawn in place on a terminal (a long scan polls every few seconds and used to print a line each time), and as a
// line per 10% step when the output is not a terminal (a pipe or a file, where redrawing would leave carriage returns behind).

const BLOCK = '█'; const EMPTY = '░';
const n = (v) => (Number.isFinite(v) && v >= 0 ? v : 0);
const clock = (ms) => { const s = Math.floor(n(ms) / 1000); const h = Math.floor(s / 3600); const m = Math.floor((s % 3600) / 60); return h ? `${h}h ${String(m).padStart(2, '0')}m` : `${m}m ${String(s % 60).padStart(2, '0')}s`; };

/** `[██████░░░░]  31%  312,000 of 1,000,000 tokens · 4m 12s`, narrowed to fit `columns`. */
export function renderBar({ used, budget, elapsedMs }, columns = 80) {
  const total = n(budget); const done = n(used);
  const frac = total > 0 ? Math.min(1, done / total) : 0;
  const tail = `${String(Math.floor(frac * 100)).padStart(3)}%  ${done.toLocaleString('en')} of ${total.toLocaleString('en')} tokens · ${clock(elapsedMs)}`;
  const room = Math.max(0, Math.min(30, (Number.isInteger(columns) && columns > 0 ? columns : 80) - tail.length - 4));
  if (room < 8) return tail.slice(0, Math.max(10, (Number.isInteger(columns) && columns > 1 ? columns : 80) - 1));
  const full = Math.round(frac * room);
  return `[${BLOCK.repeat(full)}${EMPTY.repeat(room - full)}] ${tail}`;
}

/**
 * { update(sample), end() }. `sample` is { used, budget, elapsedMs }, or { working: true } when the budget could not be read this time.
 * On a terminal `update` redraws one line (`write` gets the escape codes) and `end` finishes it with a newline, once; otherwise `out` gets a line at each 10%
 * step (and the first) and `end` does nothing.
 */
export function makeProgress({ out, write, tty = false, columns }) {
  let active = false; let lastStep = -1;
  return {
    update(sample) {
      if (sample?.working === true) { if (tty) { write(`\r\x1b[2Kworking… · ${clock(sample.elapsedMs)}`); active = true; } return; }
      const line = renderBar(sample, columns);
      if (tty) { write(`\r\x1b[2K${line}`); active = true; return; }
      const step = Math.floor((n(sample.budget) > 0 ? Math.min(1, n(sample.used) / n(sample.budget)) : 0) * 10);
      if (step !== lastStep) { lastStep = step; out(`  ${line}`); }
    },
    end() { if (active) { write('\n'); active = false; } },
  };
}
