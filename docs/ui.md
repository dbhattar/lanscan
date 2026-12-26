# The web interface (`lanscan ui`)

A local web page for what the command line does: set up the model, start and watch a scan, read findings and the fixes for them, see what the scanner did, and manage saved reports. It is a Node server with no dependencies and a plain-JavaScript page (`src/ui/`), started with `lanscan ui [--port N] [--out DIR] [--open]` (default port 8788, reports in `./lanscan-reports`, the same folder `lanscan scan` writes to).

Related: [design.md](design.md) (the scanner, its limits and the mitigation advisor), [research-minimal-image.md](research-minimal-image.md).

```mermaid
flowchart LR
  subgraph Browser
    PAGE[Page and app.js<br/>text only, no inline code]
  end
  subgraph Host[This computer]
    SRV[lanscan ui server<br/>127.0.0.1 only]
    SET[settings.json<br/>mode 0600]
    REP[lanscan-reports folder]
    RUN[runScan]
  end
  subgraph Docker
    PROXY[model proxy<br/>holds the key]
    SBX[scanner]
  end
  PAGE -->|token header, JSON| SRV
  SRV --> SET
  SRV --> REP
  SRV --> RUN
  RUN --> PROXY
  RUN --> SBX
  SBX --> PROXY
```

## What each screen does

| Screen | What it does | Where the data comes from |
| --- | --- | --- |
| Settings | Model service (OpenAI, OpenRouter, or any OpenAI-compatible URL), model name, API key. "Test the connection" makes one 1-token call. "Forget" deletes the file. | `settings.json` in `$LANSCAN_HOME` or `~/.config/lanscan` (folder 0700, file 0600). The `LANSCAN_API_KEY` environment variable is the fallback for the key. |
| Scan | Targets and exclusions, depth, optional minutes, budget, `--raw`, advisor on or off, and the typed confirmation sentence. | The same validation as the command line (`parseTargets`, `resolveLlm`, `planOf`). |
| Live view | Token bar, elapsed time, Stop, and four tabs: Network (animated graph), Findings, Activity, Log. Polls `/api/scan` every 2.5 seconds. | `runScan`'s new `onPoll` hook reads ARTEX's findings and newest 50 commands on each poll, so devices and findings show up while the scan runs. |
| Network | One node per device, an icon per type, a pulse ring in the severity colour for devices with findings, a radar sweep and moving links while scanning. Click a device for ports, vendor, MAC, its findings and the commands run against it. | `src/devices.js`, worked out from the scanner's own output. |
| Findings | List with severity filter; click for summary, affected devices (click to jump to the graph), evidence, the fix, and the commands run against that device. "Jump to the fix" and the "Fix available" tag lead to the mitigation card. | `findings.json`; the fix is the advisor's device-specific steps if there are any, otherwise the fixed table (see design.md). |
| Activity | Every command the agents ran, newest first, with the output the device returned, filter by text or address, and tool chips. | `activity.json` (saved reports), the live command list (running scans). |
| Reports | List, view, export (Markdown, findings JSON, activity JSON, scanner's report) and delete with a second click. | The folders `writeResults` makes. |

`writeResults` now also writes `devices.json`. A report from before that (or one whose file is missing) gets its devices worked out again from `activity.json` when it is opened.

## Device types are a guess

`src/devices.js` reads nmap blocks (`Nmap scan report for`, `PORT STATE SERVICE`, `MAC Address`) and the one-line forms of arp-scan, fping, nbtscan and onesixtyone, plus the addresses named in findings. The type (router, printer, NAS, camera, media, phone, computer, server, smart device, unknown) comes from ordered rules over open ports and words seen near the address. A device appears only if its address is a private IPv4 address inside the scan's targets, so a banner cannot invent a node for another host. The page says every type is a guess. It also reads what the agents' own scripts and common tools print: `OPEN ip:port` lines, an http status next to a URL (`401 https://ip/`, or `=== URL ===` then `code=200`; a status of `000` is no answer), `ip neigh` and `arp -a` lines (not FAILED), masscan and nmap greppable output, and the JSON records an agent writes (`{"assets":[...]}`: each private address with its `open_ports` and service entries; and (`{"facts":[...]}`: the addresses in the summary and evidence of a fact that is observed or verified; ranges such as `/24` are not addresses). A format it does not know is not read. The shown output of each command is cut to 1,500 characters, but `sanitiseCommands` also keeps `scan`, the device-bearing lines of the whole output (up to 40,000 characters, not written to disk; an agent's JSON `assets` and `facts` records are first cut down to the fields the map reads, so a long one still parses), and the reader uses that; at most 1,000 commands are kept. The map draws at most 50 devices (it says so); the table under it lists all.

**Found by a real run (2026-12-25):** the first live scan showed fewer devices than the Activity tab suggested. In a saved 87-command run the reader found 1 device where the agents' sweep script had printed 16 open ports on 9 hosts, 25 of the 87 outputs were at the 1,500 cap, and a burst of more than 50 commands between two polls was never read because each poll fetched page 0 only. The reader was extended for those formats and the poll now reads older pages when more than one page arrived (up to 6 pages, 300 commands). Re-reading that saved run now gives 9 devices. Still not verified: a new live scan after the fix.

## Threat model (an attacker's view of each route)

| Question | Answer | Test |
| --- | --- | --- |
| Who can call it? | Only a process that can open a socket on 127.0.0.1 **and** holds the launch token (32 random bytes, shown once in the address `http://127.0.0.1:PORT/#token=...`; the fragment is never sent to a server, and the page removes it from the address bar and keeps it in `sessionStorage`). Compared in constant time. Other users of the same computer can reach the port but not the token, unless they read the terminal or shell history where it was printed. | `ui.test.mjs`: every route, no token, wrong token, token prefix |
| A hostile web page in the person's browser | A custom header cannot be sent cross-site without a pre-flight and the server never answers one; a request whose `Origin` is not this server is refused; there is no CORS header anywhere; a form post is refused (JSON only). | origin, OPTIONS, form-post tests |
| DNS rebinding | A request whose `Host` is not `127.0.0.1:PORT` or `localhost:PORT` is refused, even with the token, for the API and for the page. | Host tests |
| Hostile input | Bodies are at most 64 KB and must be a JSON object; every field has a type, length and character set (targets go through `parseTargets`; the model settings through `resolveLlm`); ids must match `YYYYMMDD-HHMMSS-hex6`; export kinds come from a fixed table (a prototype name is not one); anything wrong is a 4xx with a fixed short message, never a stack or a path. | start-scan table, settings table, id table |
| What can reach the files | Reports are read, exported and deleted only by an exact id under the reports folder; a symbolic link is never followed or removed through; the delete cannot name any other path; downloads have a fixed file name and `nosniff`. Deleting is refused while a scan runs. | reports tests, API id tests |
| Text from a device or the model | The page puts it on screen with `textContent` only (a test fails if `innerHTML`, `eval` and similar appear in `app.js`), and the CSP allows no inline script, no outside connection and no framing. `scripts/ui-check.mjs` loads a report whose every field is markup and a script tag and checks that nothing ran and no element appeared. | CSP test, `ui-check.mjs` |
| Starting scans | Needs the typed sentence in the body (not just a click), one scan at a time (409), Docker and the image checked first. The same limits as the command line apply (private addresses only, at most 1,024 hosts, 20 targets). | start-scan tests, API run test |
| The key | Write-only: saved by `PUT /api/settings`, never returned by any route (a test saves a marker key and searches every response), held in a 0600 file, handed to the model proxy container exactly like `--key-file`, never on a command line, never in a log. "Test the connection" is limited to one every five seconds, goes only to the configured model URL with redirects off, and reports a fixed message, never response text. | key tests, model-test test |
| Least privilege | No new port beyond the one 127.0.0.1 listener; no outside request from the page (checked in the browser run); the server never starts a container itself, only through `runScan`. | listen address test, `ui-check.mjs` |

## Verified

- `tests/ui.test.mjs` (17 tests) and the whole suite pass under Node 24.2 (macOS, arm64).
- `scripts/ui-check.mjs` drives Chromium (Playwright) against the fake scanner: form, start, the graph draws one node per device with eight different icons and runs its link animation, findings show a fix, Activity lists commands, Jump to the fix works, reports list and delete, a hostile report renders as text with no script run, no dialog, no request outside 127.0.0.1, no console error. Screenshots looked right in light mode at 1280x900.
- The page was found to have four bugs by this run and fixed: the Start button stayed disabled after picking a suggested network, the side panel printed the word "null", a severity colour leaked onto a whole finding card, and metadata items ran together.

## Not verified

- A live scan through the UI with real Docker and a real model: everything above uses the fake runner. The live view's reading of ARTEX's `/api/commands?page=0` and `/api/exploration/findings` is the same call the command line makes at the end, but running it every 3 seconds against a real scan is untested (cost and load on ARTEX unknown).
- Device typing against real nmap output from many kinds of devices; the rules are written from known banners, not measured.
- Dark mode beyond two screenshots (finished scan, findings), Firefox and Safari, a small phone screen, and keyboard-only use beyond tab order and focus rings.
- Automatic mutation checks (removing each defence and seeing a test fail) were not run for the UI: the tool that would have edited the source files in a loop was blocked by this environment's permission check, so each defence's test was written against the checklist but not shown to fail without the defence.
- The token is printed in the terminal and so ends up in scrollback; it lasts until `lanscan ui` stops. Use `--open` to avoid copying it by hand.
- Anyone who can run commands as the same user can read the saved key file; that is the same trust boundary as `--key-file`.

## Scripts

- `scripts/ui-demo.mjs`: runs the interface with a fake scanner so you can look at it without Docker or a key.
- `scripts/ui-check.mjs`: the browser check above (needs the `playwright` package and Chromium; see the comment at the top).
- `scripts/ui-shots.mjs OUTDIR`: takes the screenshots used on the project page (light and dark, fake scanner, invented data). The dark-mode pages were looked at once (the finished scan and the findings page) and drew correctly; the others were not; they are not part of `ui-check.mjs`.
