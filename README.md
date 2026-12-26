# lanscan

Scan **your own** home or office network for weaknesses from the command line. It runs the [ARTEX](https://github.com/baarai/artex) AI penetration-testing scanner in a local Docker container and uses **your own** LLM API key. Nothing is sent to any service of ours; there is none.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

> **Status: early, unreleased, partly verified.** Read [docs/design.md](docs/design.md) first, especially "What it does NOT limit". Scan only networks you own or have written permission to test.

## Use

Needs Node 24 and Docker.

```sh
node bin/lanscan.js setup                      # once: builds the scanner image (about 9 GB downloaded, 1.5 GB kept)
export LANSCAN_API_KEY=...                     # or --key-file FILE (a file only you can read)
node bin/lanscan.js doctor --provider openai --model MODEL
node bin/lanscan.js scan 192.168.1.0/24 --exclude 192.168.1.1 --provider openai --model MODEL --depth quick
```

You see the plan and must type a confirmation sentence. Results go to `./lanscan-reports/<time>-<id>/` (`report.md`, `findings.json` (each finding has a `mitigation` object with general guidance, and an `advice` object with steps for that device when the advisor answered), `scanner-report.txt`, `run.json`). `lanscan clean` removes anything an interrupted run left in Docker.

Only private addresses are accepted (10/8, 172.16/12, 192.168/16, fc00::/7). `--depth` sets a time limit and a model-token budget (quick 10 min and 1.05M tokens, standard 30 and 3M, deep 60 and 6M); the model tokens are counted from what the provider reports, with input the provider served from its cache counted at one tenth (an agent re-sends its whole conversation on every call, so most input is cached); a scan costs real money at your provider, so set `--budget`. `--base-url` accepts any OpenAI-compatible API, including a local model.

While a scan runs, one progress line (a bar with the tokens used, the budget and the time so far) is redrawn in place on a terminal; if the output is a pipe or a file, a line is printed at each 10% step instead.

If a scan ends `failed` with 0 tokens, the model call was probably refused (wrong key, wrong model name, no credit). Run it again with `--keep`: the containers are stopped, not removed, and the CLI prints the `docker logs` commands. The proxy's log has one line per failed model call with the provider's status code (for example `upstream answered 403`); it never logs keys, requests or replies. Afterwards run `lanscan clean --yes`.

Each run's folder holds `report.md` (findings, each with mitigation steps, a notice if the scan did not finish, and a numbered list of the commands the scanner ran), `activity.json` (those commands with what each printed), `findings.json`, `scanner-report.txt` and `run.json` (including how many of the model tokens were served from the provider's cache).

After the scan, one more model call (your key, your provider, no tools, counted apart from the scan budget) writes mitigation steps specific to each finding. Skip it with `--no-advice`; if it fails, the report falls back to general guidance.

## Web interface

`node bin/lanscan.js ui` prints an address (with a one-time token) for a page that listens on 127.0.0.1 only. `--port N` picks the port, `--open` opens your browser, `--out DIR` sets where reports are kept.

- **Settings:** pick a provider and model, add your key (saved write-only in a file only you can read, and never shown again) and test the connection.
- **Scan:** targets, exclusions, depth, optional token and time limits, `--raw`, and the same typed confirmation as the command line. One scan at a time.
- **Live view:** a progress bar and an animated map of the devices found, each with an icon for its kind (router, printer, NAS, camera, TV, phone, computer, server, smart device, unknown). The kind is a guess from open ports and names. Click a device for its ports and findings.
- **Findings:** filter by severity, open one for the evidence and the commands run against the device, and use "Jump to the fix" for its mitigation steps.
- **Activity:** every command the scanner ran, with what it printed.
- **Reports:** list, open, export (Markdown, JSON, activity, scanner report) and delete saved reports.

See [docs/ui.md](docs/ui.md) for what it protects and what is not verified (no full live scan through it yet; Firefox, Safari and phone screens unchecked). `node scripts/ui-demo.mjs` shows it without Docker or a key; `scripts/ui-check.mjs` is the browser check and `scripts/ui-shots.mjs` takes the screenshots used on the project page.

Before a scan, `lanscan doctor --target ADDRESS` (one private address, for example your router) checks that this computer is on that address's network and that the scanner container can open a TCP connection to it. `scan` also prints a note when a target is on none of this computer's networks, which is the usual sign of a typo (a home network is often 192.168.0.x, 192.168.1.x or 192.168.254.x).

## Develop

```sh
npm test        # node --test; no dependencies, no Docker needed (fakes)
```

Working rules are in [AGENTS.md](AGENTS.md). `scripts/ui-check.mjs` (browser check of the web interface) needs Playwright; see its header. Research: [docs/research-minimal-image.md](docs/research-minimal-image.md).

## Tools in the scanner image

Besides ARTEX's own (nmap, nuclei, httpx, ffuf, katana, sqlmap, hydra, ssh-audit, impacket, scapy), the image has `snmpwalk` and `onesixtyone`, `smbclient`, `nbtscan`, `sslscan`, `testssl`, `upnpc`, `avahi-browse`, `ldapsearch`, `redis-cli`, `mysql`, `mosquitto_sub` and `traceroute`, and the task tells the agent so. A skill, `lan-services` ([docker/skills/lan-services/SKILL.md](docker/skills/lan-services/SKILL.md)), gives the agent read-only recipes for them and the rules for recording evidence that is not HTTP. After changing `docker/Dockerfile.min`, run `lanscan setup` again (a few seconds when only the last layers changed). Details: [docs/research-minimal-image.md](docs/research-minimal-image.md).

## Running in a separate Linux VM (macOS)

On macOS, Docker runs in a VM. Docker Desktop and Lima's default network reach your LAN through a user-space proxy that answers ping for addresses that do not exist and "connection refused" for hosts that are not there, which confuses a scanner. `scripts/lima-vm.sh create` makes a Lima VM with a macOS vmnet network, where those probes behave as on a real network and no host folder is visible; then:

```sh
scripts/lima-vm.sh load-image CURRENT_CONTEXT   # or: DOCKER_CONTEXT=lima-lanscan-linux node bin/lanscan.js setup
export DOCKER_CONTEXT=lima-lanscan-linux
node bin/lanscan.js doctor --provider openrouter --model MODEL --target YOUR_ROUTER_ADDRESS
```

The VM is NAT-ed, not bridged: ARP discovery still sees only the VM's own subnet. Details and measurements: [docs/design.md](docs/design.md).

## Licence

[MIT](LICENSE). lanscan runs the separate [ARTEX](https://github.com/baarai/artex) scanner, which has its own licence.
