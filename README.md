# lanscan

Scan **your own** home or office network for weaknesses from the command line. It runs the [ARTEX](https://github.com/baarai/artex) AI penetration-testing scanner in a local Docker container and uses **your own** LLM API key. Nothing is sent to any service of ours; there is none.

> **Status: early, unreleased, partly verified.** Read [docs/design.md](docs/design.md) first, especially "What it does NOT limit". Scan only networks you own or have written permission to test.

## Use

Needs Node 24 and Docker.

```sh
node bin/lanscan.js setup                      # once: builds the scanner image (about 9 GB downloaded, 1.5 GB kept)
export LANSCAN_API_KEY=...                     # or --key-file FILE (a file only you can read)
node bin/lanscan.js doctor --provider openai --model MODEL
node bin/lanscan.js scan 192.168.1.0/24 --exclude 192.168.1.1 --provider openai --model MODEL --depth quick
```

You see the plan and must type a confirmation sentence. Results go to `./lanscan-reports/<time>-<id>/` (`report.md`, `findings.json`, `scanner-report.txt`, `run.json`). `lanscan clean` removes anything an interrupted run left in Docker.

Only private addresses are accepted (10/8, 172.16/12, 192.168/16, fc00::/7). `--depth` sets a time limit and a model-token budget (quick 10 min and 1.05M tokens, standard 30 and 3M, deep 60 and 6M); a scan costs real money at your provider, so set `--budget`. `--base-url` accepts any OpenAI-compatible API, including a local model.

## Develop

```sh
npm test        # node --test; no dependencies, no Docker needed (fakes)
```

Working rules are in [AGENTS.md](AGENTS.md). Research: [docs/research-minimal-image.md](docs/research-minimal-image.md).
