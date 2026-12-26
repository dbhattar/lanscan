# Design and threat model

Status 2026-12-24: the command line exists (`scan`, `setup`, `doctor`, `clean`) and is tested with fakes. It has had **one partial live run** (see "Verified"). Nothing here is a finished product.

The web interface is described in [ui.md](ui.md).

## What it is

`lanscan` runs the ARTEX scanner (an AI-driven penetration-testing program) in a local Docker container, against private addresses the person names, using the person's own model API key, and writes a report to a local folder. No server of ours is involved: the tool talks to Docker on the person's machine and to the model provider the person chose.

```mermaid
flowchart LR
  P[Person<br/>terminal] --> C[lanscan CLI<br/>validates targets<br/>asks confirmation]
  C --> D[Docker on this machine]
  subgraph D[Docker network lanscan-net-ID]
    S[Scanner container<br/>ARTEX plus network tools<br/>holds a random token only]
    M[Model proxy container<br/>holds the real key<br/>counts and caps tokens]
  end
  S -- model calls with token --> M
  M -- real key --> L[Model provider<br/>chosen by the person]
  S -- probes --> N[Private addresses<br/>named by the person]
  C -- API on 127.0.0.1 --> S
  C --> R[Results folder<br/>report.md findings.json run.json]
```

## Rules the tool enforces (each has a test that fails without it)

1. **Targets are private IP addresses or ranges only** ([targets.js](../src/targets.js)): 10/8, 172.16/12, 192.168/16, fc00::/7. No names, no other spellings of an address, no loopback, link-local (cloud metadata), CGNAT, public or reserved ranges, at most 1,024 addresses and 20 targets, ranges on their network boundary.
2. **A person confirms before anything starts**: the plan (targets, size, model, where the data goes) is shown and the person types a fixed sentence, or passes `--i-am-authorised` in a script.
3. **The scanner never sees the model key.** The key goes into a separate proxy container by file copy (never on a command line or in an environment variable of the scanner); the scanner gets a random per-scan token. The proxy forwards to the one configured model, counts tokens from the provider's own usage figures, and answers 429 when the budget is spent. The CLI also stops the scan then.
4. **The scanner container is locked down**: all capabilities dropped, no-new-privileges, read-only root, no Docker socket, no host path mounted, memory, CPU and process limits, its port published on 127.0.0.1 only. `--raw` is an explicit opt-in that adds `NET_RAW` and `NET_ADMIN` and removes no-new-privileges, because raw-packet tools need both ([research-minimal-image.md](research-minimal-image.md)).
5. **Everything made is removed** at the end of every run, including failed, stopped and interrupted ones; `lanscan clean` removes leftovers from a crash. Only objects named `lanscan-*` are ever touched.
6. **Results are untrusted text.** Findings and ARTEX's report go through the same sanitiser as in the hosted service (plain text, bounded, control and direction characters removed, credential-like values masked); the Markdown file puts the scanner's report in a code fence; the folder and files are readable only by the person.

## What it does NOT limit (read this)

- **The scanner is not firewalled.** On a normal Docker network the container can reach the rest of the LAN and the internet. Staying inside the named addresses is something the model is **asked** to do (the task says so in words); nothing enforces it at the network level. A prompt-injected or confused agent could probe other devices. Enforcing it means either ARTEX's own multi-container mode (workers with no default route behind a scope-enforcing egress proxy; needs the Docker socket and more images) or a firewall rule on the Docker host; neither is built. This is the main open safety item.
- **Data leaves the machine.** What the scanner sees (addresses, banners, page text, anything it finds) is sent to the model provider. A local model avoids that (`--base-url http://localhost:11434/v1`); its quality for this work is unknown.
- **Active scanning can upset devices** (old routers, printers, cameras, medical or industrial equipment). The task asks for modest rates and no denial-of-service tests; that is also a request, not a guarantee.
- **The authorisation step is a sentence, not a check.** Nothing proves the person may test the network. On a shared office network the person must have the owner's permission.
- Credential masking in findings is pattern-based best effort, as in the hosted service.

## Decisions and why

- **Docker, not a bundled VM or a native build**, for the first version: the scanner and its tools are Linux programs, and Docker is how our hosted service already runs them. The cost is that the person needs Docker.
- **A minimal scanner image** (1.5 GB instead of 8 GB; [research-minimal-image.md](research-minimal-image.md)) built from the published ARTEX image's contents.
- **A separate proxy container** instead of giving the scanner the key: a scan runs commands generated by a model from text written by unknown devices, so the key must not be in reach of those commands.
- **No dependencies** (Node 24 only), so there is nothing to audit but this repository.
- **Licence:** not chosen. ARTEX is AGPL-3.0; this repository contains none of its code, only a Dockerfile that copies files out of its published image at build time. Redistributing that image or an installer that bundles it needs a decision and legal advice before any release.

## Verified

- Unit tests with fakes: target validation (accept and refuse tables), the proxy against a fake upstream (key swap, token check, budget by usage, streaming, model restriction), the orchestrator (finish, budget stop, time limit, interrupt, dead scanner, start failure, Docker failure half way, unreadable findings: every path ends with nothing left behind), the key's path (not in any argument, not in the scanner's environment or task, temporary file removed), the scanner container's flags (and exactly what `--raw` changes), configuration and key-file permissions, result files and permissions, the CLI's refusals and confirmation, the Docker wrapper's name guard.
- The minimal image starts, signs in and has its tools under the same restrictions as a hosted sandbox ([research-minimal-image.md](research-minimal-image.md)).
- **Live plumbing run** (2026-12-24, Lima VM aarch64, Docker with runc, the minimal image, a throwaway web target on the Docker bridge, `lanscan scan 172.17.0.2 --depth quick --minutes 5 --budget 300000`): the CLI made the network, the proxy container and the scanner container, the scanner signed in and accepted the task, the CLI read the proxy's budget ("0 of 300,000 tokens used"), collected results, wrote the four files, and left **no** container, network or volume behind. The scan ended `failed` (`backend_failed`) with 0 tokens because the model provider answered 403 to the proxy (the key in use was rejected, as it had been that morning); the run therefore shows the plumbing, not a scan. **It found a real bug the fake Docker hid:** a key file copied with `docker cp` is owned by the host user inside the container, and the proxy (root, no capabilities) could not read a mode 0600 file, so it crashed and the first run went on with no model at all and no warning. Fixed (the temporary key file is readable, inside a private folder) and the CLI now fails at once, with the proxy's last log line, if the proxy does not start or dies; each has a test.
- **Mutation checks:** twelve deliberate breakages (key put on a command line, key given to the scanner, key file unreadable, no cleanup, no-new-privileges dropped, a public range allowed, a range's end not checked, the size cap removed, the confirmation skipped, the budget not enforced, the proxy token not checked, the Docker name guard off) each made at least one test fail.
- **What ARTEX's report looks like when the scan did no work:** a Markdown document headed "Penetration Test Report" with the sections Summary, Findings and "Coverage gaps" (headings only recorded here, not the text). That is evidence for the hosted service's report page too: a clean scan's report is expected to say what was not covered.

## Not verified

- **A scan that actually finds something.** The only model key available during development was rejected by its provider (HTTP 403), so no model-driven scan has run with this tool. Whether the minimal image misses a tool the agent expects, how long a scan takes, what it costs in tokens, and how good its findings are on devices (rather than web applications) are all unknown.
- macOS and Windows with Docker Desktop (not run; the network there is NAT behind a VM: ARP discovery cannot see the real LAN, and containers may not reach every LAN address); amd64; Podman.
- A local model.
- Whether ARTEX's `coverage_profile: recon_surface` and goal wording suit network targets (it was designed and used for web hosts).


## Reach from the container, checked live (2026-12-24)

Environment: macOS (Darwin 25.3, arm64), Docker 29.10.0 in the Lima VM `dsh-linux` on Lima's default user-space network (this section first said Docker Desktop; that was wrong, see the correction at the end), the `lanscan-artex:local` image, a home network of 192.168.254.0/24 with the router at 192.168.254.254.

- **Verified.** A container on the default bridge opens TCP connections to real LAN devices (the router on 53, 80 and 443), the same as the Mac does. So the scanner can probe the LAN at the TCP level from Docker Desktop.
- **Verified: ping proves nothing on that network.** A container got ping replies (ttl 63) from `192.168.1.1`, `192.168.1.250` and `10.255.255.1`, none of which exists on that network (the Mac itself said "Network is unreachable" and 100% loss). An early version of `doctor --target` used ping and said "reached" for all of them. It now uses TCP.
- **Verified: "connection refused" proves nothing either.** For an unused LAN address (`192.168.254.99`; the Mac says "No route to host") the container's `nc` reported a refusal. Only a connection that opens counts as proof, and `doctor --target` tries ports 80, 443, 53, 22, 445 and 8080.
- **What it means for a scan.** A scanner that relies on ping to find live hosts will see every address as alive on that network, and a refusal looks like a device. This is **read, not run**: whether ARTEX's discovery step is fooled by it is unknown and worth a test against a real subnet.
- **The first reported failure was a wrong network.** The target was 192.168.1.0/24 on a 192.168.254.0/24 network, so nothing there could answer. `lanscan doctor --target` and `lanscan scan` now say when a target is on none of this computer's networks. This reads the computer's interface list; it is only a note (a scan across a router or VPN to another private network is legitimate).
- **Not verified:** Linux hosts, Windows, a target behind a router (a different subnet), `--raw` there (it reaches only the VM's network).
- **The model call failed for a separate reason:** the OpenRouter workspace's monthly budget ($2.00) was spent, so the provider answered 403 to the first call (read from the scanner's log, kept with `--keep`). The 403 recorded in the live plumbing run above may have been the same cause; that was not checked.


## A scan that "did nothing": what it actually did (run ba742f, 2026-12-24, checked from the kept containers and volumes)

Environment: macOS, Docker 29.10.0 in the Lima VM `dsh-linux` (default user-space network), scanner image `lanscan-artex:local` (ARTEX 0.7.2, arm64), model `deepseek/deepseek-v4.1-flash-1214` through OpenRouter, `--depth standard --budget 1000000`, target 192.168.254.0/24 with the router excluded. The result files said "0 findings", "7 commands" and gave no details, which looked like a scan that did nothing. Reading ARTEX's database (a copy of the kept volume) and its API showed:

- **It did work, and ended after 3 minutes 16 seconds on the token budget** (`stopped (budget)`, 1,025,881 of 1,000,000). The planner and one worker made 34 model calls and ran **49 tool calls**. It found that 192.168.254.132 had ports 80, 443, 5000 and 5432 open, and was probing them when it was stopped, before it recorded any finding.
- **"7 commands" was wrong.** ARTEX's outcome endpoint counted 7; its command list (`/api/commands?task_id=N`) held 49. The report now uses the list. Reports now also say, in plain words, when a scan did not finish and that "no findings" then proves nothing.
- **The budget runs out quickly because it counts re-sent context.** Of the 999,574 input tokens, 919,552 were served from the provider's cache: every model call re-sends ARTEX's whole conversation (about 19,000 tokens at the start, 50,000 at the end). The proxy counts the provider's `prompt_tokens`, cached or not, so the 1.05M "quick" budget buys about 35 model calls. Fresh (uncached) input plus output was about 106,000 tokens. **Changed (2026-12-24):** the proxy now counts input the provider served from its cache at one tenth (`prompt_tokens_details.cached_tokens`, reported by OpenAI and OpenRouter; `CACHED_DIVISOR` in `llm-proxy.mjs`), which is about what cached input costs. By the figures of this run it would have counted about 200,000 tokens instead of 1,025,881, so the same budget buys roughly five times as many calls. A provider that reports no cache figures is counted in full, so the budget is a cap on work, not on money. `run.json` records `modelUsage` (input, cached, output) so the effect is visible.
- **`nmap` could not run in the default (non-`--raw`) container.** The image gives nmap, arp-scan, arping, fping and ping file capabilities (`getcap` shows `cap_net_admin,cap_net_raw=eip`), and the scanner container drops every capability and sets no-new-privileges, so the kernel refuses to execute them ("Operation not permitted"; the same happens to `ping`, reproduced). The agent noticed and fell back to Python sockets and `curl`. **Fixed (2026-12-24):** the normal copies of nmap, arp-scan, arping, fping and ping carry no capabilities now; capability-bearing copies sit in `/opt/rawcap/bin`, first on `PATH` only with `--raw`. Verified on the rebuilt image: in the default mode `nmap -sT` found the router's ports 53, 80 and 443 and `ping` worked. Details and what is still unverified: [research-minimal-image.md](research-minimal-image.md).
- **On that network a sweep of absent hosts looks like a sweep of closed ports.** The agent's first sweep got an instant "connection refused" from every address (the same Docker behaviour as in the reach section above), and it spent about ten calls working out what that meant.
- **The agent ignored "scan at a modest rate".** It wrote a paced scanner (350 connections per second), stopped it, and then ran an unpaced version: 82,478 connections (253 hosts, 326 ports) in 9.8 seconds, about 8,400 per second, against a home network. The task text asks for a gentle scan, and nothing enforces it. **Not fixed**; rate limiting would have to happen at the network level.
- **Not verified:** whether the agent would have recorded findings with a larger budget (it was about to look at PostgreSQL on 5432 and the AirTunes service on 5000), and how many tokens a complete scan of a /24 needs.

What the result folder holds now: `report.md` (a numbered, one-line-per-command list of what the agents ran, and a notice when the scan did not finish), `activity.json` (every command with what it printed, masked and bounded to 300 commands and 1,500 characters of output each) and, in `run.json`, the model usage. The lists come from text written by an AI model and by scanned devices; they are bounded, stripped of control characters, masked for credential-like values, and put in code spans so they cannot add Markdown structure.

## Volumes had no label, so `lanscan clean` could not see them (found 2026-12-24)

Environment: Docker 29.10.0 in the Lima VM `dsh-linux` on macOS. A run used `docker run -v lanscan-data-ID:/path`, which creates a missing named volume **without** the `lanscan=1` label that containers and networks carry, and `clean` and `doctor` list leftovers by that label. After a few `--keep` runs, `docker volume ls` showed 12 `lanscan-*` volumes (about 55 MB each) and `lanscan clean` listed none of them.

- **Fixed:** a run now creates both volumes itself with the label (`Docker.createVolume`) before the scanner container uses them. Verified live: a volume made that way shows `map[lanscan:1]` and is found by `leftovers()`.
- **Older volumes:** `leftovers()` also finds unlabelled volumes whose names match exactly what a run gives them (`lanscan-data-` or `lanscan-ws-` plus six hex digits). A near miss such as `lanscan-data-22222` or `my-lanscan-data-222222` is not matched. `clean` still lists what it found and only removes with `--yes`. Verified live: `lanscan clean` now lists the 12 old volumes; nothing was removed.
- **Not verified:** a volume someone else made with exactly such a name would be listed too (and removed with `--yes`); the names are unlikely to clash but are not reserved.

## Correction: it was a Lima VM, not Docker Desktop; and a VM whose network tells the truth (2026-12-24)

Docker Desktop was not running. The active Docker context was `lima-dsh-linux`, so every scan and test above ran in the existing Lima VM `dsh-linux` (Ubuntu 26.04, Docker 29.10.0, runc and runsc), whose default network is a user-space proxy (guest 192.168.5.15, gateway 192.168.5.2). The earlier text said "Docker Desktop" because that was assumed, not checked; it is corrected above. What was measured is true of that network, and says nothing about Docker Desktop.

A second VM, `lanscan-linux` (`scripts/lima-vm.sh create`: Lima 2.2.1, vz, 4 CPUs, 4 GiB, no mounts, Docker 29.10.2, runc), also gets a macOS vmnet address (`--network=vzNAT`, 192.168.64.2) whose default route is preferred (metric 100 against 200), so LAN traffic is routed by macOS. Measured from inside each VM against the same LAN (192.168.254.0/24, router .254, an unused .99, and addresses that are not on it):

| Probe | `dsh-linux` (user-space network) | `lanscan-linux` (vmnet) |
| --- | --- | --- |
| ping an unused LAN address (.99) | answered | 100% loss |
| ping an address not on the LAN (10.255.255.1) | answered | 100% loss |
| TCP to port 80 of the unused .99 | refused instantly | timed out |
| TCP to a closed port (1) on the router | refused | refused |
| TCP to open ports on the router and on .132 | open | open |
| `lanscan doctor --target` router, .132 / unused .99 | (as in the sections above) | reached (port 80 open) / no answer |

So the vmnet VM behaves like a real network for ping and TCP, which is what a scan needs; the other VM answers for hosts that do not exist.

- **Not bridged.** `vzNAT` is macOS's NAT, not a bridge: the VM has no address on the LAN itself, the LAN sees the Mac's address, and ARP discovery sees only 192.168.64.0/24. A bridge needs `socket_vmnet` (installed with `sudo`; not done) or a separate machine on the LAN.
- **Not verified:** a full model-driven scan in `lanscan-linux` (no model key was used for this), `--raw` there, multicast discovery (mDNS, UPnP), and whether the scanner's own host discovery behaves better on the truthful network.

## Mitigations, skill visibility and the command paging bug (2026-12-25, run 62afbc)

**What the run showed.** Quick depth, budget 500000, 7.6 minutes, stopped on budget. The agent used the new tools (`onesixtyone` over 253 hosts, `snmpwalk`, `nbtscan`, `upnpc`, `avahi-browse`, `traceroute`) and recorded one real finding: SNMP v1 community `public` accepted on the printer at 192.168.254.27 (medium; `private` and v2c got no answer). The finding stayed `pending` / `unverified` with no bound traffic, as the skill predicts for non-HTTP evidence.

**Skill visibility (verified live, ARTEX 0.7.2).** The agent's `Skill` call for `lan-services` failed with `unknown skill ... Available: api-recon`; it worked around it by reading the file with `cat`. Cause: ARTEX seeds `agent_skill_visibility` once at first start and only enables `api-recon` (agents 4 and 6). `POST /api/visibility/skill/toggle` needs `{agent_id: "4", skill_name, visible: true}`: `agent_id` must be a **string** (a number is a 400), and a wrong key name still answers 200 or 500 and writes a row with an empty skill name (we saw `4 | '' | f` in the table). Checked in Postgres that `4 | lan-services | t` appears after the right call. `lanscan` switches `lan-services` on for `worker`, `planner` and `mainagent` (ids looked up by key from `/api/agents`) after sign-in and before the task; a failure is logged as a note and the scan goes on, because the agent can still read the file. **Bug found 2026-12-26 and fixed:** the first version accepted only integer ids, but ARTEX 0.7.2 answers them as strings (`"id":"4"`), so it switched nothing on and every real scan still showed `Error: unknown skill "lan-services". Available: api-recon` (from `work#1-3` and the planner); the unit test used integer ids, so it passed. Checked against the real image with a throwaway scanner container and no model: `/api/agents` lists `goals`(1) `planner`(2) `mainagent`(3) `worker`(4) `auto`(5) `pentest`(6) `reporter`(7) `retester`(8), and `enableSkills` now returns `["lan-services"]` (it returned `[]` before). Not verified: a full scan where the `Skill` tool itself succeeds (the toggle was accepted, no model was run); the other bundled skills (`finding-evidence`, `nuclei-scan`) are still off, because I have not read what they would change.

**Mitigations, two layers.** ARTEX findings have no mitigation field.
1. *The advisor (default; `--no-advice` skips it).* `src/advisor.js`: after the scanner and the proxy are gone, lanscan makes **one** chat-completion call from the person's own computer to the model service they chose, with every finding (most severe first, at most 30, evidence cut to 1,200 characters, 30,000 characters in all) and asks for steps specific to that device and service plus a way to check the fix. It was added because the fixed table below was too generic for a non-expert to act on. Why it is a separate step and not an ARTEX agent: ARTEX agents have a shell and the LAN; an agent that only writes advice should have neither, and ARTEX's token budget may already be spent when the scan ends (the budget stop is common). Properties, each with a test: no tools in the request; `max_tokens` 4000; `redirect: error` so the key cannot follow a redirect; the key only in the header to the configured model URL and never to the scanner container; its tokens are counted apart from the scan budget and shown in the output and `run.json`; any failure becomes a short reason with no response text and the report still gets written. The findings are untrusted (a device wrote the banners), so the prompt says so, the reply must be JSON of a fixed shape, and each string is cut, masked, and stripped of links, HTML, backticks and square brackets before it is stored. Anything that does not fit is dropped, not repaired. Cost: roughly one to a few thousand tokens per scan. What leaves the computer: the same finding text that already went to that provider during the scan.
2. *The fixed table (fallback).* `src/mitigations.js` (SNMP, SMB, TLS, UPnP, Redis, MQTT, LDAP, databases, SSH/Telnet, default credentials, web interface, general) picks a topic by keywords in the finding's class, name and summary; hostile text can only choose a topic. Used for any finding the advisor did not answer, with `--no-advice`, or when the model call fails. Known gap: a finding that mentions two services gets the first topic listed.

Both are labelled in the report: the advisor's steps as written by an AI model and not tested, the table as general guidance. **Not verified:** a live run of the advisor against a real model (the tests use a fake reply, so the real model's JSON compliance and the quality of its steps are unchecked); how often a model answers with prose around the JSON (the parser tolerates it); non-OpenAI-compatible providers.

**Paging bug.** `/api/commands` pages count from **0**; lanscan started at 1 and so skipped the newest 50 commands ("19 of 69" in the report). Fixed; the test fake is now 0-based too.
