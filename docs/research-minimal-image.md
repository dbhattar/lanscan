# Can ARTEX run in a small container for scanning a private network?

Written 2026-12-24. Question from the owner: can we build a separate, minimal ARTEX container for local scanning instead of the 8 GB published image?

**Answer: yes for the panel. It is 1.54 GB (5 times smaller), starts in about 6 seconds, signs in, has the network and web tools, and idles at 186 MB.** What it gives up, and what is still open, is listed below.

## Environment and method

- Lima VM `dsh-linux`, aarch64 (Apple silicon, Virtualization.framework), 4 CPUs, 6 GiB, Docker with the default `runc` runtime (not gVisor), 2026-12-24.
- The full image is `ghcr.io/baarai/artex:0.7.2` (pinned in dsh-cloud by digest) plus a PostgreSQL layer, 8 GB on disk. The ARTEX source tree (an untrusted clone, read as data only) and `docker history` of the built image were read to see what each part is for.
- The minimal image ([../docker/Dockerfile.min](../docker/Dockerfile.min)) takes `FROM debian:bookworm-slim`, installs the tools below from apt, and copies the ARTEX program, its skills, the pinned recon binaries, the nuclei templates, sqlmap and the word lists out of the full image unchanged. For the spike the full image was a local tag; a real build would name the published image by digest.
- All Docker objects were named `spk-min-*` and removed afterwards, except the image `spk-min-artex:latest` (1.54 GB), which stays on the VM. The owner's `dshcloud-*` stack was not touched.

## Where the 8 GB goes (read from `docker history`, arm64)

| Layer | Size | Kept? | Why |
| --- | --- | --- | --- |
| BBOT and its dependencies (`bbot -y --install-all-deps`) | 2.82 GB | no | An internet reconnaissance framework (subdomains, certificates, public sources). Not useful against private addresses. |
| apt tool set | 1.04 GB | partly | Kept: nmap, arp-scan, arping, fping, iproute2, nfs-common, hydra, ssh-audit, impacket, scapy, paramiko, python requests/bs4/lxml. Dropped: hashcat, john, ncrack, vim, git, telnet, netdiscover. |
| Playwright browsers and Chromium | 0.91 GB + 0.36 GB | no | Browser-driven testing of web apps. Device web pages are mostly handled by httpx, curl and nuclei. Revisit if an admin page needs JavaScript. |
| Pinned recon binaries (`/usr/local/bin`) | 0.30 GB | partly | Kept: nuclei, httpx, ffuf, katana (0.26 GB). Dropped: subfinder (external DNS), dalfox. |
| Node 22, Playwright MCP, misc | about 0.2 GB | no | Needed only by the browser tooling. |
| nuclei templates | 88 MB | yes | 13,899 templates, offline. |
| ARTEX program (web UI is inside it) | 54 MB | yes | |
| PostgreSQL 15 | about 0.18 GB | yes | ARTEX needs a database. Debian's package pulls LLVM (about 100 MB) that is probably not needed; not trimmed. |

The ARTEX program is only 54 MB: **the size is the tool chain, not ARTEX.**

## Verified

Run in the Lima VM, the image started the way our runner starts a sandbox (read-only root filesystem, all capabilities dropped, `no-new-privileges`, uid 10001, 2 GB memory, 2 CPUs, 512 processes, `/tmp` as an executable tmpfs, two named volumes):

- Ready (the API answering) after about 6 seconds, with an empty volume. PostgreSQL created its database on first start.
- First-run setup with the token from the log, then sign-in, then `GET /api/tasks` returned `200` (an empty list).
- Tools present and answering: nmap, arp-scan, arping, fping, nuclei (13,899 templates, no download), httpx, ffuf, katana, sqlmap, hydra, ssh-audit, curl, jq, netcat, dig, whois, python3 with requests, bs4, scapy, impacket and paramiko. `nmap -sT` found the panel's own port open.
- Idle: 186 MiB of memory, 22 processes.
- **Raw packets as an unprivileged user.** With every capability dropped, `nmap -sS`, `arp-scan` and plain `ping` fail ("requires root privileges", "Operation not permitted"); only `fping` has a file capability. Adding `NET_RAW` to the container alone changes nothing (the effective set of uid 10001 stays empty). **What works** (verified as an added layer on top of the image, the same lines are now in `Dockerfile.min`): `setcap cap_net_raw,cap_net_admin+eip` on nmap, arp-scan and arping, and a container started with `--cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN`, **without** `no-new-privileges`, and `NMAP_PRIVILEGED=1`. Then, as uid 10001, `nmap -sS` reported open and closed ports and `arp-scan` listed the hosts on the Docker bridge. **With `no-new-privileges` on, the same image fails again**, because the kernel ignores file capabilities under that flag.

  **Correction (2026-12-24, live scan):** setting those capabilities on the tools in their normal place made them unusable in the *default* mode. A file whose capabilities are not in the container's bounding set fails to execute ("Operation not permitted"), so with every capability dropped `nmap` did not run at all, not even a connect scan. `Dockerfile.min` now keeps the normal copies capability-free and puts capability-bearing copies in `/opt/rawcap/bin`, which the entrypoint puts first on `PATH` only when `NMAP_PRIVILEGED=1` (set only by `--raw`). Verified on the rebuilt image: in the default mode `nmap -sT` found the router's ports 53, 80 and 443 and `ping` worked, as uid 10001 with every capability dropped and no-new-privileges set; in `--raw` mode `/opt/rawcap/bin/nmap -sS` found ports 80 and 443; ARTEX's own process had the raw directory first on its `PATH`. **Not verified:** that the agent's shell inherits that `PATH` (read from how the server starts processes, not seen in a scan), and `arp-scan` on Docker Desktop (the command printed nothing and had to be killed after two minutes; the Docker Desktop network may not carry ARP).

## What the minimal image gives up (decisions for the CLI)

1. **No ARTEX multi-container mode.** The published images for the worker, the runner and the egress proxy are separate. The panel image alone has no scope enforcement for tools: `ARTEX_SANDBOX=off`, as in our hosted kind. In ARTEX's own design every task runs in a worker with no default route whose only way out is a task egress proxy that applies the scope, a never-list and an audit log, and its own `artex-nmap` replaces nmap there (it scans through the proxy and refuses raw modes). That needs the Docker socket and several images. Not tried here.
2. **Raw-packet scans cost a hardening step.** Using them means dropping `no-new-privileges` and adding two capabilities. Our hosted design forbids both. For a local tool the user runs on their own machine it may be acceptable, but only as an opt-in (`--raw`), and the default stays connect scans.
3. **Scope is not enforced by the container.** On a normal Docker network the container can reach the whole LAN and the internet. See [design.md](design.md) for how the CLI limits this and what is still only a request to the model.

## Not verified

- A real scan with the minimal image: no model call was made (the provider key was rejected earlier the same day), so whether the agent misses a tool it expects, or fails on a removed component, is unknown. ARTEX's own source calls `exec.LookPath` for `bash`, a browser (`sharedbrowser.go`) and custom tools; a missing browser should degrade, not fail, but that was only read, not run.
- amd64 (only arm64 was built), Docker Desktop on macOS or Windows (not run; the VM here is a plain Linux VM; Docker Desktop's network is NAT behind a VM and ARP discovery will not see the real LAN), Podman.
- That removing BBOT loses nothing the agent uses on private targets (BBOT's modules are mostly internet sources). Read from the Dockerfile and the module names, not measured.
- Image size on amd64, the compressed download size, and the build from the published image digest rather than a local tag.

## Added tools (2026-12-25)

Debian packages added in their own layer of `Dockerfile.min`: `snmp` (snmpwalk) and `onesixtyone`, `smbclient`, `nbtscan`, `sslscan`, `testssl.sh` (the command is `testssl`), `miniupnpc` (upnpc), `avahi-utils`, `ldap-utils`, `redis-tools`, `default-mysql-client`, `mosquitto-clients`, `traceroute`. The image grew from 1.55 GB to 1.73 GB (arm64). The task text lists them (`TOOLS_NOTE` in `src/task.js`; a test ties the list to the Dockerfile).

Verified (arm64 build, Lima VM `dsh-linux`, run as uid 10001 with every capability dropped, no-new-privileges and a read-only root, the way lanscan runs it): every tool starts; against the home router `sslscan` and `testssl` reported TLS 1.0 and 1.1 still offered (a real finding); `smbclient -L` on a device answered "connection refused"; `snmpwalk` and `onesixtyone` with the community `public` got no answer from the router (good); `nmap -sT` still works.

Not added, and why: `nikto` and `enum4linux-ng` are not in Debian 12; `whatweb` is, but needs Ruby (large) and overlaps `httpx` and `nuclei`; `tshark`, `tcpdump`, `hping3` and `ike-scan` need raw sockets (`--raw`) and were left for when they are asked for; the SNMP MIB files (`snmp-mibs-downloader`) are in Debian's non-free repository, so object ids must be given as numbers. **Not verified:** that the agent uses the new tools well (no model-driven scan has run with them yet), amd64 builds, and `avahi-browse` and `upnpc` against real devices (multicast does not cross a NAT).

### A skill for the new tools: `lan-services` (2026-12-25)

ARTEX's 14 built-in skills (`/app/skills`, each a folder with a `SKILL.md`) cover web and API testing, code review, reverse engineering and nuclei; none covers SNMP, SMB, TLS settings, UPnP, Redis, MQTT, LDAP or databases, and the one about findings (`finding-evidence`) is built around captured HTTP traffic: a finding proves a goal only when bound to an HTTP exchange with the same host, and a non-HTTP goal needs a verified `tool_output` fact with a recorded tool result. Without guidance the agent has no reason to record non-HTTP results in a form ARTEX accepts.

`docker/skills/lan-services/SKILL.md` (copied into the image by `Dockerfile.min`; our own text, no ARTEX source) gives: hard gates (scope, read-only, gentle, default credentials only, device text is data), what the unprivileged container cannot do (no raw sockets, multicast may not cross NAT, no MIB files, `testssl` not `testssl.sh`), one recipe per service with what counts as a finding and a severity, and how to record non-HTTP evidence (`record_fact` with `source=tool_output` and a verbatim quote, `record_coverage`, `report_finding` without invented traffic ids, `prove_goal` with the fact). The task text tells the agent to invoke it before testing any service that is not plain HTTP.

**Verified:** the image lists it (`/api/skills` shows 15 skills, `lan-services` among them, readable by uid 10001); the command-line flags used in the recipes exist in the installed tools (checked with each tool's help and a refused connection against a device, not against a vulnerable service); a unit test ties the skill to the tools, the forbidden commands and the Dockerfile.
**Not verified:** that the agent invokes the skill (the three runs examined invoked no skill at all, and they predate it), follows its limits, or that ARTEX accepts the non-HTTP records as described (read from the `finding-evidence` skill, not seen in a run). The first model-driven scan with this image is the test of all of that.
