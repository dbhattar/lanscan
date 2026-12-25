#!/bin/sh
# A separate Linux VM (Lima) to run lanscan in, with a network that tells the truth about your LAN.
#
#   scripts/lima-vm.sh create                 make and start the VM and a Docker context for it (a few minutes the first time)
#   scripts/lima-vm.sh load-image FROM_CONTEXT  copy the scanner image from another Docker context (about 1.5 GB), instead of `lanscan setup` (9 GB download)
#   scripts/lima-vm.sh status                 the VM, its addresses and its default route
#   scripts/lima-vm.sh env                    the line to run before lanscan:  export DOCKER_CONTEXT=...
#   scripts/lima-vm.sh delete --yes           stop and DELETE the VM and its Docker context (every image and volume inside it)
#
# Why: a VM on Lima's default network reaches the LAN through a user-space proxy that answers ping for any address and "connection refused" for
# addresses that do not exist (docs/design.md). This VM also gets a macOS vmnet address (vzNAT) that it prefers as its default route, so traffic to your
# LAN is routed by macOS: an absent host times out and a closed port on a real device is refused. It is NOT bridged: the VM is not on your LAN's layer 2,
# so ARP discovery sees only the VM's own subnet. No host folders are mounted into it.
#
# Needs: Lima 2 (`limactl`), the `docker` CLI. Name, size and image tag can be set with LANSCAN_VM, LANSCAN_VM_CPUS, LANSCAN_VM_MEMORY_GB, LANSCAN_VM_DISK_GB.
# Only the VM named here and the Docker context `lima-<name>` are touched. Never start the VM twice at once: the two host agents collide.
set -eu
NAME="${LANSCAN_VM:-lanscan-linux}"
CTX="lima-$NAME"
SOCK="$HOME/.lima/$NAME/sock/docker.sock"

usage() { sed -n '2,/^set -eu/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }
need() { command -v "$1" >/dev/null 2>&1 || { echo "$1 not found; install it first" >&2; exit 1; }; }
exists() { limactl list -q 2>/dev/null | grep -qx "$NAME"; }
running() { [ "$(limactl list --format '{{.Status}}' "$NAME" 2>/dev/null)" = Running ]; }

case "${1:-}" in
  -h|--help|help|"") usage ;;
  create)
    need limactl; need docker
    if exists; then echo "VM $NAME already exists; start it with: limactl start $NAME" >&2; exit 1; fi
    limactl start --name="$NAME" --cpus="${LANSCAN_VM_CPUS:-4}" --memory="${LANSCAN_VM_MEMORY_GB:-4}" --disk="${LANSCAN_VM_DISK_GB:-30}" \
      --tty=false --network=vzNAT --mount-none template:docker-rootful
    docker context inspect "$CTX" >/dev/null 2>&1 || docker context create "$CTX" --docker "host=unix://$SOCK" >/dev/null
    echo "Done. Next:  scripts/lima-vm.sh load-image FROM_CONTEXT   (or: DOCKER_CONTEXT=$CTX lanscan setup)"
    echo "Then:        export DOCKER_CONTEXT=$CTX   and   lanscan doctor --target YOUR_ROUTER_ADDRESS" ;;
  load-image)
    need docker
    FROM="${2:-}"; [ -n "$FROM" ] || { echo "usage: scripts/lima-vm.sh load-image FROM_CONTEXT   (see: docker context ls)" >&2; exit 2; }
    [ "$FROM" != "$CTX" ] || { echo "FROM_CONTEXT is the VM itself" >&2; exit 2; }
    docker context inspect "$FROM" >/dev/null 2>&1 || { echo "no Docker context named $FROM (docker context ls)" >&2; exit 1; }
    docker context inspect "$CTX" >/dev/null 2>&1 || { echo "no context $CTX; run: scripts/lima-vm.sh create" >&2; exit 1; }
    DOCKER_CONTEXT="$FROM" docker image inspect lanscan-artex:local >/dev/null 2>&1 || { echo "image lanscan-artex:local not found in context $FROM" >&2; exit 1; }
    DOCKER_CONTEXT="$FROM" docker save lanscan-artex:local | DOCKER_CONTEXT="$CTX" docker load ;;
  status)
    need limactl
    exists || { echo "VM $NAME does not exist (scripts/lima-vm.sh create)" >&2; exit 1; }
    limactl list "$NAME"
    running && limactl shell "$NAME" -- sh -c 'ip -br addr | grep -E "^(eth|lima)"; ip route | grep ^default' || true ;;
  env) echo "export DOCKER_CONTEXT=$CTX" ;;
  delete)
    need limactl
    [ "${2:-}" = "--yes" ] || { echo "This deletes the VM $NAME and everything in it (images, volumes, scan data). Run again with --yes." >&2; exit 2; }
    if exists; then limactl delete -f "$NAME"; else echo "VM $NAME does not exist"; fi
    docker context rm -f "$CTX" >/dev/null 2>&1 || true
    echo "Deleted $NAME." ;;
  *) echo "unknown command: $1" >&2; usage >&2; exit 2 ;;
esac
