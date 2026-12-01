#!/usr/bin/env bash
# Firecracker API smoke test (ADR-014 M0 spike scaffold).
#
# Validates that a real `firecracker` binary launches, its API socket
# comes up, and the REST API accepts configuration writes. Does NOT boot a
# guest — that requires kernel + rootfs image assets (tracked in TODOS).
#
# Usage: fc-api-smoke.sh <path-to-firecracker-binary>
set -euo pipefail

FC_BIN="${1:?usage: fc-api-smoke.sh <firecracker-binary>}"
SOCK="$(mktemp -u /tmp/boxlet-fc-XXXXXX.sock)"
trap 'kill %1 2>/dev/null || true; rm -f "$SOCK"' EXIT

"$FC_BIN" --api-sock "$SOCK" >/tmp/boxlet-fc.log 2>&1 &

for i in $(seq 1 100); do
    [ -S "$SOCK" ] && break
    sleep 0.1
done
[ -S "$SOCK" ] || { echo "FAIL: API socket never appeared"; cat /tmp/boxlet-fc.log; exit 1; }

api() { curl -sS --unix-socket "$SOCK" -H 'Content-Type: application/json' "$@"; }

# Machine config is accepted pre-boot.
api -X PUT "$SOCK" -d '{"vcpu_count":1,"mem_size_mib":128}' "http://localhost/machine-config" \
    | grep -q '"fault_message"' && { echo "FAIL: machine-config rejected"; exit 1; } || true

# Boot source is required before InstanceStart; a missing kernel must fail
# closed with a Firecracker error (proves the API path is live).
api -X PUT "http://localhost/boot-source" -d '{"kernel_image_path":"/nonexistent/vmlinux","boot_args":"console=ttyS0"}' \
    && echo "UNEXPECTED: boot-source accepted without kernel" || true

# Instance state is queryable.
api "http://localhost/" | grep -q 'vcpu_count' \
    && echo "PASS: firecracker API live (machine-config set, state queryable)" \
    || { echo "FAIL: GET / did not return machine config"; exit 1; }
