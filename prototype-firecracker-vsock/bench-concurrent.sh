#!/bin/sh
# Runs N concurrent Firecracker Sandbox workers (2 vCPU, 256 MiB each) to test nested KVM concurrency.
set -eu

WORKERS="${WORKERS:-4}"
ITERATIONS="${ITERATIONS:-5}"
MEM_MIB="${MEM_MIB:-256}"
VCPUS="${VCPUS:-2}"
HOST_BIN="${CARGO_TARGET_DIR:-/tmp/proto-target}/release/host-harness"

echo "==> Launching $WORKERS concurrent Firecracker workers x $ITERATIONS iterations (${VCPUS} vCPU, ${MEM_MIB} MiB each)"
PIDS=""
for i in $(seq 1 "$WORKERS"); do
    "$HOST_BIN" \
        --work-root "/tmp/proto-conc-$i" \
        --iterations "$ITERATIONS" \
        --mem-mib "$MEM_MIB" \
        --vcpus "$VCPUS" > "/tmp/proto-conc-$i.log" 2>&1 &
    PIDS="$PIDS $!"
done

FAIL=0
for pid in $PIDS; do
    if ! wait "$pid"; then
        FAIL=$((FAIL + 1))
    fi
done

for i in $(seq 1 "$WORKERS"); do
    echo "--- worker $i ---"
    grep -E "Summary|Total cold|Kernel|Graceful|Firecracker host" "/tmp/proto-conc-$i.log" || cat "/tmp/proto-conc-$i.log"
done

echo "==> Failed workers: $FAIL / $WORKERS"
exit "$FAIL"
