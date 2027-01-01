#!/usr/bin/env bash
# Run a build command without filling the disk or the memory.
#   ./guard.sh cargo build --release -p pq-node
set -euo pipefail
cd "$(dirname "$0")"

start_gb=${START_GB:-15}
stop_gb=4
free_mb() { df --output=avail -m . | tail -1 | tr -d ' '; }

# A finished build needs little more room, so the larger limit is for the first one.
[ -d target/release/deps ] || [ -d target/release/build ] && start_gb=${START_GB:-6}
if [ "$(free_mb)" -lt $((start_gb * 1024)) ]; then
    echo "only $(($(free_mb) / 1024)) GB free, and this build wants $start_gb" >&2
    exit 1
fi

export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-6}
# Reth's database bindings need libclang. Without a full clang, lend it GCC's own headers.
if ! command -v clang >/dev/null; then
    library=$(ls /usr/lib/llvm-*/lib/libclang*.so* 2>/dev/null | tail -1 || true)
    [ -n "$library" ] && export LIBCLANG_PATH=${LIBCLANG_PATH:-$(dirname "$library")}
    export BINDGEN_EXTRA_CLANG_ARGS="-I$(gcc -print-file-name=include) ${BINDGEN_EXTRA_CLANG_ARGS:-}"
fi

before=$(free_mb)
lowest=$before
least_memory=999999
began=$SECONDS
setsid "$@" &
job=$!
trap 'kill -- -"$job" 2>/dev/null' INT TERM
while kill -0 "$job" 2>/dev/null; do
    free=$(free_mb)
    memory=$(awk '/MemAvailable/ {print int($2 / 1024)}' /proc/meminfo)
    ((free < lowest)) && lowest=$free
    ((memory < least_memory)) && least_memory=$memory
    if ((free < stop_gb * 1024)); then
        echo "stopping: less than $stop_gb GB left" >&2
        kill -- -"$job"
        exit 1
    fi
    sleep 2
done
status=0
wait "$job" || status=$?
echo "guard: $((SECONDS - began)) s, $((before - lowest)) MB of disk used at most," \
    "$least_memory MB of memory left at least, $(($(free_mb) / 1024)) GB free" >&2
exit "$status"
