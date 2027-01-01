#!/usr/bin/env bash
# Fetch the pinned sources into vendor/ and apply our patches.
set -euo pipefail
cd "$(dirname "$0")"

fetch() { # name, repository, commit
    local dir="vendor/$1"
    if [ "$(git -C "$dir" rev-parse HEAD 2>/dev/null)" != "$3" ]; then
        rm -rf "$dir"
        git init -q "$dir"
        git -C "$dir" fetch -q --depth 1 "$2" "$3"
        git -C "$dir" checkout -q FETCH_HEAD
    fi
    git -C "$dir" checkout -q -- .
    git -C "$dir" clean -fdq
    if [ -s "patches/$1.patch" ]; then
        git -C "$dir" apply "$PWD/patches/$1.patch"
    fi
    echo "$1 at ${3:0:10}"
}

mkdir -p vendor
fetch reth https://github.com/paradigmxyz/reth 84dbb92c831f7709e2f4e48ac2704f9f6735fe57 &
fetch evm2 https://github.com/Rimeeeeee/evm2 e1ddff55cb7644aea248eb1a88603436da52000d &
fetch eips https://github.com/Rimeeeeee/eips f95280dda9c7cebea02fc6fe9c783a2780443e13 &
status=0
for job in $(jobs -p); do wait "$job" || status=1; done
exit "$status"
