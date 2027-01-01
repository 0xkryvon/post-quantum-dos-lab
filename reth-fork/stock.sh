#!/usr/bin/env bash
# Send our transactions to an unmodified Reth, to show that they follow the draft
# and are not just something our own patches accept.
set -euo pipefail
cd "$(dirname "$0")"

image=ethpandaops/reth@sha256:19a01d558c9d2ec26f690d48eefdb92faf22e16d7ea342ea34c1289417edd782
name=pq-stress-stock
url=http://127.0.0.1:18545
work=$(mktemp -d)
trap 'docker rm -f "$name" >/dev/null 2>&1; rm -rf "$work"' EXIT

cargo build -q --locked -p pq-txs --bin pq-tx 2>/dev/null
tool=target/debug/pq-tx
"$tool" genesis > "$work/genesis.json"
chmod -R a+rX "$work"

# Reachable from this machine only, with no peers.
docker run -d --name "$name" -p 127.0.0.1:18545:8545 -v "$work/genesis.json:/genesis.json:ro" \
    "$image" node --dev --chain /genesis.json --datadir /tmp/reth --disable-discovery \
    --max-outbound-peers 0 --max-inbound-peers 0 --http --http.addr 0.0.0.0 >/dev/null

rpc() { # method, parameters
    curl -s -m 10 -H 'content-type: application/json' "$url" \
        -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}"
}
field() { python3 -I -c 'import json,sys; r=json.load(sys.stdin); print(eval(sys.argv[1]) or "")' "$1"; }

for _ in $(seq 60); do
    rpc eth_chainId '[]' 2>/dev/null | grep -q result && break
    sleep 0.5
done
rpc eth_chainId '[]' | grep -q result || { docker logs --tail 30 "$name"; exit 1; }

failed=0
check() { # scheme, case, expected
    local answer hash outcome=refused reason
    answer=$(rpc eth_sendRawTransaction "[\"$("$tool" raw "$1" 0 "$2")\"]")
    hash=$(field 'r.get("result")' <<<"$answer")
    reason=$(field 'r.get("error",{}).get("message")' <<<"$answer")
    if [ -n "$hash" ]; then
        outcome=pending
        for _ in $(seq 40); do
            status=$(rpc eth_getTransactionReceipt "[\"$hash\"]" | field '(r.get("result") or {}).get("status")')
            [ -n "$status" ] && { outcome="mined $status"; break; }
            sleep 0.25
        done
    fi
    [ "$outcome" = "$3" ] || failed=1
    printf '%-18s%-10s%-12s%s\n' "$1" "$2" "$outcome" "$reason"
}

for scheme in ecdsa leansphincs-reth; do
    check "$scheme" tampered refused
    check "$scheme" valid "mined 0x1"
done
exit "$failed"
