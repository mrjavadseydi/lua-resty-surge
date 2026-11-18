#!/bin/sh
# examples/nftables-sidecar.sh against a fake nft that records its calls.
# Checks: ttl minus the file's age, no re-apply of an unchanged file, and a
# re-apply once the table is gone. From the repo root: make sidecar
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
mkdir -p "$D/bin"

cat > "$D/bin/nft" <<EOF
#!/bin/sh
echo "\$*" >> "$D/calls"
case "\$*" in
    "list table"*) [ -f "$D/table" ] ;;
    "add table"*) touch "$D/table" ;;
    "list set"*)
        [ -f "$D/table" ] || exit 1
        echo "flags interval"
        setname=\$(printf '%s' "\$*" | awk '{print \$NF}')
        if [ -f "$D/set-\$setname" ]; then
            echo "elements = { 192.0.2.7 }"
        fi
        ;;
    "-f "*)
        cat "\$2" >> "$D/batches"
        rm -f "$D/set-block4" "$D/set-block6"
        if grep -q '^add element .* block4 ' "\$2"; then touch "$D/set-block4"; fi
        if grep -q '^add element .* block6 ' "\$2"; then touch "$D/set-block6"; fi
        ;;
esac
EOF
chmod +x "$D/bin/nft"

fail() {
    echo "FAIL $1" >&2
    cat "$D/batches" >&2 2>/dev/null || true
    exit 1
}

run() {
    PATH="$D/bin:$PATH" sh "$ROOT/examples/nftables-sidecar.sh" "$D/blocks.txt"
}

applies() {
    grep -c '^flush set .* block4$' "$D/batches" 2>/dev/null || echo 0
}

echo "v4 32 192.0.2.7 600 srg-1" > "$D/blocks.txt"
touch -d "@$(( $(date +%s) - 100 ))" "$D/blocks.txt" 2>/dev/null || touch -A -000140 "$D/blocks.txt"

run
[ "$(applies)" = 1 ] || fail "first run did not apply"
# 600s written 100s ago: 500 left, 499 if the second ticked over.
grep -Eq '192\.0\.2\.7 timeout (500|499)s' "$D/batches" || fail "ttl not aged"

run
[ "$(applies)" = 1 ] || fail "unchanged file was re-applied"

# Reloading nftables.conf keeps the table while emptying its sets.
rm -f "$D/set-block4"
run
[ "$(applies)" = 2 ] || fail "wiped set with existing table was not re-applied"

rm -f "$D/table" "$D/set-block4"
run
[ "$(applies)" = 3 ] || fail "lost table was not re-applied"

# Reject overly wide prefixes, bad addresses, nft metacharacters, and symlinks.
cat > "$D/blocks.txt" <<EOF
v4 0 0.0.0.0 600 wide4
v6 8 2000:: 600 wide6
v4 32 1.2.3.4};flush_ruleset 600 inject
v4 24 198.51.100.0 600 good
EOF
run
[ "$(applies)" = 4 ] || fail "hardened batch did not apply"
grep -q '0\.0\.0\.0' "$D/batches" && fail "accepted /0 v4 block"
grep -q '2000::' "$D/batches" && fail "accepted /8 v6 block"
grep -q 'flush_ruleset' "$D/batches" && fail "accepted injected address"
grep -q '198\.51\.100\.0/24' "$D/batches" || fail "rejected valid /24 block"

ln -sf "$D/blocks.txt" "$D/symlink.txt"
PATH="$D/bin:$PATH" sh "$ROOT/examples/nftables-sidecar.sh" "$D/symlink.txt"
[ "$(applies)" = 4 ] || fail "followed symlink input file"

echo "sidecar ok"
