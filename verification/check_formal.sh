#!/usr/bin/env bash
# Requires Lean 4.36.0, Java and the TLA+ 1.7.4 tools jar.
set -euo pipefail
: "${TLA2TOOLS_JAR:?Set TLA2TOOLS_JAR to the absolute path of tla2tools.jar}"
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

lean -DwarningAsError=true verification/Scalar.lean | tee "$work/lean.log"
grep -Fxq "'P521.reduction' depends on axioms: [propext, Quot.sound]" "$work/lean.log"

check_model() {
    java -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC -workers 1 \
        -metadir "$work/$1" -config "verification/$1.cfg" verification/Frost.tla
}
check_model Frost

# Removing the profile agreement requirement must fail for the intended reason.
status=0
check_model Mixed > "$work/mixed.log" 2>&1 || status=$?
if [[ "$status" != 12 ]] || ! grep -Fxq 'Error: Invariant CheckedCompatible is violated.' "$work/mixed.log"; then
    cat "$work/mixed.log"
    exit 1
fi
echo "Confirmed the expected mixed-profile counterexample with all signers checking."
