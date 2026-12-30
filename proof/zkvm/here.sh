#!/usr/bin/env bash
# Cargo with the prover in count_prover's own process: `here.sh build --release --features here`, or `cuda`, and `here.sh test …`.
#
# A program asks once a run for 16 random bytes, the seed of a hash table. RISC Zero gives others each time, so a second run is not the same
# one, step by step, and a proof that was broken off could not go on (src/pieces.rs). This builds with a copy of RISC Zero's host that takes
# those bytes from a seed instead (repeatable.patch). The programs, their ids and the proofs are the same, and only a prover needs it: to check
# a proof, use cargo as it is.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
VERSION=3.2.0
cargo fetch --locked
from="$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/"risc0-zkvm-$VERSION" | head -1)"
to="${CARGO_TARGET_DIR:-$PWD/target}/repeatable"
if ! cmp -s repeatable.patch "$to/done"; then
  rm -rf "$to"
  mkdir -p "$to"
  cp -R "$from" "$to/risc0-zkvm"
  patch -p1 -d "$to/risc0-zkvm" < repeatable.patch
  cp repeatable.patch "$to/done"
fi
cmd="$1"
shift
exec cargo "$cmd" --locked --config "paths=['$to/risc0-zkvm']" "$@"
