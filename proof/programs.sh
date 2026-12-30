#!/usr/bin/env bash
# The proof programs as the record uses them (programs/), built from this folder's source in a pinned container (zkvm/Dockerfile).
#   ./programs.sh build    rebuild them here
#   ./programs.sh check    rebuild them elsewhere and compare: the same source gives the same bytes, so the same image ids
# Needs Docker. On a machine that isn't x86-64 it runs emulated, and slowly.
set -euo pipefail
cd "$(dirname "$0")"
out=programs
case "${1:-}" in
build) mkdir -p programs ;;
check) out="$(mktemp -d)"; trap 'rm -rf "$out"' EXIT ;;
*) sed -n '2,5p' "$0" >&2; exit 1 ;;
esac
DOCKER_BUILDKIT=1 docker build --platform linux/amd64 -f zkvm/Dockerfile --output "$out" .
[ "$1" = build ] || { diff -r -x IMAGE_IDS -x PAST_IMAGE_IDS "$out" programs && echo "programs/ is this source's build"; }
