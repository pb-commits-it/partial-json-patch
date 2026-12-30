#!/usr/bin/env bash
# Portable 100% offline build, lint, unit/property/oracle test, CLI round-trip,
# smoke benchmark, and `--no-hardlinks` clean-clone verification script.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "[verify 1/6] Rust format, warning-denied check, and strict clippy..."
cargo fmt --all -- --check
RUSTFLAGS="-D warnings" cargo check --workspace --all-targets --offline --locked
cargo clippy --workspace --all-targets --offline --locked -- -D warnings

echo "[verify 2/6] Rust workspace tests (unit + integration + doc tests) & smoke benchmark..."
cargo test --workspace --offline --locked
cargo run --release --offline --locked -p pjp-cli -- bench --suite smoke >/dev/null

echo "[verify 3/6] TypeScript offline hydration, strict tsc --noEmit, tests & smoke benchmark..."
NODE_ENV=development npm --prefix packages/partial-json-patch ci --include=dev --offline --ignore-scripts --no-audit --no-fund
npm --prefix packages/partial-json-patch run typecheck
npm --prefix packages/partial-json-patch test
npm --prefix packages/partial-json-patch run bench:smoke >/dev/null

echo "[verify 4/6] CLI stream -> replay round-trip check..."
PJP_BIN="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/release/pjp"
ROUNDTRIP_MODE_A="$("$PJP_BIN" stream --input-format sse-events --chunk-size 4 fixtures/sse_envelopes/mode_a_two_scalars.sse | "$PJP_BIN" replay)"
if [[ "$ROUNDTRIP_MODE_A" != $'1\n2' ]]; then
  echo "CLI Mode A round-trip mismatch: got $ROUNDTRIP_MODE_A" >&2
  exit 1
fi
ROUNDTRIP_MODE_B="$(printf 'data: {"id":0,"frag":"{\\"q\\":\\"ru"}\n\ndata: {"id":0,"frag":"st\\"}"}\n\ndata: [DONE]\n\n' | "$PJP_BIN" stream --input-format sse-envelope --sse-pointer /frag --sse-discriminator /id - | "$PJP_BIN" replay)"
if [[ "$ROUNDTRIP_MODE_B" != '{"q":"rust"}' ]]; then
  echo "CLI Mode B round-trip mismatch: got $ROUNDTRIP_MODE_B" >&2
  exit 1
fi

echo "[verify 5/6] Portable hygiene check..."
"$REPO_ROOT/scripts/check_hygiene.sh"

if [[ "${PJP_SKIP_CLEAN_CLONE:-0}" == "1" ]]; then
  echo "[verify 6/6] Clean-clone step skipped (PJP_SKIP_CLEAN_CLONE=1)."
  exit 0
fi

if [[ ! -e "$REPO_ROOT/.git" && ! -L "$REPO_ROOT/.git" ]]; then
  echo "[verify 6/6] Clean-clone step skipped (not a git checkout)."
  echo "VERIFY_OK: offline build, lint, tests, CLI round-trip, and hygiene passed."
  exit 0
fi

if [[ "$(git -C "$REPO_ROOT" rev-parse --is-inside-work-tree 2>/dev/null || true)" != "true" ]]; then
  echo "error: .git is present in $REPO_ROOT, but git is unusable (check GIT_DIR or safe.directory)." >&2
  exit 1
fi

echo "[verify 6/6] Offline git clone --no-hardlinks verification..."
CLEAN_BASE="${PJP_CLEAN_CLONE_BASE:-}"
CREATED_BASE=0
if [[ -z "$CLEAN_BASE" ]]; then
  CLEAN_BASE="$(mktemp -d "${TMPDIR:-/tmp}/pjp-clean-clone.XXXXXX")"
  CREATED_BASE=1
else
  mkdir -p "$CLEAN_BASE"
fi
CLONE_DIR="$CLEAN_BASE/clone-$$"

cleanup_clone() {
  rm -rf "$CLONE_DIR"
  if [[ "$CREATED_BASE" == "1" ]]; then
    rm -rf "$CLEAN_BASE"
  fi
}
trap cleanup_clone EXIT

EXPECTED_HEAD="$(git -C "$REPO_ROOT" rev-parse HEAD)"
git clone --no-hardlinks --quiet "$REPO_ROOT" "$CLONE_DIR"
CLONE_HEAD="$(git -C "$CLONE_DIR" rev-parse HEAD)"
if [[ "$CLONE_HEAD" != "$EXPECTED_HEAD" ]]; then
  echo "Clean-clone HEAD ($CLONE_HEAD) != expected HEAD ($EXPECTED_HEAD)" >&2
  exit 1
fi

HARDLINKED_FILES="$(find "$CLONE_DIR" -not -path '*/.git/*' -type f -links +1)"
if [[ -n "$HARDLINKED_FILES" ]]; then
  echo "Unexpected hardlinked working-tree files in --no-hardlinks clone:" >&2
  echo "$HARDLINKED_FILES" >&2
  exit 1
fi

(
  cd "$CLONE_DIR"
  export CARGO_TARGET_DIR="$CLONE_DIR/target"
  cargo test --workspace --offline --locked
  NODE_ENV=development npm --prefix packages/partial-json-patch ci --include=dev --offline --ignore-scripts --no-audit --no-fund
  npm --prefix packages/partial-json-patch run typecheck
  npm --prefix packages/partial-json-patch test
  "$CLONE_DIR/scripts/check_hygiene.sh"
  if [[ -n "$(git status --porcelain)" ]]; then
    echo "Clean-clone working tree is dirty after build/test:" >&2
    git status --porcelain >&2
    exit 1
  fi
)

echo "VERIFY_OK: offline build, lint, tests, CLI round-trip, hygiene, and clean-clone passed for $EXPECTED_HEAD."
