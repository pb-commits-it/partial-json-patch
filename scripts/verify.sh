#!/usr/bin/env bash
# Portable 100% offline build, lint, MSRV (+1.85.0), unit/property/oracle/fuzz test,
# CLI round-trip, smoke benchmark, and `--no-hardlinks` clean-clone verification script.
set -euo pipefail

if command -v cargo >/dev/null 2>&1; then
  :
elif [[ -d "${HOME}/.cargo/bin" ]]; then
  export PATH="${HOME}/.cargo/bin:${PATH}"
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

MSRV_TARGET_DIR=""
ROUNDTRIP_TMP=""
CLEAN_BASE=""
CLONE_DIR=""
CREATED_BASE=0

cleanup_all() {
  if [[ -n "$MSRV_TARGET_DIR" ]]; then
    rm -rf "$MSRV_TARGET_DIR"
  fi
  if [[ -n "$ROUNDTRIP_TMP" ]]; then
    rm -rf "$ROUNDTRIP_TMP"
  fi
  if [[ -n "$CLONE_DIR" ]]; then
    rm -rf "$CLONE_DIR"
  fi
  if [[ "$CREATED_BASE" == "1" && -n "$CLEAN_BASE" ]]; then
    rm -rf "$CLEAN_BASE"
  fi
}
trap cleanup_all EXIT

echo "[verify 1/7] Rust stable format, warning-denied check, and strict clippy..."
cargo fmt --all -- --check
RUSTFLAGS="-D warnings" cargo check --workspace --all-targets --offline --locked
cargo clippy --workspace --all-targets --offline --locked -- -D warnings

echo "[verify 2/7] Rust offline MSRV (+1.85.0) check, clippy, and tests..."
if command -v rustup >/dev/null 2>&1; then
  toolchains_out="$(rustup toolchain list)"
else
  toolchains_out=""
fi
if [[ "$toolchains_out" == *"1.85.0"* ]]; then
  MSRV_TARGET_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pjp-msrv-target.XXXXXX")"
  CARGO_TARGET_DIR="$MSRV_TARGET_DIR" RUSTFLAGS="-D warnings" cargo +1.85.0 check --workspace --all-targets --offline --locked
  CARGO_TARGET_DIR="$MSRV_TARGET_DIR" cargo +1.85.0 clippy --workspace --all-targets --offline --locked -- -D warnings
  CARGO_TARGET_DIR="$MSRV_TARGET_DIR" cargo +1.85.0 test --workspace --offline --locked
  rm -rf "$MSRV_TARGET_DIR"
  MSRV_TARGET_DIR=""
elif [[ "${PJP_REQUIRE_MSRV:-0}" == "1" ]]; then
  echo "VERIFY_FAIL: PJP_REQUIRE_MSRV=1 set, but offline 1.85.0 toolchain is not installed." >&2
  exit 1
else
  echo "  (1.85.0 toolchain not installed locally; set PJP_REQUIRE_MSRV=1 to fail closed)"
fi

echo "[verify 3/7] Rust stable workspace tests & smoke benchmark..."
cargo test --workspace --offline --locked
cargo run --release --offline --locked -p pjp-cli -- bench --suite smoke >/dev/null

echo "[verify 4/7] TypeScript offline hydration, strict tsc --noEmit, tests & smoke benchmark..."
NODE_ENV=development npm --prefix packages/partial-json-patch ci --include=dev --offline --ignore-scripts --no-audit --no-fund
npm --prefix packages/partial-json-patch run typecheck
npm --prefix packages/partial-json-patch test
npm --prefix packages/partial-json-patch run bench:smoke >/dev/null

echo "[verify 5/7] CLI stream/replay, diff/apply (RFC 6902 & 7396), and validate --schema --jsonl round-trips..."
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

ROUNDTRIP_TMP="$(mktemp -d "${TMPDIR:-/tmp}/pjp-cli-rt.XXXXXX")"
printf '{"a":1,"arr":[1,2],"rm":true}\n' > "$ROUNDTRIP_TMP/from.json"
printf '{"a":2,"add":"ok","arr":[1,9,2]}\n' > "$ROUNDTRIP_TMP/to.json"
printf '{"type":"object","properties":{"n":{"type":"integer","minimum":1}},"required":["n"],"additionalProperties":false}\n' > "$ROUNDTRIP_TMP/schema.json"

"$PJP_BIN" diff "$ROUNDTRIP_TMP/from.json" "$ROUNDTRIP_TMP/to.json" > "$ROUNDTRIP_TMP/patch.json"
APPLIED_6902="$("$PJP_BIN" apply --patch "$ROUNDTRIP_TMP/patch.json" "$ROUNDTRIP_TMP/from.json")"
if [[ "$APPLIED_6902" != '{"a":2,"add":"ok","arr":[1,9,2]}' ]]; then
  echo "CLI RFC 6902 diff|apply mismatch: got $APPLIED_6902" >&2
  exit 1
fi

BIDIR_OUT="$("$PJP_BIN" diff --inverse --emit-test-guards "$ROUNDTRIP_TMP/from.json" "$ROUNDTRIP_TMP/to.json")"
if [[ "$BIDIR_OUT" != *'"forward":['* || "$BIDIR_OUT" != *'"inverse":['* ]]; then
  echo "CLI diff --inverse output malformed: $BIDIR_OUT" >&2
  exit 1
fi

"$PJP_BIN" diff --merge-patch "$ROUNDTRIP_TMP/from.json" "$ROUNDTRIP_TMP/to.json" > "$ROUNDTRIP_TMP/mp.json"
APPLIED_7396="$("$PJP_BIN" apply --merge-patch --patch "$ROUNDTRIP_TMP/mp.json" "$ROUNDTRIP_TMP/from.json")"
if [[ "$APPLIED_7396" != '{"a":2,"add":"ok","arr":[1,9,2]}' ]]; then
  echo "CLI RFC 7396 diff|apply mismatch: got $APPLIED_7396" >&2
  exit 1
fi

VAL_OUT="$(printf '{"n":1}\n{"n":42}\n' | "$PJP_BIN" validate --schema "$ROUNDTRIP_TMP/schema.json" --jsonl -)"
if [[ "$VAL_OUT" != *'"line_index":0,"status":"ok"'* || "$VAL_OUT" != *'"line_index":1,"status":"ok"'* ]]; then
  echo "CLI validate --schema --jsonl mismatch: got $VAL_OUT" >&2
  exit 1
fi
rm -rf "$ROUNDTRIP_TMP"
ROUNDTRIP_TMP=""

echo "[verify 6/7] Portable strict hygiene check..."
PJP_STRICT_TREE=1 "$REPO_ROOT/scripts/check_hygiene.sh"

if [[ "${PJP_SKIP_CLEAN_CLONE:-0}" == "1" ]]; then
  echo "[verify 7/7] Clean-clone step skipped (PJP_SKIP_CLEAN_CLONE=1)."
  echo "VERIFY_OK: offline build, MSRV, lint, tests, CLI round-trips, and strict hygiene passed."
  exit 0
fi

if [[ ! -e "$REPO_ROOT/.git" && ! -L "$REPO_ROOT/.git" ]]; then
  echo "[verify 7/7] Clean-clone step skipped (not a git checkout)."
  echo "VERIFY_OK: offline build, MSRV, lint, tests, CLI round-trips, and strict hygiene passed."
  exit 0
fi

in_work_tree="$(git -C "$REPO_ROOT" rev-parse --is-inside-work-tree 2>/dev/null || true)"
if [[ "$in_work_tree" != "true" ]]; then
  echo "error: .git is present in $REPO_ROOT, but git is unusable (check GIT_DIR or safe.directory)." >&2
  exit 1
fi

echo "[verify 7/7] Offline git clone --no-hardlinks verification..."
CLEAN_BASE="${PJP_CLEAN_CLONE_BASE:-}"
if [[ -z "$CLEAN_BASE" ]]; then
  CLEAN_BASE="$(mktemp -d "${TMPDIR:-/tmp}/pjp-clean-clone.XXXXXX")"
  CREATED_BASE=1
else
  mkdir -p "$CLEAN_BASE"
fi
CLONE_DIR="$CLEAN_BASE/clone-$$"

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
  PJP_STRICT_TREE=1 "$CLONE_DIR/scripts/check_hygiene.sh"
  status_out="$(git status --porcelain)"
  if [[ -n "$status_out" ]]; then
    echo "Clean-clone working tree is dirty after build/test:" >&2
    printf '%s\n' "$status_out" >&2
    exit 1
  fi
)

echo "VERIFY_OK: offline build, MSRV, lint, tests, CLI round-trips, strict hygiene, and clean-clone passed for $EXPECTED_HEAD."
