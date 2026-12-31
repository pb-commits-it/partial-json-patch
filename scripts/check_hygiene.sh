#!/usr/bin/env bash
# Portable offline repository hygiene check:
# - Zero external runtime dependencies in Rust crates (allowing local workspace crate link
#   `partial-json-patch` in `pjp-cli` and `[dev-dependencies]` for tests)
# - Zero runtime dependencies in `packages/partial-json-patch/package.json`
# - Committed lockfiles (`Cargo.lock` and `packages/partial-json-patch/package-lock.json`)
# - Cross-manifest semver parity across Rust & TypeScript manifests and lockfiles
# - `#![forbid(unsafe_code)]`, zero `unsafe` blocks, and zero MSRV lint suppression
# - Zero secret tokens, private keys, local home paths, or attribution trailers
# - Zero `.github/` workflows, consistent MIT `LICENSE`, and optional `PJP_STRICT_TREE=1`
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

python3 -I -B - <<'PY'
import json
import os
import pathlib
import re
import subprocess
import sys
import tomllib

root = pathlib.Path.cwd()
failures: list[str] = []

# 1. Committed lockfiles
for lock_rel in ("Cargo.lock", "packages/partial-json-patch/package-lock.json"):
    if not (root / lock_rel).is_file():
        failures.append(f"missing committed lockfile: {lock_rel}")

# 2. Rust Cargo.toml zero external runtime dependencies
def parse_toml_sections(path: pathlib.Path) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    cur = ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            cur = line[1:-1].strip()
            sections.setdefault(cur, [])
        else:
            sections.setdefault(cur, []).append(line)
    return sections

lib_secs = parse_toml_sections(root / "crates/partial-json-patch/Cargo.toml")
for sec_name, lines in lib_secs.items():
    if sec_name == "dependencies" or sec_name.startswith("dependencies."):
        if lines:
            failures.append(
                f"crates/partial-json-patch/Cargo.toml has runtime deps in [{sec_name}]: {lines}"
            )

cli_secs = parse_toml_sections(root / "crates/pjp-cli/Cargo.toml")
for sec_name, lines in cli_secs.items():
    if sec_name == "dependencies":
        for entry in lines:
            if not re.match(
                r'^partial-json-patch\s*=\s*\{\s*path\s*=\s*"\.\./partial-json-patch"\s*\}$',
                entry,
            ):
                failures.append(f"crates/pjp-cli/Cargo.toml unexpected runtime dep: {entry}")
    elif sec_name.startswith("dependencies."):
        failures.append(f"crates/pjp-cli/Cargo.toml unexpected section [{sec_name}]")

# 3. TypeScript package.json zero runtime dependencies
pkg_json = json.loads(
    (root / "packages/partial-json-patch/package.json").read_text(encoding="utf-8")
)
runtime_deps = pkg_json.get("dependencies", {})
if runtime_deps:
    failures.append(
        f"packages/partial-json-patch/package.json has non-empty dependencies: {runtime_deps}"
    )
peer_deps = pkg_json.get("peerDependencies", {})
opt_deps = pkg_json.get("optionalDependencies", {})
if peer_deps or opt_deps:
    failures.append(
        "packages/partial-json-patch/package.json must not declare peer/optional runtime dependencies"
    )

# 4. Cross-manifest version parity across all 6 Rust + TypeScript manifest/lockfile fields
semver_rx = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
versions: dict[str, str] = {}
try:
    ws_toml = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    versions["Cargo.toml:[workspace.package].version"] = str(
        ws_toml.get("workspace", {}).get("package", {}).get("version", "")
    )
    cargo_lock = tomllib.loads((root / "Cargo.lock").read_text(encoding="utf-8"))
    local_pkgs = {
        pkg["name"]: str(pkg.get("version", ""))
        for pkg in cargo_lock.get("package", [])
        if "source" not in pkg
    }
    versions["Cargo.lock:partial-json-patch"] = local_pkgs.get("partial-json-patch", "")
    versions["Cargo.lock:pjp-cli"] = local_pkgs.get("pjp-cli", "")
    versions["package.json:version"] = str(pkg_json.get("version", ""))
    npm_lock = json.loads(
        (root / "packages/partial-json-patch/package-lock.json").read_text(encoding="utf-8")
    )
    versions["package-lock.json:version"] = str(npm_lock.get("version", ""))
    versions["package-lock.json:packages[''].version"] = str(
        npm_lock.get("packages", {}).get("", {}).get("version", "")
    )
    for label, val in versions.items():
        if not semver_rx.match(val):
            failures.append(f"version_parity: invalid semver for {label}: {val!r}")
    unique_versions = set(versions.values())
    if len(unique_versions) != 1:
        failures.append(f"version_parity: mismatched versions across manifests: {versions}")
except Exception as exc:
    failures.append(f"version_parity: failed to parse manifest versions: {exc}")

# 5. `#![forbid(unsafe_code)]`, zero `unsafe` blocks, and zero MSRV lint suppressions
for entry_rel in ("crates/partial-json-patch/src/lib.rs", "crates/pjp-cli/src/main.rs"):
    txt = (root / entry_rel).read_text(encoding="utf-8")
    if "#![forbid(unsafe_code)]" not in txt:
        failures.append(f"missing #![forbid(unsafe_code)] in {entry_rel}")

msrv_allow_rx = re.compile(r"\ballow\s*\(" + r"\s*clippy::incompatible_msrv\s*\)")
for rs_path in (root / "crates").rglob("*.rs"):
    txt = rs_path.read_text(encoding="utf-8")
    if (
        re.search(r"\bunsafe\s*\{", txt)
        or re.search(r"\bunsafe\s+fn\b", txt)
        or re.search(r"\bunsafe\s+impl\b", txt)
    ):
        failures.append(f"unsafe keyword construct found in {rs_path.relative_to(root)}")
    if msrv_allow_rx.search(txt):
        failures.append(
            f"forbidden incompatible_msrv lint suppression in {rs_path.relative_to(root)}"
        )

# 6. Tracked files discovery (git checkout vs non-git archive export)
git_marker = root / ".git"
has_git_marker = git_marker.exists() or git_marker.is_symlink()
if has_git_marker:
    git_probe = subprocess.run(
        ["git", "rev-parse", "--is-inside-work-tree"],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
    )
    if git_probe.returncode != 0 or git_probe.stdout.strip() != "true":
        detail = (
            (git_probe.stderr or git_probe.stdout).strip()
            or "git rev-parse --is-inside-work-tree failed"
        )
        print(
            f"HYGIENE_FAIL: git_checkout_unusable: .git is present but git is unusable ({detail})",
            file=sys.stderr,
        )
        sys.exit(1)
    is_git_repo = True
    ls_res = subprocess.run(
        ["git", "ls-files"], cwd=root, check=False, capture_output=True, text=True
    )
    if ls_res.returncode != 0:
        print(f"HYGIENE_FAIL: git ls-files failed: {ls_res.stderr.strip()}", file=sys.stderr)
        sys.exit(1)
    tracked = [line for line in ls_res.stdout.splitlines() if line]
else:
    is_git_repo = False
    root_resolved = root.resolve()
    prune_abs: set[pathlib.Path] = set()
    target_env = os.environ.get("CARGO_TARGET_DIR", "")
    if target_env:
        target_abs = (root / target_env).resolve()
        if target_abs != root_resolved and root_resolved in target_abs.parents:
            prune_abs.add(target_abs)
    tracked = []
    for dirpath, dirnames, filenames in os.walk(root):
        dir_path = pathlib.Path(dirpath)
        rel_dir = dir_path.relative_to(root)
        rel_parts = rel_dir.parts
        pruned = []
        for d in sorted(dirnames):
            if d in (".git", "node_modules"):
                continue
            if not rel_parts and d == "target":
                continue
            if len(rel_parts) == 2 and rel_parts[0] == "packages" and d == "dist":
                continue
            if prune_abs and (dir_path / d).resolve() in prune_abs:
                continue
            pruned.append(d)
        dirnames[:] = pruned
        for fn in sorted(filenames):
            tracked.append((rel_dir / fn).as_posix() if rel_parts else fn)

# 7. Optional strict tracked-tree allowlist (`PJP_STRICT_TREE=1`)
strict_allowlist = {
    ".gitignore",
    "Cargo.lock",
    "Cargo.toml",
    "LICENSE",
    "README.md",
    "assets",
    "benchmarks",
    "crates",
    "fixtures",
    "packages",
    "scripts",
}
if os.environ.get("PJP_STRICT_TREE", "0") == "1":
    top_entries = {rel.split("/", 1)[0] for rel in tracked if rel}
    unexpected = sorted(top_entries - strict_allowlist)
    if unexpected:
        failures.append(f"strict_tree: unexpected top-level tracked entries: {unexpected}")

# 8. Secret, local-path, and attribution-trailer scan (non-self-matching)
patterns = [
    ("private_key", re.compile("BEGIN " + r"(?:OPENSSH|RSA|EC|DSA|PGP|PRIVATE) .*KEY")),
    ("ssh_pubkey", re.compile(r"\bssh-(?:ed25519|rsa)\s+" + r"AAAA[0-9A-Za-z+/=]{20,}")),
    (
        "token_prefix",
        re.compile(
            r"\b(?:"
            + "ghp_"
            + r"[A-Za-z0-9]{20,}|"
            + "github_pat_"
            + r"[A-Za-z0-9_]{20,}|"
            + "sk-"
            + r"[A-Za-z0-9]{20,})\b"
        ),
    ),
    (
        "local_home_path",
        re.compile(
            r"(?:/Users/(?!example\b|alice\b|runner\b)[A-Za-z0-9._-]+|"
            r"/home/(?!runner\b|user\b)[A-Za-z0-9._-]+)"
        ),
    ),
    (
        "attribution_trailer",
        re.compile(r"(?im)^\s*(?:co-authored-by\s*:|" + r"generated\s+(?:with|by)\b)"),
    ),
]

for rel in tracked:
    p = root / rel
    if not p.is_file():
        continue
    text = p.read_text(encoding="utf-8", errors="ignore")
    for label, rx in patterns:
        if rx.search(text):
            failures.append(f"{rel}: matched {label}")

if is_git_repo:
    head_probe = subprocess.run(
        ["git", "rev-parse", "--verify", "HEAD"],
        cwd=root,
        check=False,
        capture_output=True,
    )
    if head_probe.returncode == 0:
        log_res = subprocess.run(
            ["git", "log", "--format=%B"],
            cwd=root,
            check=False,
            capture_output=True,
            text=True,
        )
        if log_res.returncode != 0:
            failures.append(f"git log failed: {log_res.stderr.strip()}")
        else:
            for label, rx in patterns:
                if rx.search(log_res.stdout):
                    failures.append(f"git commit log matched {label}")

# 9. No `.github/` workflows and consistent MIT `LICENSE`
github_path = root / ".github"
if (
    github_path.exists()
    or github_path.is_symlink()
    or any(rel == ".github" or rel.startswith(".github/") for rel in tracked)
):
    failures.append("no_github_workflows: unexpected .github/ directory or tracked path")

license_path = root / "LICENSE"
if not license_path.is_file():
    failures.append("license_consistency: missing root LICENSE file")
else:
    license_text = license_path.read_text(encoding="utf-8", errors="ignore")
    if "MIT License" not in license_text:
        failures.append("license_consistency: root LICENSE does not contain 'MIT License'")

workspace_secs = parse_toml_sections(root / "Cargo.toml")
ws_pkg_lines = workspace_secs.get("workspace.package", [])
if not any(re.match(r'^license\s*=\s*"MIT"$', line) for line in ws_pkg_lines):
    failures.append('license_consistency: Cargo.toml [workspace.package] must declare license = "MIT"')

for crate_toml in ("crates/partial-json-patch/Cargo.toml", "crates/pjp-cli/Cargo.toml"):
    crate_pkg_lines = parse_toml_sections(root / crate_toml).get("package", [])
    if not any(
        re.match(r'^(?:license\.workspace\s*=\s*true|license\s*=\s*"MIT")$', line)
        for line in crate_pkg_lines
    ):
        failures.append(f"license_consistency: {crate_toml} must inherit or declare MIT license")

if pkg_json.get("license") != "MIT":
    failures.append('license_consistency: packages/partial-json-patch/package.json must declare "license": "MIT"')

if failures:
    for f in failures:
        print(f"HYGIENE_FAIL: {f}", file=sys.stderr)
    sys.exit(1)

print(
    f"HYGIENE_OK: checked {len(tracked)} files, lockfiles, zero-runtime-deps, version-parity, unsafe-forbid, MSRV-lint, and license."
)
PY
