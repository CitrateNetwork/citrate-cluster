#!/usr/bin/env python3
r"""Guard RUSTSEC-2026-0620 (curve25519-dalek < 5.1.0).

Since snow 0.10.2 the lockfile has no curve25519-dalek below 5.1.0, so the
advisory is no longer ignored and CI runs `--no-vulnerable`, which fails on
any pre-5.1.0 row. The acceptance mode below (no flag) is kept for the record:
it checked that the former 4.1.3 row could not compile the AVX-512 backend.

Original acceptance-mode description:

The advisory is a scalar multiplication bug in curve25519-dalek's AVX-512
(IFMA) backend, fixed in 5.1.0. The audit step ignores it, and this check
fails CI when the reason for that ignore stops being true:

1. lockfile: a curve25519-dalek row below 5.1.0 that is not on the 4.x line
   (5.0.x selects the AVX-512 backend from target features, not only from a
   nightly compiler: bump it to 5.1.0, never accept it); or no 4.x row at all
   (the acceptance is stale: delete the ignore, and this check with it);
2. toolchain: a workflow `toolchain:` or `RUSTUP_TOOLCHAIN`, the release
   config's toolchain.rust, a rust-toolchain.toml channel or a legacy
   rust-toolchain file's first line that is not an exact stable 1.N.M (rustup
   prefers the legacy file when both exist), or a build file that names a
   nightly or beta toolchain (`+nightly`, `toolchain: nightly`,
   `channel = "nightly..."`, `RUSTUP_TOOLCHAIN=nightly`, `rustup default |
   override set | run | toolchain install nightly`);
3. flags: a build file that sets `curve25519_dalek_backend` to simd, avx512
   or unstable_avx512, names `avx512ifma` or `avx512vl`, sets
   `target-cpu=native`, sets RUSTC_BOOTSTRAP, forces `--cfg nightly`, or
   takes RUSTFLAGS, RUSTC_BOOTSTRAP or RUSTUP_TOOLCHAIN from a `${{ }}`
   expression the guard cannot read. Matching runs on the whole file after
   decoding \x1f / \037 / \u001f / \^_ / \t / \n escapes and escaped quotes,
   so a flag split over lines (a TOML array, a YAML list, a heredoc) or over
   an encoded separator (CARGO_ENCODED_RUSTFLAGS) still matches. Build
   files: everything under .github/ (workflows and actions), scripts/,
   deploy/ and release/*.json, and anywhere: Dockerfile*, Makefile*, *.mk,
   justfile, *.sh, *.bash, *.ps1, .env*, *.env, .envrc, Cargo.toml, build.rs,
   package.json, .cargo/config*, rust-toolchain*. Tests, fixtures, this script and the probe
   are not scanned. A scanned file that is not UTF-8 fails;
4. fail closed: `git ls-files` fails, or its list is blind (Cargo.lock or
   .github/workflows/ci.yml not in it);
5. today is after EXPIRES (decide again; do not renew by reflex).

Verified 2026-11-29 against the curve25519-dalek 4.1.3 source (crates.io
registry copy, checksum 97fb8b7c...) and by building it on stable (the same evidence as citrate-core#1045):

- With libp2p 0.57 every native build compiles curve25519-dalek 5.1.0
  (libp2p-identity 0.3 / ed25519-dalek 3, libp2p-noise 0.47 / x25519-dalek
  3). Cargo.lock still holds a 4.1.3 row: snow 0.10's default resolver,
  which libp2p-noise 0.47 enables for cfg(target_arch = "wasm32") only, and
  this repo builds no wasm32 target (`cargo tree -i curve25519-dalek@4.1.3
  --target x86_64-unknown-linux-gnu --all-features` is empty). The backend
  is chosen per build of the crate, not per user.
- In 4.1.3 every AVX-512 code path is behind cfg(nightly): the
  backend::vector::ifma module, and each spec_avx512ifma_avx512vl dispatch
  in src/backend/mod.rs and src/backend/vector/scalar_mul/*.rs. build.rs
  sets cfg(nightly) only when rustc reports the nightly channel. On x86_64
  the default backend is "simd", which without cfg(nightly) is AVX2 only.
- Built on stable 1.98.1 (2026-11-29, citrate-core-linux-build, citrate-core#1045): the default
  build has no cfg(nightly); RUSTFLAGS="--cfg nightly" alone fails with
  E0554 (the crate's #![feature] lines are refused on stable); the same
  flags with RUSTC_BOOTSTRAP=1 build, with the AVX-512 code compiled in.
  So a stable toolchain is not enough on its own: the guard also refuses
  RUSTC_BOOTSTRAP and a forced nightly cfg.
- No upgrade removes the row: snow 0.10.0 (latest) still depends on
  curve25519-dalek ^4.1.3. It leaves the lock when snow's default resolver
  moves to the 5.x line (tracking issue: see .cargo/audit.toml, #23).

Deliberate obfuscation (a name split across string concatenation, a value
built in shell variables) is out of scope for this text check. The second
layer, scripts/probe-dalek-backend.py, builds the crate with the job's real
toolchain, config and environment and fails if the IFMA backend is in it.

Usage: check-dalek-avx512.py [--lock Cargo.lock] [--root .] [--self-test]
"""
import argparse
import json
import re
import subprocess
import sys
import tomllib
from datetime import date, timedelta
from pathlib import Path

ADVISORY = "RUSTSEC-2026-0620"
EXPIRES = date(2027, 2, 28)
FIXED = (5, 1, 0, 1)  # 5.1.0 itself; 5.1.0-rc.N is below it
ALLOWED_LINE = 4

SELF = "scripts/check-dalek-avx512.py"
PROBE = "scripts/probe-dalek-backend.py"  # forces the backend on in its self-test, by design

SEP = r"""[\s"',\[\]\\=-]*"""
REFUSED = [
    ("RUSTC_BOOTSTRAP", re.compile(r"RUSTC_BOOTSTRAP")),
    ("cfg(nightly) from a build script", re.compile(r"rustc-cfg" + SEP + r"nightly\b")),
    ("a rustc override (RUSTC, a rustc wrapper, [build] rustc)", re.compile(
        r"(?:^|[^\w])(?:RUSTC|RUSTC_WRAPPER|RUSTC_WORKSPACE_WRAPPER|CARGO_BUILD_RUSTC|CARGO_BUILD_RUSTC_WRAPPER"
        r"|CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER)\s*[:=]|^\s*rustc(?:-wrapper|-workspace-wrapper)?\s*=", re.MULTILINE)),
    ("--cfg nightly", re.compile(r"--cfg" + SEP + r"nightly\b")),
    ("curve25519_dalek_backend = simd/avx512", re.compile(
        r"curve25519_dalek_backend" + SEP + r"(?:simd|avx512|unstable_avx512)\b")),
    ("an AVX-512 target feature", re.compile(r"avx512(?:ifma|vl)", re.IGNORECASE)),
    ("target-cpu=native", re.compile(r"target-cpu" + SEP + r"native\b")),
    ("a nightly or beta toolchain", re.compile(
        r"""\+(?:[0-9.]+-)?(?:nightly|beta)\b|rust-toolchain@(?:nightly|beta)|toolchain:\s*["']?(?:nightly|beta)"""
        r"""|RUSTUP_TOOLCHAIN\s*[:=]\s*["']?(?:nightly|beta)|channel\s*=\s*["'](?:nightly|beta)"""
        # Options may come first (`--profile minimal`); a trailing comment never counts.
        r"""|rustup\s+(?:default|override\s+set|run|toolchain\s+install|install)\b[^\n#]*?["']?\b(?:nightly|beta)\b""")),
    ("a build variable from an expression the guard cannot read", re.compile(
        r"""(?:RUSTFLAGS|RUSTC_BOOTSTRAP|RUSTUP_TOOLCHAIN)\w*\s*[:=][^\n]*\$\{\{""")),
]
ESCAPES = re.compile(r"\\(?:x1[fF]|037|u001[fF]|\^_|t|n)")
NUMBERED = re.compile(r"^1\.\d+\.\d+$")
WORKFLOW_TOOLCHAIN = re.compile(r"""^\s*(?:toolchain|RUSTUP_TOOLCHAIN)\s*:\s*["']?([^"'\s#]+)""")
TOOLCHAIN_CHANNEL = re.compile(r"""^\s*channel\s*=\s*["']([^"']+)["']""")
MUST_SEE = ('Cargo.lock', '.github/workflows/ci.yml')


def vtuple(v: str) -> tuple[int, ...]:
    """(major, minor, patch, release): a pre-release (5.1.0-rc.1) sorts before its release."""
    core = v.split("+")[0]
    nums = tuple(int(p) for p in core.split("-")[0].split(".")[:3])
    return nums + ((0,) if "-" in core else (1,))


def check_lock(lock: dict, today: date) -> list[str]:
    """Return the Cargo.lock failures (empty list = pass)."""
    pkgs = lock.get("package", [])
    versions = [p["version"] for p in pkgs if p.get("name") == "curve25519-dalek"]
    old = {v for v in versions if vtuple(v) < FIXED}
    errors = []
    if today > EXPIRES:
        errors.append(f"the {ADVISORY} ignore expired on {EXPIRES}: decide again")
    if not old:
        errors.append(
            f"no curve25519-dalek below 5.1.0 in Cargo.lock: "
            f"the {ADVISORY} ignore is stale, remove it and this check"
        )
        return errors
    for v in sorted(old):
        if vtuple(v)[0] != ALLOWED_LINE:
            errors.append(
                f"curve25519-dalek {v}: only the {ALLOWED_LINE}.x line is covered by the {ADVISORY} "
                f"ignore; move it to 5.1.0 or later"
            )
    return errors


def check_no_vulnerable(lock: dict) -> list[str]:
    """--no-vulnerable: fail on any curve25519-dalek row below 5.1.0 (no audit ignore is kept)."""
    return [
        f"curve25519-dalek {p['version']} is below 5.1.0 ({ADVISORY})"
        for p in lock.get("package", [])
        if p.get("name") == "curve25519-dalek" and vtuple(p["version"]) < FIXED
    ]


def scanned(path: str) -> bool:
    """The build configuration this check reads: never tests, fixtures or this script."""
    p = Path(path)
    name = p.name
    if path in (SELF, PROBE) or re.search(r"\.test\.[cm]?[jt]sx?$|_tests?\.(py|rs)$", name) or "fixtures" in p.parts:
        return False
    if path.startswith((".github/", "scripts/", "deploy/")):
        return True
    if path.startswith("release/") and name.endswith(".json"):
        return True
    if name in ("Cargo.toml", "package.json", "build.rs", "justfile", "Justfile", ".envrc", "rust-toolchain", "rust-toolchain.toml"):
        return True
    if name.startswith(("Dockerfile", "Makefile", ".env")) or name.endswith((".sh", ".bash", ".ps1", ".mk", ".env")):
        return True
    return p.parent.name == ".cargo" and name in ("config", "config.toml")


def normalized(text: str) -> str:
    """Escaped separators and newlines become spaces, escaped quotes plain quotes; lengths change."""
    return re.sub(r"\\([\"'])", r"\1", ESCAPES.sub(" ", text))


def uncommented(text: str) -> str:
    """The text without `#` comments (TOML, YAML, shell), so a comment between two tokens of a
    split setting does not hide it. Only for the whole-file pass; each line is also read as is."""
    return re.sub(r"(?m)(^|[ \t])#[^\n]*", r"\1", text)


def check_text(path: str, text: str) -> list[str]:
    """The refused build settings and unnumbered toolchains in one file."""
    errors = []
    # Each line, and the whole file normalized (a setting split over lines or escapes).
    seen = set()
    for n, line in enumerate(text.splitlines(), 1):
        for what, rx in REFUSED:
            if rx.search(normalized(line)):
                seen.add(what)
                errors.append(f"{path}:{n}: {what} can compile the curve25519-dalek 4.x AVX-512 backend ({ADVISORY})")
    flat = normalized(uncommented(text))
    for what, rx in REFUSED:
        if what not in seen and rx.search(flat):
            errors.append(f"{path}: {what} (across lines or escapes) can compile the curve25519-dalek 4.x AVX-512 backend ({ADVISORY})")
    if Path(path).name == "build.rs" and re.search(r"(?<![\w])nightly(?![\w])", text):
        # A build script can emit any cfg from a formatted string; none here has a reason to
        # name nightly, so the bare word is refused in build scripts.
        errors.append(f"{path}: a build script names nightly (it could emit cfg(nightly)) ({ADVISORY})")
    for n, line in enumerate(text.splitlines(), 1):
        if path.startswith(".github/"):
            m = WORKFLOW_TOOLCHAIN.match(line)
            if m and not NUMBERED.match(m.group(1)):
                errors.append(f"{path}:{n}: Rust toolchain '{m.group(1)}' is not an exact stable 1.N.M ({ADVISORY})")
        if Path(path).name == "rust-toolchain.toml":
            m = TOOLCHAIN_CHANNEL.match(line)
            if m and not NUMBERED.match(m.group(1)):
                errors.append(f"{path}:{n}: channel '{m.group(1)}' is not an exact stable 1.N.M ({ADVISORY})")
    if Path(path).name == "rust-toolchain":
        # The legacy file: a bare toolchain name, or TOML. rustup prefers it over rust-toolchain.toml.
        first = next((l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")), "")
        m = TOOLCHAIN_CHANNEL.match(first)
        value = m.group(1) if m else first
        if first.startswith("[toolchain]"):
            m = next((TOOLCHAIN_CHANNEL.match(l) for l in text.splitlines() if TOOLCHAIN_CHANNEL.match(l)), None)
            value = m.group(1) if m else ""
        if not NUMBERED.match(value):
            errors.append(f"{path}: legacy rust-toolchain names '{value}', not an exact stable 1.N.M ({ADVISORY})")
    if path == "release/components.json":
        try:
            rust = json.loads(text).get("toolchain", {}).get("rust", "")
        except (ValueError, AttributeError):
            rust = ""
        if not NUMBERED.match(str(rust)):
            errors.append(f"{path}: toolchain.rust '{rust}' is not an exact stable 1.N.M ({ADVISORY})")
    return errors


def tracked(root: Path) -> list[str] | None:
    """The tracked files, or None when git cannot list them (the check then fails closed)."""
    r = subprocess.run(["git", "-c", f"safe.directory={root.resolve()}", "ls-files", "-z"], cwd=root, capture_output=True)
    if r.returncode != 0:
        return None
    return [f for f in r.stdout.decode().split("\0") if f]


def check_tree(root: Path, files: list[str] | None) -> list[str]:
    if files is None:
        return [f"git ls-files failed in {root}: the build files cannot be checked ({ADVISORY})"]
    missing = [f for f in MUST_SEE if f not in files]
    if missing:
        return [f"git ls-files in {root} does not list {', '.join(missing)}: the list is blind ({ADVISORY})"]
    errors = []
    for path in sorted(f for f in files if scanned(f)):
        try:
            text = (root / path).read_bytes().decode("utf-8")
        except FileNotFoundError:
            continue  # deleted in the work tree; git still lists it until the change is staged
        except UnicodeDecodeError:
            errors.append(f"{path}: not UTF-8, so it cannot be checked ({ADVISORY})")
            continue
        errors += check_text(path, text)
    return errors


def _lock(*pkgs: tuple[str, str, list[str]]) -> dict:
    return {"package": [{"name": n, "version": v, "dependencies": d} for n, v, d in pkgs]}


def self_test() -> None:
    # Dates derive from EXPIRES, so renewing the window can never leave the
    # expiry case testing a day that is no longer past it.
    ok_day = EXPIRES - timedelta(days=30)
    base = [("curve25519-dalek", "4.1.3", []), ("ed25519-dalek", "2.2.0", ["curve25519-dalek"])]
    lock_cases = [
        ("4.x accepted", _lock(*base), ok_day, 0),
        ("last day of the window", _lock(*base), EXPIRES, 0),
        ("expired", _lock(*base), EXPIRES + timedelta(days=1), 1),
        ("5.0.0 is never accepted",
         _lock(("curve25519-dalek", "5.0.0", []), ("ed25519-dalek", "3.0.0", ["curve25519-dalek"])), ok_day, 1),
        ("4.x beside 5.0.0", _lock(*base, ("curve25519-dalek", "5.0.0", [])), ok_day, 1),
        ("4.x beside 5.1.0", _lock(*base, ("curve25519-dalek", "5.1.0", [])), ok_day, 0),
        ("stale: only 5.1.0",
         _lock(("curve25519-dalek", "5.1.0", []), ("ed25519-dalek", "3.0.0", ["curve25519-dalek"])), ok_day, 1),
        ("stale: none at all", _lock(("serde", "1.0.0", [])), ok_day, 1),
        ("5.1.0-rc.1 is below the fix", _lock(*base, ("curve25519-dalek", "5.1.0-rc.1", [])), ok_day, 1),
        ("only 5.1.0-rc.1 is not stale but not covered",
         _lock(("curve25519-dalek", "5.1.0-rc.1", []), ("ed25519-dalek", "3.0.0", ["curve25519-dalek"])), ok_day, 1),
    ]
    wf = ".github/workflows/x.yml"
    text_cases = [
        ("pinned toolchain", wf, '          toolchain: "1.99.1"\n', 0),
        ("crt-static flag", "release/components.json", '{"toolchain": {"rust": "1.96.0"}, "env": "-Ctarget-feature=+crt-static"}', 0),
        ("serial backend", ".cargo/config.toml", "[build]\nrustflags = ['--cfg', 'curve25519_dalek_backend=\"serial\"']\n", 0),
        ("pinned toolchain file", "rust-toolchain.toml", '[toolchain]\nchannel = "1.99.1"\n', 0),
        ("bootstrap override", wf, "        env:\n          RUSTC_BOOTSTRAP: 1\n", 1),
        ("cfg nightly", "scripts/build.sh", 'RUSTFLAGS="--cfg nightly" cargo build\n', 1),
        ("cfg=nightly", "scripts/build.sh", "RUSTFLAGS=--cfg=nightly cargo build\n", 1),
        ("cfg nightly in config", "src-tauri/.cargo/config.toml", '[build]\nrustflags = ["--cfg", "nightly"]\n', 1),
        ("backend simd", "scripts/build.sh", 'RUSTFLAGS=\'--cfg curve25519_dalek_backend="simd"\' cargo build\n', 1),
        ("backend simd in config", ".cargo/config.toml", "[build]\nrustflags = ['--cfg', 'curve25519_dalek_backend=\"simd\"']\n", 1),
        ("backend avx512", "Dockerfile", 'ENV RUSTFLAGS=--cfg=curve25519_dalek_backend=\\"avx512\\"\n', 1),
        ("backend unstable_avx512", "deploy/build.sh", "--cfg curve25519_dalek_backend=unstable_avx512\n", 1),
        ("avx512 features", wf, "  RUSTFLAGS: -Ctarget-feature=+avx512ifma,+avx512vl\n", 1),
        ("avx512vl alone", "build.rs", 'println!("cargo:rustc-env=X=+avx512vl");\n', 1),
        ("native cpu", "scripts/build.sh", "export RUSTFLAGS='-C target-cpu=native'\n", 1),
        ("cargo +nightly", "scripts/build.sh", "cargo +nightly build\n", 1),
        ("cargo +beta", "Dockerfile.node", "RUN cargo +beta build\n", 1),
        ("nightly toolchain action", wf, "      - uses: dtolnay/rust-toolchain@nightly\n", 1),
        ("nightly toolchain input", wf, "          toolchain: nightly\n", 2),
        ("RUSTUP_TOOLCHAIN nightly", wf, "      RUSTUP_TOOLCHAIN: nightly-2026-11-01\n", 2),
        ("floating stable", wf, "          toolchain: stable\n", 1),
        ("toolchain file nightly", "rust-toolchain.toml", '[toolchain]\nchannel = "nightly-2026-11-01"\n', 2),
        ("toolchain file stable", "rust-toolchain.toml", '[toolchain]\nchannel = "stable"\n', 1),
        ("unpinned release toolchain", "release/components.json", '{"toolchain": {"rust": "stable"}}', 1),
        # Review of #1045, one case per gap.
        ("a: encoded separator in YAML", wf, '      CARGO_ENCODED_RUSTFLAGS: "--cfg\\x1fnightly"\n', 1),
        ("a: octal separator in printf", "scripts/b.sh", "export CARGO_ENCODED_RUSTFLAGS=$(printf -- '--cfg\\037nightly')\n", 1),
        ("a: unicode separator in JSON", "package.json", '{"scripts": {"b": "CARGO_ENCODED_RUSTFLAGS=--cfg\\u001fnightly cargo build"}}', 1),
        ("b: TOML array over lines", ".cargo/config.toml", '[build]\nrustflags = [\n  "--cfg",\n  "nightly",\n]\n', 1),
        ("b: target table over lines", ".cargo/config.toml", "[target.'cfg(all())']\nrustflags = [\n  '--cfg',\n  'curve25519_dalek_backend=\"simd\"',\n]\n", 1),
        ("b: YAML list", wf, "        with:\n          flags:\n            - --cfg\n            - nightly\n", 1),
        ("b: heredoc writing a config", wf, "        run: |\n          cat > .cargo/config.toml <<EOF\n          [build]\n          rustflags = [\"--cfg\",\n            \"nightly\"]\n          EOF\n", 1),
        ("c: escaped quotes in a JSON string", "package.json", '{"scripts": {"b": "cargo build --config \\"build.rustflags=[\\\\\\"--cfg\\\\\\",\\\\\\"nightly\\\\\\"]\\""}}', 1),
        ("d: legacy rust-toolchain nightly", "rust-toolchain", "nightly-2026-11-01\n", 1),
        ("d: legacy rust-toolchain stable", "rust-toolchain", "stable\n", 1),
        ("d: legacy rust-toolchain pinned", "rust-toolchain", "1.99.1\n", 0),
        ("d: legacy rust-toolchain TOML nightly", "rust-toolchain", '[toolchain]\nchannel = "nightly"\n', 2),
        ("e: rustup default", "scripts/b.sh", "rustup default nightly\n", 1),
        ("e: rustup override", "Makefile", "\trustup override set nightly\n", 1),
        ("e: rustup run", "justfile", "build:\n    rustup run beta cargo build\n", 1),
        ("e: rustup toolchain install", ".github/actions/setup/action.yml", "      run: rustup toolchain install nightly\n", 1),
        ("f: composite action", ".github/actions/setup/action.yml", "    env:\n      RUSTC_BOOTSTRAP: 1\n", 1),
        ("f: env file", "deploy/.env", "RUSTFLAGS=--cfg nightly\n", 1),
        ("f: env file at the root", ".env", "RUSTC_BOOTSTRAP=1\n", 1),
        ("f: script outside scripts/", "src-tauri/scripts/b.sh", "cargo +nightly build\n", 1),
        ("nit: flags from an expression", wf, "      RUSTFLAGS: ${{ vars.RUSTFLAGS }}\n", 1),
        # Review round 2.
        ("TOML comment between the tokens", ".cargo/config.toml", '[build]\nrustflags = [\n  "--cfg", # needed for x\n  "nightly",\n]\n', 1),
        ("rustup install with options first", "scripts/b.sh", "rustup toolchain install --profile minimal nightly\n", 1),
        ("rustup default quoted", "scripts/b.sh", 'rustup default "nightly"\n', 1),
        ("rustup default pinned with a comment", "scripts/b.sh", "rustup default 1.99.1 # not nightly\n", 0),
        ("expression after literal flags", wf, '      RUSTFLAGS: "-D warnings ${{ vars.EXTRA }}"\n', 1),
        ("encoded flags from an expression", wf, "      CARGO_ENCODED_RUSTFLAGS: ${{ env.X }}\n", 1),
        # Signals shared with citrate-comms#73.
        ("RUSTC override", wf, "      RUSTC: /opt/rustc-nightly/bin/rustc\n", 1),
        ("rustc wrapper", "scripts/b.sh", "export RUSTC_WRAPPER=/usr/local/bin/w\n", 1),
        ("cargo build rustc", ".github/actions/a/action.yml", "    env:\n      CARGO_BUILD_RUSTC: x\n", 1),
        ("[build] rustc in config", ".cargo/config.toml", '[build]\nrustc = "/opt/x/rustc"\n', 1),
        ("[build] rustc-wrapper in config", ".cargo/config.toml", '[build]\nrustc-wrapper = "sccache"\n', 1),
        ("cargo +1.N.M-nightly", "scripts/b.sh", "cargo +1.99.0-nightly build\n", 1),
        ("build.rs emits cfg nightly", "crate/build.rs", 'fn main() { println!("cargo:rustc-cfg=nightly"); }\n', 2),
        ("build.rs names nightly", "crate/build.rs", 'fn main() { let c = "night"; println!("cargo:rustc-cfg={}ly", c); let _ = "nightly"; }\n', 1),
        ("build.rs without it", "crate/build.rs", 'fn main() { println!("cargo:rerun-if-changed=build.rs"); }\n', 0),
    ]
    scan_cases = [
        (".github/workflows/ci.yml", True), ("scripts/build-component.sh", True),
        ("scripts/build-component.test.mjs", False), (SELF, False), (PROBE, False), ("release/components.json", True),
        ("src-tauri/Cargo.toml", True), ("kit/.cargo/config.toml", True), ("rust-toolchain", True),
        ("src-tauri/build.rs", True), ("Dockerfile", True), ("deploy/x.sh", True),
        ("src-tauri/src/lib.rs", False), ("scripts/fixtures/x.sh", False), ("src-tauri/src/a_tests.rs", False),
        # f: paths that can drive a build outside scripts/ and the workflows.
        (".github/actions/setup/action.yml", True), ("Makefile", True), ("justfile", True),
        ("src-tauri/scripts/build-sidecar.sh", True), ("templates/scripts/verify-templates.sh", True),
        (".env", True), ("deploy/prod.env", True), (".envrc", True), ("kit/x.mk", True),
    ]
    tree_cases = [
        ("git failed", None, 1),
        ("blind list", ["README.md"], 1),
    ]
    bad = []
    for name, lock, day, want in lock_cases:
        got = len(check_lock(lock, day))
        if got != want:
            bad.append(f"lock {name}: expected {want} failure(s), got {got}")
    for name, path, text, want in text_cases:
        got = len(check_text(path, text))
        if got != want:
            bad.append(f"text {name}: expected {want} failure(s), got {got}")
    for path, want in scan_cases:
        if scanned(path) != want:
            bad.append(f"scanned({path}) should be {want}")
    for name, files, want in tree_cases:
        got = len(check_tree(Path("."), files))
        if got != want:
            bad.append(f"tree {name}: expected {want} failure(s), got {got}")
    # g: a scanned file that is not UTF-8 fails; it is never skipped.
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / ".github/workflows").mkdir(parents=True)
        (root / "Cargo.lock").write_text("")
        (root / MUST_SEE[1]).write_bytes(b"# caf\xe9\nenv:\n  RUSTC_BOOTSTRAP: 1\n")
        got = check_tree(root, list(MUST_SEE))
        if not any("not UTF-8" in e for e in got):
            bad.append(f"tree g: a Latin-1 workflow should fail as not UTF-8, got {got}")
    # h: --no-vulnerable (no ignore kept): a 5.1.0 row passes, any row below 5.1.0 fails.
    if check_no_vulnerable(_lock(("curve25519-dalek", "5.1.0", []))):
        bad.append("no-vulnerable: a 5.1.0 row should pass")
    for v in ("4.1.3", "5.0.0", "5.1.0-rc.1"):
        if not check_no_vulnerable(_lock(("curve25519-dalek", v, []))):
            bad.append(f"no-vulnerable: a {v} row should fail")
    if bad:
        print("self-test FAILED:", *bad, sep="\n  ")
        sys.exit(1)
    print(f"self-test: {len(lock_cases) + len(text_cases) + len(scan_cases) + len(tree_cases) + 5} cases pass")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lock", default="Cargo.lock")
    ap.add_argument("--root", default=".")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--no-vulnerable", action="store_true", help="require no curve25519-dalek row below 5.1.0")
    args = ap.parse_args()
    if args.self_test:
        self_test()
        return
    with open(args.lock, "rb") as f:
        lock = tomllib.load(f)
    if args.no_vulnerable:
        errors = check_no_vulnerable(lock)
        if errors:
            print(f"{ADVISORY} regression check failed:", *errors, sep="\n  ")
            sys.exit(1)
        print(f"{ADVISORY}: no curve25519-dalek below 5.1.0 in {args.lock}")
        return
    root = Path(args.root)
    errors = check_lock(lock, date.today()) + check_tree(root, tracked(root))
    if errors:
        print(f"{ADVISORY} ignore check failed:", *errors, sep="\n  ")
        sys.exit(1)
    print(
        f"{ADVISORY}: curve25519-dalek < 5.1.0 only on the 4.x line, no build setting "
        f"compiles its AVX-512 backend; ignore expires {EXPIRES}"
    )


if __name__ == "__main__":
    main()
