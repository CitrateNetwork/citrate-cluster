#!/usr/bin/env python3
r"""RUSTSEC-2026-0620 guard: Cargo.lock has no curve25519-dalek below 5.1.0.

The advisory is a scalar multiplication bug in curve25519-dalek's AVX-512
(IFMA) backend, fixed in 5.1.0. Since snow 0.10.2 (#34) the lock has no
4.x row, the advisory is no longer ignored in .cargo/audit.toml, and this
check fails CI if any curve25519-dalek row below 5.1.0 (including a
5.1.0 pre-release) comes back. cargo audit would also fail on such a row;
this check names the advisory and runs before the audit.

The former acceptance mode (toolchain and build-file scan for a 4.x row,
plus the built-rlib probe) was removed with the row it accepted.

Usage: check-dalek-avx512.py [--lock Cargo.lock] [--self-test]
Exit 0 ok, 1 a vulnerable row (or a failed self-test).
"""
import argparse
import sys
import tomllib

ADVISORY = "RUSTSEC-2026-0620"
FIXED = (5, 1, 0, 1)  # 5.1.0 itself; 5.1.0-rc.N is below it


def vtuple(v: str) -> tuple[int, ...]:
    """(major, minor, patch, release): a pre-release (5.1.0-rc.1) sorts before its release."""
    core = v.split("+")[0]
    nums = tuple(int(p) for p in core.split("-")[0].split(".")[:3])
    return nums + ((0,) if "-" in core else (1,))


def check(lock: dict) -> list[str]:
    """One error per curve25519-dalek row below 5.1.0."""
    return [
        f"curve25519-dalek {p['version']} is below 5.1.0 ({ADVISORY})"
        for p in lock.get("package", [])
        if p.get("name") == "curve25519-dalek" and vtuple(p["version"]) < FIXED
    ]


def _lock(*versions: str) -> dict:
    return {"package": [{"name": "curve25519-dalek", "version": v} for v in versions]}


# (case, lock, expected number of errors)
CASES = [
    ("fixed 5.1.0 passes", _lock("5.1.0"), 0),
    ("a later 5.x passes", _lock("5.2.3"), 0),
    ("no dalek at all passes", {"package": [{"name": "snow", "version": "0.10.2"}]}, 0),
    ("4.1.3 fails", _lock("4.1.3"), 1),
    ("5.0.x fails", _lock("5.0.0"), 1),
    ("a 5.1.0 pre-release fails", _lock("5.1.0-rc.1"), 1),
    ("each vulnerable row is named", _lock("4.1.3", "5.0.1", "5.1.0"), 2),
    ("another crate named like dalek is ignored", {"package": [{"name": "x25519-dalek", "version": "2.0.1"}]}, 0),
]


def self_test() -> None:
    bad = [f"{name}: expected {want} error(s), got {len(check(lock))}" for name, lock, want in CASES if len(check(lock)) != want]
    if bad:
        print("self-test FAILED:", *bad, sep="\n  ")
        sys.exit(1)
    print(f"self-test: {len(CASES)} cases pass")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lock", default="Cargo.lock")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        self_test()
        return
    with open(args.lock, "rb") as f:
        errors = check(tomllib.load(f))
    if errors:
        print(f"{ADVISORY} check failed:", *errors, sep="\n  ")
        sys.exit(1)
    print(f"{ADVISORY}: no curve25519-dalek below 5.1.0 in {args.lock}")


if __name__ == "__main__":
    main()
