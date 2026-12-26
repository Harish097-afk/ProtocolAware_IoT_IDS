#!/usr/bin/env python3
"""Verify SHA-256 checksums and safely inspect/load serialized joblib models.

Mitigates CWE-502 (Deserialization of Untrusted Data) by checking cryptographic
SHA-256 digests and auditing pickle GLOBAL/STACK_GLOBAL opcodes against a strict
allowlist before invoking joblib.load().
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import pickletools
import sys
import zlib
from pathlib import Path

ALLOWED_MODULE_PREFIXES = (
    "numpy",
    "scipy",
    "sklearn.",
    "joblib.numpy_pickle",
    "builtins",
    "copyreg",
    "_codecs",
    "collections",
)

REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = REPO_ROOT / "artifacts" / "models" / "SHA256SUMS.txt"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_pickle_globals(path: Path) -> set[str]:
    """Decompress joblib zlib stream and verify pickle globals match allowlist."""
    raw = path.read_bytes()
    dec = None
    for offset in range(min(512, len(raw))):
        if raw[offset : offset + 2] in (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda"):
            try:
                dec = zlib.decompress(raw[offset:])
                break
            except zlib.error:
                continue
    if dec is None:
        dec = raw

    globals_found: set[str] = set()
    memo: dict[int, object] = {}
    stack_strs: list[str | None] = []
    memo_idx = 0

    for op, arg, _ in pickletools.genops(io.BytesIO(dec)):
        if op.name == "PROTO":
            memo.clear()
            stack_strs.clear()
            memo_idx = 0
        elif op.name in ("GLOBAL", "INST") and isinstance(arg, str):
            module_cls = arg.replace(" ", ".").strip()
            globals_found.add(module_cls)
            stack_strs.append(None)
        elif op.name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE") and isinstance(arg, str):
            stack_strs.append(arg)
        elif op.name == "MEMOIZE":
            if stack_strs:
                memo[memo_idx] = stack_strs[-1]
            memo_idx += 1
        elif op.name in ("BINPUT", "LONG_BINPUT", "PUT") and isinstance(arg, int):
            if stack_strs:
                memo[arg] = stack_strs[-1]
        elif op.name in ("BINGET", "LONG_BINGET", "GET") and isinstance(arg, int):
            val = memo.get(arg)
            stack_strs.append(val if isinstance(val, str) else None)
        elif op.name == "STACK_GLOBAL":
            name = stack_strs.pop() if stack_strs else None
            mod = stack_strs.pop() if stack_strs else None
            if isinstance(mod, str) and isinstance(name, str):
                globals_found.add(f"{mod}.{name}")
            else:
                raise ValueError(f"Unresolvable STACK_GLOBAL ({mod!r}, {name!r}) in {path}")
            stack_strs.append(None)
        else:
            stack_strs.append(None)

    disallowed = {
        g for g in globals_found if not g.startswith(ALLOWED_MODULE_PREFIXES)
    }
    if disallowed:
        raise ValueError(f"Unsafe pickle globals detected in {path}: {sorted(disallowed)}")
    return globals_found


def verify_manifest(manifest_path: Path = MANIFEST_PATH) -> list[Path]:
    if not manifest_path.exists():
        raise FileNotFoundError(f"Missing checksum manifest: {manifest_path}")

    verified: list[Path] = []
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        expected_hash, rel_path = line.split(None, 1)
        rel_path = rel_path.lstrip("*")
        target = (REPO_ROOT / rel_path).resolve()
        if not str(target).startswith(str(REPO_ROOT)):
            raise ValueError(f"Path traversal outside repository root: {rel_path}")
        if not target.exists():
            raise FileNotFoundError(f"Missing model artifact: {rel_path}")

        actual_hash = sha256_file(target)
        if actual_hash.lower() != expected_hash.lower():
            raise ValueError(
                f"SHA-256 mismatch for {rel_path}:\n"
                f"  expected: {expected_hash}\n"
                f"  actual  : {actual_hash}"
            )
        globals_used = inspect_pickle_globals(target)
        print(f"[OK] {rel_path}")
        print(f"     sha256 : {actual_hash}")
        print(f"     globals: {', '.join(sorted(globals_used))}")
        verified.append(target)
    return verified


def load_verified_model(rel_path: str):
    """Verify SHA-256 + pickle opcode allowlist before calling joblib.load."""
    verify_manifest()
    import joblib

    target = (REPO_ROOT / rel_path).resolve()
    return joblib.load(target)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify SHA-256 digests and pickle opcode safety without importing scikit-learn.",
    )
    args = parser.parse_args()

    verified = verify_manifest()
    if not args.verify_only and os.environ.get("LOAD_MODELS") == "1":
        import joblib

        for p in verified:
            obj = joblib.load(p)
            print(f"[LOADED] {p.name}: {type(obj).__name__}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
