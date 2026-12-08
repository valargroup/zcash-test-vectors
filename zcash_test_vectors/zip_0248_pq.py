#!/usr/bin/env python3
"""Check a pinned post-quantum (PQ) ZIP 248 corpus against its own oracle, then render it.

The corpus and its oracle come from a separate implementation of zcash/zips#1518. Its
transactions use the current ZIP 248 wire format, the assigned version group ID and the
assigned NU8 branch ID, so they need no adaptation. Usage and coverage: zip_0248_pq.md.
"""

import hashlib
import importlib.util
from pathlib import Path
import re

from .output import render_args, render_tv

ROOT = Path(__file__).resolve().parent / "zip_0248_data"
REVISION = "704335f47d9d1a59b2a75ecd437f2f2c35b0bc6b"
REFERENCE_HASHES = {
    "oracle.py": "228a3309b73fa6b7506fd3a0188ee62fa0cfafb56706dbb10d22224cd1aecab2",
    "pq_vectors.rs": "710b66a2104c3d61899475b5809394433561932b2d125315d41c8d9809d0b65f",
}

# Each vector: its name in `pq_vectors.rs` and how many legacy and PQ inputs it has.
VECTORS = [
    ("LEGACY", 1, 0),
    ("MIXED", 1, 2),
    ("PQ_ONLY", 0, 2),
    ("PQ_OUTPUTS", 1, 0),
    ("COINBASE", 0, 0),
]


def load_oracle():
    spec = importlib.util.spec_from_file_location("pq_oracle", ROOT / "pq/oracle.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def constants(text):
    """Reads the hex string constants of a Rust file by name. A constant defined as
    another constant's name takes that constant's value."""
    values = {}
    pattern = re.compile(
        r"const ([A-Z0-9_]+): (?:&str|\[&str; \d+\]) =\s*"
        r"(concat!\((.*?)\)|\[(.*?)\]|\"([0-9a-f]*)\"|([A-Z0-9_]+));",
        re.S,
    )
    for m in pattern.finditer(text):
        name, _, concat, array, literal, alias = m.groups()
        if concat is not None:
            values[name] = "".join(re.findall(r'"([0-9a-f]*)"', concat))
        elif array is not None:
            values[name] = re.findall(r'"([0-9a-f]+)"', array)
        elif literal is not None:
            values[name] = literal
        else:
            values[name] = values[alias]
    return values


def corpus():
    for name, expected in REFERENCE_HASHES.items():
        if hashlib.sha256((ROOT / "pq" / name).read_bytes()).hexdigest() != expected:
            raise ValueError(f"{name} differs from the pinned reference at {REVISION}")
    oracle = load_oracle()
    values = constants((ROOT / "pq/pq_vectors.rs").read_text())
    names = {name[: -len("_TX")] for name in values if name.endswith("_TX")}
    if names != {name for name, *_ in VECTORS}:
        raise ValueError(f"unexpected vectors {sorted(names)}")
    result = []
    for name, legacy_inputs, pq_inputs in VECTORS:
        tx = bytes.fromhex(values[f"{name}_TX"])
        txid, auth, info = oracle.digests(tx)
        if txid.hex() != values[f"{name}_TXID"]:
            raise ValueError(f"{name}: txid")
        if auth.hex() != values[f"{name}_AUTH_COMMITMENT"]:
            raise ValueError(f"{name}: authorizing data commitment")
        payloads = dict((t, p) for t, _, p in info["effects"])
        inputs, _, pq, _, _, _ = (
            oracle.transparent_effects(payloads[0]) if 0 in payloads
            else ([], [], [], [], b"", b"")
        )
        if (len(inputs), len(pq)) != (legacy_inputs, pq_inputs):
            raise ValueError(f"{name}: input counts")
        result.append({"name": name, "tx": tx, "txid": txid, "auth_digest": auth})
    return result


def main():
    args = render_args()
    render_tv(
        args,
        "zcash_test_vectors/zip_0248_pq",
        (
            ("name", "&'static str"),
            ("tx", {"rust_type": "&'static [u8]", "bitcoin_flavoured": False}),
            ("txid", "[u8; 32]"),
            ("auth_digest", "[u8; 32]"),
        ),
        corpus(),
    )


if __name__ == "__main__":
    main()
