#!/usr/bin/env python3
"""Check Zakura's frozen answers, then explicitly bridge the two ZIP 248 drafts."""

import hashlib
import importlib.util
from pathlib import Path
import struct

from .output import render_args, render_tv

ROOT = Path(__file__).resolve().parent / "zip_0248_data"
REVISION = "a50463f481bccb8eff0ac2429bb206293f22174d"
REFERENCE_HASHES = {
    "oracle.py": "d4df29d61743bfbcf10fb8889e453560da2effc3e718ae86081597d59c770fb3",
    "vectors.rs": "cacc9fea8b74e8e290ace9f78146e40795b18354d555d1bc4792671b3fc96145",
}
# Local NU8 fixture identifiers, not protocol assignments.
VERSION_GROUP_ID = 0x8787A320
BRANCH_ID = 0xFFFFFFFB
# The current draft always encodes pq_in_count and pq_out_count. The adapted vectors
# carry no post-quantum (PQ) inputs or outputs, so both counts are zero.
EMPTY_PQ_LISTS = b"\x00\x00"


def load_oracle():
    spec = importlib.util.spec_from_file_location("zakura_oracle", ROOT / "zakura/oracle.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def encode(oracle, header, deltas, effects, auths):
    def bundles(entries):
        return oracle.cs(len(entries)) + b"".join(
            oracle.cs(t) + oracle.cs(v) + oracle.cs(len(p)) + p for t, v, p in entries
        )
    return (
        header + oracle.cs(len(deltas))
        + b"".join(oracle.cs(t) + oracle.cs(v) + struct.pack("<q", x) for t, v, x in deltas)
        + bundles(effects) + bundles(auths)
    )


def bridge(oracle, tx):
    """Adapt identifiers, the empty PQ lists, lock time, and the scalar deferred-pool
    deposit."""
    header, _, deltas, effects, auths = oracle.parse(tx)
    version, _, _, lock_time, expiry = struct.unpack("<IIIII", header)
    adapted = []
    for t, v, payload in effects:
        if t == 0:
            has_inputs = bool(oracle.transparent_effects(payload)[0])
            payload += EMPTY_PQ_LISTS
            if has_inputs:
                payload += struct.pack("<I", lock_time)
        if t == 1:
            value = struct.unpack("<Q", payload[12:20])[0]
            deposits = oracle.cs(1) + oracle.cs(0) + struct.pack("<Q", value) if value else oracle.cs(0)
            payload = payload[:12] + deposits + payload[20:]
        adapted.append((t, v, payload))
    header = struct.pack("<IIII", version, VERSION_GROUP_ID, BRANCH_ID, expiry)
    return encode(oracle, header, deltas, adapted, auths)


def current_draft_oracle():
    """Apply the explicit current-draft wire and commitment adjustments."""
    oracle = load_oracle()
    old_parse = oracle.parse
    old_transparent = oracle.transparent_effects
    old_hash = oracle.H

    def parse(tx):
        # The old parser only needs its common-header width adjusted. Insert a
        # zero lock time for it, then restore the exact four-field hash preimage.
        padded = tx[:12] + bytes(4) + tx[12:]
        _, branch, deltas, effects, auths = old_parse(padded)
        return tx[:16], branch, deltas, effects, auths

    def transparent(payload):
        n_inputs = oracle.R(payload).cs()
        end = len(payload) - (4 if n_inputs else 0)
        if payload[end - len(EMPTY_PQ_LISTS):end] != EMPTY_PQ_LISTS:
            raise ValueError("an adapted vector has PQ inputs or outputs")
        return old_transparent(payload[:end - len(EMPTY_PQ_LISTS)])

    def transparent_digest(payload):
        inputs, outputs = transparent(payload)
        prevouts = old_hash(b"ZTxIdPrevoutHash", b"".join(p for p, _ in inputs))
        sequences = old_hash(b"ZTxIdSequencHash", b"".join(struct.pack("<I", s) for _, s in inputs))
        outputs = old_hash(b"ZTxIdOutputsHash", b"".join(outputs))
        pq_effects = old_hash(b"ZTxIdPqTrnspHash", EMPTY_PQ_LISTS)
        lock_time = payload[-4:] if inputs else b""
        return old_hash(
            b"ZTxIdTranspaH_v7", prevouts + sequences + outputs + pq_effects + lock_time
        )

    def transparent_auth_digest(payload, n_inputs, variant0_only):
        # A.1.0c: the auth digest of the (empty) PQ inputs follows the legacy inputs.
        r = oracle.R(payload)
        parts = []
        for _ in range(n_inputs):
            info = oracle.sighash_info(r, variant0_only)
            script = r.take(r.cs())
            parts.append(info + oracle.cs(len(script)) + script)
        r.done()
        return old_hash(
            b"ZTxAuthTransHash", b"".join(parts) + old_hash(b"ZTxAuthPqTrnHash")
        )

    def hash_current(person, data=b""):
        if person == b"ZTxIdHeadersHash":
            person = b"ZTxIdHeadersH_v7"
        return old_hash(person, data)

    def coinbase_digest(payload, check_values=False):
        r = oracle.R(payload)
        height, subsidy = r.u32(), r.u64()
        deposits = [(r.cs(), r.u64()) for _ in range(r.cs())]
        data = r.take(r.cs())
        n = r.cs()
        signals = r.take(2 * n)
        if n:
            r.take(16)
        r.done()
        if check_values:
            max_money = 21_000_000 * 100_000_000
            assert 1 <= height <= 2**32 - 1 and subsidy <= max_money
            assert all(1 <= value <= max_money for _, value in deposits)
            assert sum(value for _, value in deposits) <= subsidy
            assert all(a[0] < b[0] for a, b in zip(deposits, deposits[1:]))
            assert all(identifier in (0, 1) for identifier, _ in deposits)
            assert len(data) <= 94 and n <= 256
            assert all(a < b for a, b in zip(signals[0::2], signals[2::2]))
        return old_hash(b"ZTxIdCoinbasHash", payload)

    def signature_digest(txid, amounts, scripts, t, v, context):
        # S.4b follows S.4: the digest of the spent PQ coins, of which these vectors
        # have none.
        amounts_digest = old_hash(
            b"ZTxTrAmountsHash", b"".join(struct.pack("<q", a) for a in amounts)
        )
        scripts_digest = old_hash(
            b"ZTxTrScriptsHash", b"".join(oracle.cs(len(s)) + s for s in scripts)
        )
        pq_spent = old_hash(b"ZTxPqSpentOutHsh")
        return old_hash(
            b"ZcashSigHash_v7_",
            b"\x00" + txid + amounts_digest + scripts_digest + pq_spent
            + oracle.cs(t) + oracle.cs(v) + context,
        )

    oracle.parse = parse
    oracle.signature_digest = signature_digest
    oracle.transparent_effects = transparent
    oracle.transparent_effects_digest = transparent_digest
    oracle.transparent_auth_digest = transparent_auth_digest
    oracle.coinbase_effects_digest = coinbase_digest
    oracle.H = hash_current
    return oracle


def corpus():
    for name, expected in REFERENCE_HASHES.items():
        if hashlib.sha256((ROOT / "zakura" / name).read_bytes()).hexdigest() != expected:
            raise ValueError(f"{name} differs from the pinned reference at {REVISION}")
    original = load_oracle()
    current = current_draft_oracle()
    vectors = original.read_vectors(str(ROOT / "zakura/vectors.rs"))
    if not vectors:
        raise ValueError("no source vectors")
    result = []
    signatures = 0
    for vector in vectors:
        # Check the upstream frozen answers before making any adaptations.
        signatures += original.check_vector(vector)
        tx = bridge(original, bytes.fromhex(vector["tx"]))
        current.check_plausible(tx, vector["amounts"])
        txid, auth, info = current.digests(tx)
        labels = []
        digests = []
        inputs = next((current.transparent_effects(p)[0] for t, _, p in info["effects"] if t == 0), [])
        for label, _ in vector["sigs"]:
            parts = label.split()
            if parts[0] == "t":
                index = int(parts[1])
                prevout, sequence = inputs[index]
                script = vector["scripts"][index]
                context = (
                    prevout + struct.pack("<q", vector["amounts"][index])
                    + current.cs(len(script)) + script
                    + struct.pack("<IH", sequence, index)
                )
                bundle_type = 0
            else:
                bundle_type = int(parts[1])
                context = b"" if parts[2] == "b" else struct.pack("<H", int(parts[2]))
            digest = current.signature_digest(
                txid, vector["amounts"], vector["scripts"], bundle_type, 0, context,
            )
            labels.append(label)
            digests.append(digest)
        result.append({
            "tx": tx,
            "txid": txid,
            "auth_digest": auth,
            "amounts": vector["amounts"],
            "script_pubkeys": vector["scripts"],
            "signature_labels": ";".join(labels),
            "signature_digests": digests,
        })
    return result, len(vectors), signatures


def main():
    args = render_args()
    vectors, _, _ = corpus()
    render_tv(
        args,
        "zcash_test_vectors/zip_0248_zakura",
        (
            ("tx", {"rust_type": "&'static [u8]", "bitcoin_flavoured": False}),
            ("txid", "[u8; 32]"),
            ("auth_digest", "[u8; 32]"),
            ("amounts", "&'static [i64]"),
            ("script_pubkeys", {"rust_type": "&'static [&'static [u8]]", "bitcoin_flavoured": False}),
            ("signature_labels", "&'static str"),
            ("signature_digests", "&'static [[u8; 32]]"),
        ),
        vectors,
    )


if __name__ == "__main__":
    main()
