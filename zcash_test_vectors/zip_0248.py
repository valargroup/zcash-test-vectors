#!/usr/bin/env python3
"""Recompute fixed ZIP 248 digest fixtures using only the Python standard library.

Usage and coverage: zip_0248.md.
No Rust implementation, build product, network access, or random source is used.
"""

import hashlib
import io
from pathlib import Path

from .output import render_args, render_tv

# ZIP 248 draft revision defining the digest encodings implemented below.
SPEC = (
    "https://raw.githubusercontent.com/zcash/zips/"
    "d9a4404fa35331f41c07dba34a0cd7aabad74dc2/zips/zip-0248.rst"
)
# The post-quantum (PQ) transparent lists and their digests (T.3.0d, A.1.0c) follow
# zcash/zips#1518 at this revision.
PQ_SPEC = (
    "https://github.com/zcash/zips/blob/"
    "0a150a665ae03131999416af4b74490a6a3b7f04/zips/zip-0248.rst"
)
# Header fields used by the fixtures; the branch ID is a local test identifier.
VERSION = 0x80000007
VERSION_GROUP_ID = 0x8787A320
BRANCH_ID = 0xFFFFFFFB
LOCK_TIME = 0
EXPIRY_HEIGHT = 100
# Fixed byte widths from the bundle definitions.
HASH_SIZE = 32
SIGNATURE_SIZE = 64
SAPLING_PROOF_SIZE = 192
ORCHARD_PROOF_BASE_SIZE = 2720
ORCHARD_PROOF_PER_ACTION_SIZE = 2272
POLL_DIGEST_SIZE = 16
# Orchard flags: enable spends and outputs, without cross-address transfers.
ORCHARD_FLAGS = 0b00000011
# Every signature here uses compactSize(1) || sighashVariant(0).
SIGHASH_INFO = b"\x01\x00"
# The coinbase fixtures' block subsidy less their lockbox deposit.
COINBASE_DELTA = 281_250_000


def le(value, width, signed=False):
    return value.to_bytes(width, "little", signed=signed)


def compact_size(value):
    """Canonical compactSize, including the full unsigned 64-bit range."""
    if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("compactSize outside uint64")
    if value < 0xFD:
        return bytes([value])
    for marker, width in ((0xFD, 2), (0xFE, 4), (0xFF, 8)):
        if value < 1 << (8 * width):
            return bytes([marker]) + le(value, width)
    raise ValueError("unreachable compactSize range")


def vector(data):
    return compact_size(len(data)) + data


def repeat(byte, count=HASH_SIZE):
    return bytes([byte]) * count


def h(personal, data=b""):
    # BLAKE2b personalizations shorter than 16 bytes are zero-padded by hashlib.
    # Several test-only supplied-digest domains are 15 bytes long.
    if len(personal) > 16:
        raise ValueError("BLAKE2b personalization exceeds 16 bytes")
    return hashlib.blake2b(data, digest_size=HASH_SIZE, person=personal).digest()


def tagged(entries):
    """T.3 / A.1 entries omit map counts and payload lengths."""
    return b"".join(
        compact_size(kind) + compact_size(variant) + digest
        for kind, variant, digest in entries
    )


def header(expiry_height=EXPIRY_HEIGHT):
    """T.1: the four fixed-width common transaction fields."""
    return b"".join(
        le(value, 4)
        for value in (VERSION, VERSION_GROUP_ID, BRANCH_ID, expiry_height)
    )


def transaction(deltas=(), effects=(), auth=(), expiry_height=EXPIRY_HEIGHT):
    """T.1–T.3, txid, A.1, and the authorizing-data commitment."""
    vp = b"".join(
        compact_size(kind) + compact_size(variant) + le(value, 8, signed=True)
        for kind, variant, value in deltas
    )
    nodes = {
        "header": h(b"ZTxIdHeadersH_v7", header(expiry_height)),
        "value-pool-deltas": h(b"ZTxIdVPDeltaHash", vp),
        "effects-bundles": h(b"ZTxIdEffBnd_Hash", tagged(effects)),
        "auth-bundles": h(b"ZTxAuthBnd__Hash", tagged(auth)),
    }
    nodes["txid"] = h(
        b"ZcashTxHash_" + le(BRANCH_ID, 4),
        nodes["header"] + nodes["value-pool-deltas"] + nodes["effects-bundles"],
    )
    nodes["auth"] = h(
        b"ZTxAuthHash_" + le(BRANCH_ID, 4), nodes["auth-bundles"]
    )
    return nodes


def outpoint(byte, index):
    return repeat(byte) + le(index, 4)


def pq_effects(pq_inputs, pq_outputs):
    """T.3.0d: the PQ lists exactly as serialized, counts included.

    Each PQ input is (prevout, sequence) and each PQ output is
    (value, format, scheme, commitment)."""
    return h(
        b"ZTxIdPqTrnspHash",
        compact_size(len(pq_inputs))
        + b"".join(prevout + le(seq, 4) for prevout, seq in pq_inputs)
        + compact_size(len(pq_outputs))
        + b"".join(
            le(value, 8, signed=True) + bytes([fmt, scheme]) + commitment
            for value, fmt, scheme, commitment in pq_outputs
        ),
    )


def transparent_effects(inputs, outputs, lock_time=LOCK_TIME, pq_inputs=(), pq_outputs=()):
    """T.3.0: child digests, the PQ effects digest, then lock time iff a legacy or PQ
    input is present."""
    return h(
        b"ZTxIdTranspaH_v7",
        h(b"ZTxIdPrevoutHash", b"".join(prevout for prevout, _ in inputs))
        + h(b"ZTxIdSequencHash", b"".join(le(seq, 4) for _, seq in inputs))
        + h(
            b"ZTxIdOutputsHash",
            b"".join(le(value, 8, signed=True) + vector(script)
                     for value, script in outputs),
        )
        + pq_effects(pq_inputs, pq_outputs)
        + (le(lock_time, 4) if inputs or pq_inputs else b""),
    )


def transparent_auth(scripts, pq_scripts=()):
    """A.1.0: per-legacy-input sighashInfo followed by length-prefixed scriptSig, then
    A.1.0c, the same fields of each PQ input hashed under their own personalization."""
    return h(
        b"ZTxAuthTransHash",
        b"".join(SIGHASH_INFO + vector(script) for script in scripts)
        + h(
            b"ZTxAuthPqTrnHash",
            b"".join(SIGHASH_INFO + vector(script) for script in pq_scripts),
        ),
    )


def sapling_spends(spends):
    """T.3.2a: each fixture spend gives (cv, nullifier, rk) fill bytes."""
    return sapling_spends_fields([tuple(repeat(b) for b in spend) for spend in spends])


def sapling_spends_fields(spends):
    """T.3.2a over explicit (cv, nullifier, rk) byte fields."""
    children = b""
    if spends:
        children = (
            h(b"ZTxIdSSpendCHash", b"".join(nf for _, nf, _ in spends))
            + h(b"ZTxIdSSpendNH_v6",
                 b"".join(cv + rk for cv, _, rk in spends))
        )
    return h(b"ZTxIdSSpendsHash", children)


def sapling_effects(spends, outputs):
    """T.3.2: outputs give (cv, cmu, ephemeral key, enc, out) fill bytes."""
    return sapling_effects_fields(
        [tuple(repeat(b) for b in spend) for spend in spends],
        [(repeat(cv), repeat(cmu), repeat(epk), repeat(enc, 580), repeat(out, 80))
         for cv, cmu, epk, enc, out in outputs],
    )


def sapling_effects_fields(spends, outputs):
    """T.3.2 over explicit spend and output byte fields."""
    children = b""
    if outputs:
        children = (
            h(b"ZTxIdSOutC__Hash",
                 b"".join(cmu + epk + enc[:52]
                         for _, cmu, epk, enc, _ in outputs))
            + h(b"ZTxIdSOutM__Hash",
                 b"".join(enc[52:564] for _, _, _, enc, _ in outputs))
            + h(b"ZTxIdSOutN__Hash",
                 b"".join(cv + enc[564:] + out
                         for cv, _, _, enc, out in outputs))
        )
    return h(
        b"ZTxIdSaplingH_v7",
        sapling_spends_fields(spends) + h(b"ZTxIdSOutputHash", children),
    )


def signature(byte):
    return SIGHASH_INFO + repeat(byte, SIGNATURE_SIZE)


def sapling_auth(spend_proofs, spend_sigs, output_proofs):
    """A.1.2: anchor iff spends, then proofs/signatures in their field order."""
    return h(
        b"ZTxAuthSapliH_v7",
        (repeat(0x33) if spend_proofs else b"")
        + b"".join(repeat(byte, SAPLING_PROOF_SIZE) for byte in spend_proofs)
        + b"".join(signature(byte) for byte in spend_sigs)
        + b"".join(repeat(byte, SAPLING_PROOF_SIZE) for byte in output_proofs)
        + signature(0xDD),
    )


def orchard_effects(count, flags=ORCHARD_FLAGS, ironwood=False):
    """T.3.3 / T.3.4 over repeated action() bytes from bytes/tests.rs."""
    action = (
        repeat(0x11), repeat(0x22), repeat(0x44), repeat(0x55),
        repeat(0x66), repeat(0x88, 580), repeat(0x99, 80),
    )
    return orchard_effects_fields([action] * count, flags, ironwood)


def orchard_effects_fields(actions, flags, ironwood=False):
    """T.3.3 / T.3.4 over explicit action byte fields."""
    domains = (
        (b"ZTxIdIronwd_Hash", b"ZTxIdIrnActCH_v6",
         b"ZTxIdIrnActMH_v6", b"ZTxIdIrnActNH_v6")
        if ironwood else
        (b"ZTxIdOrchardH_v7", b"ZTxIdOrcActCHash",
         b"ZTxIdOrcActMHash", b"ZTxIdOrcActNHash")
    )
    return h(
        domains[0],
        h(domains[1], b"".join(nf + cmx + epk + enc[:52]
                              for _, nf, _, cmx, epk, enc, _ in actions))
        + h(domains[2], b"".join(enc[52:564] for *_, enc, out in actions))
        + h(domains[3], b"".join(cv + rk + enc[564:] + out
                                for cv, _, rk, _, _, enc, out in actions))
        + bytes([flags]),
    )


def orchard_auth(spend_sigs, proof_byte=0xAA, ironwood=False):
    """A.1.3 / A.1.4: aggregated proof has no compactSize prefix in the hash."""
    proof_size = (
        ORCHARD_PROOF_BASE_SIZE + ORCHARD_PROOF_PER_ACTION_SIZE * len(spend_sigs)
    )
    return h(
        b"ZTxAuthIrnwdHash" if ironwood else b"ZTxAuthOrchaH_v7",
        repeat(0x33)
        + repeat(proof_byte, proof_size)
        + b"".join(signature(byte) for byte in spend_sigs)
        + signature(0xCC),
    )


def coinbase(signals=(), deposits=((0, 31_250_000),)):
    """T.3.1, with the exact multi_signal_coinbase fixture inputs."""
    preimage = (
        le(123_456, 4) + le(312_500_000, 8)
        + compact_size(len(deposits))
        + b"".join(compact_size(identifier) + le(value, 8) for identifier, value in deposits)
        + vector(b"miner") + compact_size(len(signals))
        + b"".join(bytes(signal) for signal in signals)
    )
    if signals:
        preimage += repeat(0x7E, POLL_DIGEST_SIZE)
    return h(b"ZTxIdCoinbasHash", preimage)


def pq_spent_outputs(coins):
    """S.4b: the spent PQ coins in PQ input order, without a count prefix."""
    return h(b"ZTxPqSpentOutHsh", b"".join(pq_coin(*coin) for coin in coins))


def signature_vectors(txid, values, scripts, contexts, pq_coins=()):
    """S.1–S.7, with S.4b after S.4; txid is a raw digest, not display-byte-reversed
    hex. `pq_coins` are the coins the PQ inputs spend, as (value, format, scheme,
    commitment)."""
    amounts = h(b"ZTxTrAmountsHash", b"".join(le(v, 8, signed=True) for v in values))
    scriptkeys = h(b"ZTxTrScriptsHash", b"".join(vector(s) for s in scripts))
    pq_spent = pq_spent_outputs(pq_coins)
    nodes = {"txid-input": txid, "amounts": amounts, "scriptpubkeys": scriptkeys}
    for name, kind, context in contexts:
        preimage = b"\x00" + txid + amounts + scriptkeys + pq_spent
        preimage += compact_size(kind) + compact_size(0) + context
        nodes[name] = h(b"ZcashSigHash_v7_", preimage)
    return nodes


def pq_coin(value, fmt, scheme, commitment):
    """A spent PQ coin as PQ signature contexts encode it: 42 bytes."""
    return le(value, 8, signed=True) + bytes([fmt, scheme]) + commitment


def pq_context(prevout, coin, seq, index):
    """S.7 for a PQ input, P.1–P.8: the tag, the input's prevout, the spent coin, the
    input's sequence number and its position among the PQ inputs."""
    return b"ZTxPqSigContext_" + prevout + pq_coin(*coin) + le(seq, 4) + le(index, 2)


def signature_contexts():
    """Exact S.3, S.4, and S.7 inputs from v7_signature_digest_vectors."""
    values = [1000, 2000]
    scripts = [bytes.fromhex("515253"), bytes.fromhex("76a914") + repeat(0xAB, 22)]
    inputs = [(outpoint(0x11, 3), 0x01020304), (outpoint(0x22, 0), 0xFFFFFFFF)]
    contexts = []
    for index, ((prevout, seq), value, script) in enumerate(zip(inputs, values, scripts)):
        context = prevout + le(value, 8, signed=True) + vector(script)
        context += le(seq, 4) + le(index, 2)
        contexts.append((f"transparent-{index}", 0, context))
    for kind, pool, operation in (
        (2, "sapling", "spend"), (3, "orchard", "action"), (4, "ironwood", "action")
    ):
        for index in range(2):
            contexts.append((f"{pool}-{operation}-{index}", kind, le(index, 2)))
        contexts.append((f"{pool}-binding", kind, b""))
    return values, scripts, inputs, contexts


def mixed_signature_txid():
    """Derive S.2 from fixed effect fields, without a Rust digest input."""
    payloads = dict(
        line.split("=", 1)
        for line in (Path(__file__).parent / "zip_0248_data/signature_effects.txt").read_text().splitlines()
    )

    def read_exact(stream, count):
        data = stream.read(count)
        if len(data) != count:
            raise ValueError("truncated signature fixture")
        return data

    def count(stream):
        marker = read_exact(stream, 1)[0]
        if marker < 0xFD:
            return marker
        return int.from_bytes(read_exact(stream, {0xFD: 2, 0xFE: 4, 0xFF: 8}[marker]), "little")

    def fields(stream, widths):
        return tuple(read_exact(stream, width) for width in widths)

    sapling = io.BytesIO(bytes.fromhex(payloads["sapling"]))
    spends = [fields(sapling, [32, 32, 32]) for _ in range(count(sapling))]
    outputs = [fields(sapling, [32, 32, 32, 580, 80]) for _ in range(count(sapling))]
    if sapling.read():
        raise ValueError("trailing Sapling fixture fields")
    _, _, inputs, _ = signature_contexts()
    effects = [
        (0, 0, transparent_effects(inputs, [(2500, b"")])),
        (2, 0, sapling_effects_fields(spends, outputs)),
    ]
    for name, kind in [("orchard", 3), ("ironwood", 4)]:
        stream = io.BytesIO(bytes.fromhex(payloads[name]))
        actions = [
            fields(stream, [32, 32, 32, 32, 32, 580, 80])
            for _ in range(count(stream))
        ]
        flags = read_exact(stream, 1)[0]
        if stream.read():
            raise ValueError(f"trailing {name} fixture fields")
        effects.append((kind, 0, orchard_effects_fields(actions, flags, kind == 4)))
    return transaction([(0, 0, -3000), (5, 0, -500)], effects)["txid"]


def generate():
    fixtures = {"empty": transaction(), "fee": transaction([(5, 0, -10_000)])}

    def bundle(name, kind, delta, effects, auth=None):
        nodes = transaction(
            [(kind, 0, delta)],
            [(kind, 0, effects)],
            [] if auth is None else [(kind, 0, auth)],
        )
        nodes["effects-leaf"] = effects
        if auth is not None:
            nodes["auth-leaf"] = auth
        fixtures[name] = nodes

    transparent = transparent_effects([(outpoint(1, 2), 3)], [(1000, b"\x51\x52")])
    bundle("transparent", 0, -1000, transparent, transparent_auth([b"\x51"]))
    # The one-spend/one-output fixture puts 0x55 in cv and 0x66 in cmu;
    # the multi-element and directional fixtures use 0x66 in cv, 0x55 in cmu.
    spend = (0x11, 0x22, 0x44)
    output = (0x55, 0x66, 0x77, 0x88, 0x99)
    bundle("sapling", 2, -1, sapling_effects([spend], [output]),
           sapling_auth([0xAA], [0xBB], [0xCC]))
    fixtures["sapling"]["spends"] = sapling_spends([spend])
    for name, kind, ironwood in (("orchard", 3, False), ("ironwood", 4, True)):
        bundle(name, kind, -1, orchard_effects(1, ironwood=ironwood),
               orchard_auth([0xBB], ironwood=ironwood))
    bundle("coinbase", 1, COINBASE_DELTA, coinbase())
    bundle("coinbase-signals", 1, COINBASE_DELTA, coinbase([(2, 0x20), (9, 0x90)]))

    for name, kind, variant, delta, domain in (
        ("unknown-indexer", 99, 0, 500, b"test_unknown_efx"),
        ("unknown-keys", 99, 7, 5, b"test_supplied__"),
    ):
        fixtures[name] = transaction(
            [(kind, variant, delta)],
            [(kind, variant, h(domain, b"\x11"))],
            [(kind, variant, h(domain, b"\x22"))],
        )
    # Supplied digests are inputs to the envelope algorithm, not opaque-payload hashes
    # defined by ZIP 248. These domains reproduce the Rust tests' mock resolver.
    fixtures["multibyte-keys"] = transaction(
        [(300, 260, 5)],
        [(300, 260, h(b"test_effects_dgt", repeat(0xAA, 253)))],
        [(300, 260, h(b"test_auth_digest", repeat(0xBB, 253)))],
    )
    directional_output = (0x66, 0x55, 0x77, 0x88, 0x99)
    bundle("sapling-spend-only", 2, -1, sapling_effects([spend], []),
           sapling_auth([0xAA], [0xBB], []))
    bundle("sapling-output-only", 2, -1, sapling_effects([], [directional_output]),
           sapling_auth([], [], [0xCC]))
    bundle("transparent-input-only", 0, -1000,
           transparent_effects([(outpoint(1, 2), 3)], []), transparent_auth([b"\x61"]))
    bundle("transparent-output-only", 0, 1000,
           transparent_effects([], [(1000, b"\x51")]))
    # PQ fixtures from transparent_pq_entries_match_independent_digests and
    # transparent_pq_only_matches_independent_digests: format 0, scheme 1 (Bonsai).
    pq_inputs = [(outpoint(5, 6), 7), (outpoint(8, 9), 0xFFFFFFFE)]
    pq_outputs = [(700, 0, 1, repeat(0x33)), (0, 0, 1, repeat(0x44))]
    bundle("transparent-pq", 0, -1300,
           transparent_effects([(outpoint(1, 2), 3)], [(1000, b"\x51\x52")],
                               lock_time=2_999_990,
                               pq_inputs=pq_inputs, pq_outputs=pq_outputs),
           transparent_auth([b"\x51"], [b"\x71\x72", b"\x73"]))
    fixtures["transparent-pq"]["pq-effects"] = pq_effects(pq_inputs, pq_outputs)
    bundle("transparent-pq-only", 0, 500,
           transparent_effects([], [], lock_time=2_999_990,
                               pq_inputs=pq_inputs[:1], pq_outputs=pq_outputs[:1]),
           transparent_auth([], [b"\x71\x72"]))
    fixtures["empty-pq-lists"] = {
        "pq-effects": pq_effects([], []),
        "pq-spent-outputs": pq_spent_outputs([]),
    }
    fixtures["multi-bundle"] = transaction(
        [(0, 0, -1000), (2, 0, -1), (3, 0, 1), (5, 0, -1)],
        [
            (0, 0, transparent_effects(
                [(outpoint(1, 2), 3), (outpoint(3, 4), 5)],
                [(1000, b"\x51"), (2000, b"\x52\x53")])),
            (2, 0, sapling_effects(
                [spend, (0x12, 0x23, 0x45)],
                [directional_output, (0x66, 0x56, 0x77, 0x88, 0x99)])),
            (3, 0, orchard_effects(2)),
        ],
        [
            (0, 0, transparent_auth([b"\x61\x62", b"\x63"])),
            (2, 0, sapling_auth([0xAA, 0xAB], [0xBB, 0xBC], [0xCC, 0xCD])),
            (3, 0, orchard_auth([0xBB, 0xBC], proof_byte=0)),
        ],
    )
    no_input_txid = transaction([(5, 0, -500)])["txid"]
    fixtures["signature-no-inputs"] = signature_vectors(
        no_input_txid, [], [],
        [("sapling-binding", 2, b""), ("ironwood-binding", 4, b"")],
    )
    # Encoding-only S.1–S.7 vectors: use a fully specified transparent-only
    # envelope instead of the Rust mixed fixture's proptest-generated S.2.
    # The shielded contexts below do not assert bundle existence or validity.
    values, scripts, inputs, contexts = signature_contexts()
    reference_txid = transaction(
        [(0, 0, -3000), (5, 0, -500)],
        [(0, 0, transparent_effects(inputs, [(2500, b"")]))],
    )["txid"]
    fixtures["signature-encoding"] = signature_vectors(
        reference_txid, values, scripts, contexts
    )
    fixtures["signature-mixed"] = signature_vectors(
        mixed_signature_txid(), values, scripts, contexts
    )
    # Null-prevout regression fixture: no deltas, outputs, shielded bundles,
    # or lock/expiry heights. Sapling binding has an empty S.7 context.
    null_prevout_effects = transparent_effects(
        [(outpoint(0, 0xFFFFFFFF), 0xFFFFFFFF)], []
    )
    null_prevout_txid = transaction(
        effects=[(0, 0, null_prevout_effects)], expiry_height=0
    )["txid"]
    fixtures["signature-null-prevout"] = signature_vectors(
        null_prevout_txid, [7000], [b""], [("sapling-binding", 2, b"")]
    )
    return fixtures


# Literal expectations in transaction/tests.rs and transaction/bytes/tests.rs.
# The directional and multi-element Rust tests assemble preimages instead of
# spelling out hex literals; --json also prints their reproducible outputs.
EXPECTED = {
    "empty.txid": "f5c2c389316041cfaf3ea6b7ef9c81eb216f896ad8ac52d4e7db08b1a4dfd2ef",
    "empty.auth": "d3a128d379cd32a6ec49acb8e5da337ed38e80c068fa0e33e4baf2786867241a",
    "fee.txid": "c122b4de56d3d5b252a7f08b3e159b831f40aee146ce641578f284ed460ce45e",
    "transparent.effects-leaf": "02745bd587eb61c26a06dbabc36091862210ae2659a8c8baa1444d0b76dac389",
    "transparent.auth-leaf": "35d4b1a137e4450e4c0c80b3088e2c3faca8bfcbcbca380bb305898e7853b31c",
    "transparent.txid": "923e9149629f42825e2bf7df538b8aa61b6816e8515b938bb5b730f11301dd41",
    "transparent.auth": "7bffa41df7c1633d2bd47db7bf76872ab656cbe3227b3635b0196a84ef036e88",
    "sapling.effects-leaf": "16a3caaed6dfd7632ded63cb25e46c1d03ee5ac04839e47c402097dbde20e063",
    "sapling.auth-leaf": "5a94a38f38984169af8bf7379e580376b76ad791917dc46fcc92c893d738aca6",
    "sapling.spends": "c1402185efee34caedd8e93cb2194686cd7b1e4373499257c7b8a74f85e5f381",
    "sapling.txid": "11396ed32285bb9f42b2260ab213e12154d0087a9789aa21a7e8f9000c7ae323",
    "orchard.effects-leaf": "8e23f072161182cd7092de2a0946cc6a0f00fc6ba0b8e3aa8cb5cb69768bf082",
    "ironwood.effects-leaf": "03dd472b7bcb192019f7d53b7cea9441b41fb3addb703017671b41db790977b8",
    "orchard.auth-leaf": "8b1dd1f5eb913f7d065bea12e2e6fb55a0974286e0599b1cf1dccceaeb42cf66",
    "ironwood.auth-leaf": "83bd702b9532a4831b9d07b33efa6d7df6f9a0e34f188a89035d00a8c24f5a90",
    "orchard.txid": "16a9946d010da175cabb6530b10acca1dcdda5b06b3cbb3d5b875d9a05f4d832",
    "orchard.auth": "c2175c1e2aeba736e72f4a825a9208e04083959a1086fe5183e6cbf566024209",
    "ironwood.txid": "c501e5f85a08a8334000caa676a95cce885bfcbe9d3030d0b45b6011eea3d9af",
    "ironwood.auth": "57079939a115f14c962e5db9173f1a70b8655835343353d46ea0004b7a77e924",
    "coinbase.effects-leaf": "a0adf893950e0417b36dad17b792cd277b290e26065ad23f4ef523d1b7321beb",
    "coinbase.txid": "ffc21fc9295a9327feb4cb0df61b5dec60d86c4b5406bd0fccd6e23068d5cd97",
    "coinbase-signals.effects-leaf": "bed6bf7ec7a7404d88b97e77e7851278dfefc6b0b46da8d5c325919f7c28e26f",
    "coinbase-signals.txid": "b42c72631327dd0ecfa8693fb0779ee4f25a714e1f47b1abc3c6722d4cfa3798",
    "unknown-indexer.txid": "b1a4661808ea1b26b75a0ece31f05da78f413f0d6f675c805212294d0391f9f5",
    "unknown-indexer.auth": "63ffe5f3ffdecda1785d62fbcb0095b59c250c2916747f7bea373e0e9c4ea24e",
    "unknown-keys.txid": "8cd3f458c8286f3cf1c1cbda638a93d088f7f67f4afb5c6bf6e8466ba52782a5",
    "unknown-keys.auth": "3c5a403d2d8f734925f9a56a7a63049bfdc7b0d7673a1241556f268cb90be8e1",
}

# Python-generated outputs for the Rust preimage-only fixtures and for the
# encoding-only signature inputs. These are not additional Rust hex literals.
PREIMAGE_EXPECTED = {
    "multibyte-keys.txid": "3aebc6e631449253628c4ba994c530239d5fa817a5aa461cb325723b83bbe7e2",
    "multibyte-keys.auth": "232f0cd144b2c55d2c82c4b606175ae0112ee7fc08debaeaa7095f1c01f0b04d",
    "sapling-spend-only.txid": "29e7828e6f740bea08481a6f72de5c20b755845924fca45b82daad71fc136954",
    "sapling-spend-only.auth": "687e3af27cf0e631c16fd141f085c1c0e858dfa756b5d199d982641caf11b728",
    "sapling-output-only.txid": "0ff08b64de3c254fd6545f30d7e73baf97f1c72ee47e5b93a8353e3e25df9262",
    "sapling-output-only.auth": "ff39305034f480f5ee7a145fee3b5b590ab9d65ca0ed09f0dfe0b4227483aa53",
    "transparent-input-only.txid": "172067182fb1208ce86579b96a64256c2f8b41fd3c48d45ca9a294a2cf3f0960",
    "transparent-input-only.auth": "7ae8ca23121283304bbe0f3a0b45e6837045518f04f185192807833ae00fa04d",
    "transparent-output-only.txid": "0067178252b60e993d411ea9bbcc2dbc0915f324443b1395221273c0cd613c8e",
    "transparent-output-only.auth": "d3a128d379cd32a6ec49acb8e5da337ed38e80c068fa0e33e4baf2786867241a",
    "multi-bundle.txid": "ffada85b2084545b63ca8fa402bc81933b90b043997fc1dbd05ca1c05f90fa7d",
    "multi-bundle.auth": "634a2eccb48cfd2992cf12a1ff6c4e77983fa9e025bd81c12ff9ec1af889a5bd",
    "empty-pq-lists.pq-effects": "454212529eb8d49edf5fe3c9fcb451054459502ccf3f5b9cc94a9129ddb33740",
    "empty-pq-lists.pq-spent-outputs": "a75ca9c4c29a38765ce37eeae16602daa650c1b1e89c2b08373602761da37aa9",
    "transparent-pq.pq-effects": "4b1b095792af73002dfa239d9943e806a3e8ac9de36d1142dc60968a42573ebd",
    "transparent-pq.effects-leaf": "666b0bcac903d0a7cf6af1e56beb1b01824bdbdaff5ea3c9d6cc9e096b2f943a",
    "transparent-pq.auth-leaf": "f7861df671baae074dab23bcb01ab0b22acf1817102a82b112167c6ed7297799",
    "transparent-pq.txid": "40956947001cfe0546e34f3d889a124fa318b06b193ca54315936f29027b5447",
    "transparent-pq.auth": "8028651138d97cd5d512801bc369dcbacc3063ed03b59c29e1d42d2afa33d18c",
    "transparent-pq-only.effects-leaf": "8e0d71e43ad998b79ddcf6ed45393ebd326ac6e3c3783284f7dd1e161b5ac5d9",
    "transparent-pq-only.auth-leaf": "c301bef1e8bd2b6d90dc7a4320d58ebd93a1ea1a69619664256e2e096d43704a",
    "transparent-pq-only.txid": "0fc73cfffea6597083bb746bb6ef17d14aea2c4a475d99a5fa7a620e100d2b44",
    "transparent-pq-only.auth": "32165153e9db3357ae72be34f9f6151df761ed236bc702d5539d6078628dadb3",
    "signature-no-inputs.sapling-binding": "b10649e71abb9ffab4d39a42f38f8f70e4825d28d4bb006787892659f31547cc",
    "signature-no-inputs.ironwood-binding": "ae49c13b75b149ec95aa29c401579a9c488d6627ef14d0ec694b8c212ce534b9",
    "signature-encoding.transparent-0": "c9f2641f157234b23df2154179f683fda45ac94356f5723499c772907b648e8b",
    "signature-encoding.transparent-1": "df11d889ca170623ce92d0434d817321fe4e998e6232393b57b9de4cebb26ede",
    "signature-encoding.sapling-spend-0": "44afbd8dc4096e3261bd7336e855544ddcb2486edd457564666fec9349687473",
    "signature-encoding.sapling-spend-1": "6d901d37bfd85097ab8d2d0f43eec4c35dd3cfb4c34f971d0cc337f6170ba37a",
    "signature-encoding.sapling-binding": "4b5b1eb8c99f393bc106c783184a99a065b25e8fcc93181337d107a28c0c2e6f",
    "signature-encoding.orchard-action-0": "6ffa98357c12f92a6acbf3ff5971aa2bf89871d8f2dedf1f222a4c426a34403e",
    "signature-encoding.orchard-action-1": "ce7ac6dda801fefbd615e1b92ed492f712274764a37ad1997d9f48d89e74d25f",
    "signature-encoding.orchard-binding": "1ae55bef06381479ef4b1bbde15e4329ca9fd77b053ff7f4990fed13b7e862dd",
    "signature-encoding.ironwood-action-0": "aca842ebaa39d9f49bf05e6d1fe0bb6d12e7e8ab8dc98cdef68c14fa10df4685",
    "signature-encoding.ironwood-action-1": "29f5b693b8684016316fd80ddfdc23ccf70548373f42e1db987e063549ba3b44",
    "signature-encoding.ironwood-binding": "7dad48feace1e72dcd6b4740f6dbe78ce84a833be2bec7d75fc1917d401e44c7",
}

# Existing Rust S.1–S.7 expectations, checked using the mixed fixture's S.2 input.
SIGNATURE_EXPECTED = {
    "transparent-0": "80b571b2cd049fea9ddc5cd1eed6b5aa176c1ca799546de01bfbf1c688bfdbc1",
    "transparent-1": "c5fa8751bfa1a77097d1419a949d8aa28c406e08bd446b04e742820f19151e39",
    "sapling-spend-0": "70e6b071578be0a0dd0b6edfd6af09da548b37790eb543d606e9067ce88bda6e",
    "sapling-spend-1": "a5717d03998e956683dbffe36e1c143acfa756d160ab82a097264dabd9572b2c",
    "sapling-binding": "653a4a1ccec4b945698aece9ccf7b334131b79c98346121903b117d8d91a18ac",
    "orchard-action-0": "91212e2f1dfb3d5ad8552f14eeb3ae50571d4deae5f80052397c78c09c1c6d5a",
    "orchard-action-1": "512bf896b8798f25a8f65da0144bf3e096a8434021c1785de1cde294a0ea1579",
    "orchard-binding": "ea9179b67220dfb3a56b9a945b15a26f34f4811be6e284ef76edfa5d0e61a32a",
    "ironwood-action-0": "95a0738938007080b245fce5d151674e857d956eabc438583ee2787f695e9a40",
    "ironwood-action-1": "0c06d091db87e4a32c756e8798315063c743ef808a4438f484e0b205f62ed52c",
    "ironwood-binding": "7d43e50d87196514b0cca032e08ee81a569613c61ce5eea7854afd02c7a17b3f",
}

# Existing sighash.rs context_tests::v7_null_prevout_commits_input_amounts_and_scripts
# expectations; S.2 is recomputed from the explicit envelope, not supplied.
NULL_PREVOUT_EXPECTED = {
    "signature-null-prevout.txid-input": "52382f46b4db411df04ebc78b1f165a189251824ad4a9ddcf8c1e2de852efd4a",
    "signature-null-prevout.amounts": "159131ef4b3c5ecf0a3af9e77cf3413e82d1a8c7316456f76c31228a382420b6",
    "signature-null-prevout.scriptpubkeys": "7483749f88de7959e1b406eb5064410a2324b83bf1f51d17e1cb7e8b5c3038de",
    "signature-null-prevout.sapling-binding": "5a12d17d9a1e3a9607c997510693dc8aceb63a8882ebeb30ea0a5b7aa561f7dd",
}


def check_expected(generated, expected):
    for name, wanted in expected.items():
        actual = generated[name]
        if actual != wanted:
            raise ValueError(f"{name}: expected {wanted}, generated {actual}")


def signature_fixture(txid_hex):
    """Diagnostic S.2 override; malformed inputs are rejected before hashing."""
    txid = bytes.fromhex(txid_hex)
    if len(txid) != HASH_SIZE:
        raise ValueError("signature txid must be exactly 32 bytes")
    values, scripts, _, contexts = signature_contexts()
    return signature_vectors(txid, values, scripts, contexts)


def checked_nodes(fixtures):
    """Check frozen answers without inspecting any consumer's source files."""
    expected = {
        **EXPECTED,
        **PREIMAGE_EXPECTED,
        **NULL_PREVOUT_EXPECTED,
        **{f"signature-mixed.{name}": digest
           for name, digest in SIGNATURE_EXPECTED.items()},
    }
    generated = {
        f"{fixture}.{node}": digest.hex()
        for fixture, nodes in fixtures.items() for node, digest in nodes.items()
    }
    check_expected(generated, expected)
    return [
        {"name": name, "digest": bytes.fromhex(digest)}
        for name, digest in sorted(generated.items())
    ]


def main():
    args = render_args()
    render_tv(
        args,
        "zcash_test_vectors/zip_0248",
        (("name", "&'static str"), ("digest", "[u8; 32]")),
        checked_nodes(generate()),
    )


if __name__ == "__main__":
    main()
