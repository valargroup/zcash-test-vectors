"""Tests for the vector generator; run with unittest discovery from scripts."""

import unittest
import json
import hashlib
from pathlib import Path
from unittest import mock

from zcash_test_vectors import zip_0248 as vectors

DATA = Path(vectors.__file__).parent / "zip_0248_data/signature_effects.txt"


class Zip248VectorsTests(unittest.TestCase):
    def test_assigned_version_group_id(self):
        assigned = int.from_bytes(hashlib.sha256(b"zip248").digest()[:4], "big")
        self.assertEqual(vectors.VERSION_GROUP_ID, assigned)
        self.assertEqual(vectors.header()[4:8], bytes.fromhex("20a38787"))

    def test_fixed_expectations(self):
        generated = {
            f"{fixture}.{node}": digest.hex()
            for fixture, nodes in vectors.generate().items()
            for node, digest in nodes.items()
        }
        vectors.check_expected(
            generated,
            {
                **vectors.EXPECTED,
                **vectors.PREIMAGE_EXPECTED,
                **vectors.NULL_PREVOUT_EXPECTED,
                **{f"signature-mixed.{name}": digest
                   for name, digest in vectors.SIGNATURE_EXPECTED.items()},
            },
        )

    def test_compact_size_boundaries(self):
        # Exact encodings at both sides of every compactSize width transition.
        for value, encoded in (
            (0, "00"),
            (252, "fc"),
            (253, "fdfd00"),
            (65535, "fdffff"),
            (65536, "fe00000100"),
            (4294967295, "feffffffff"),
            (4294967296, "ff0000000001000000"),
            (18446744073709551615, "ffffffffffffffffff"),
        ):
            with self.subTest(value=value):
                self.assertEqual(vectors.compact_size(value).hex(), encoded)
        for value in (-1, 18446744073709551616):
            with self.assertRaises(ValueError):
                vectors.compact_size(value)

    def test_header_has_four_fields_and_no_lock_time(self):
        self.assertEqual(
            vectors.header(),
            b"".join(vectors.le(value, 4) for value in (
                vectors.VERSION, vectors.VERSION_GROUP_ID,
                vectors.BRANCH_ID, vectors.EXPIRY_HEIGHT,
            )),
        )

    def test_coinbase_deposit_map_preimages(self):
        for deposits in ((), ((0, 31_250_000),), ((0, 20_000_000), (1, 11_250_000)),
                         ((253, 31_250_000),)):
            preimage = (
                vectors.le(123_456, 4) + vectors.le(312_500_000, 8)
                + vectors.compact_size(len(deposits))
                + b"".join(vectors.compact_size(i) + vectors.le(v, 8) for i, v in deposits)
                + b"\x05miner\x00"
            )
            self.assertEqual(vectors.coinbase(deposits=deposits),
                             vectors.h(b"ZTxIdCoinbasHash", preimage))
        self.assertNotEqual(vectors.coinbase(), vectors.coinbase(deposits=((1, 31_250_000),)))

    def test_transparent_lock_time_is_committed_only_with_inputs(self):
        lock_time = 0x01020304
        prevout = vectors.outpoint(1, 2)
        sequence = 3
        outputs = [(1000, b"\x51")]
        inputs = [(prevout, sequence)]
        expected = vectors.h(
            b"ZTxIdTranspaH_v7",
            vectors.h(b"ZTxIdPrevoutHash", prevout)
            + vectors.h(b"ZTxIdSequencHash", vectors.le(sequence, 4))
            + vectors.h(b"ZTxIdOutputsHash", vectors.le(1000, 8) + b"\x01\x51")
            + vectors.h(b"ZTxIdPqTrnspHash", b"\x00\x00")
            + vectors.le(lock_time, 4),
        )
        self.assertEqual(vectors.transparent_effects(inputs, outputs, lock_time), expected)
        self.assertNotEqual(expected, vectors.transparent_effects(inputs, outputs, 0))
        self.assertEqual(
            vectors.transparent_effects([], outputs, lock_time),
            vectors.transparent_effects([], outputs, 0),
        )
        # A PQ input alone also commits the lock time.
        pq_inputs = [(vectors.outpoint(5, 6), 7)]
        self.assertNotEqual(
            vectors.transparent_effects([], [], lock_time, pq_inputs=pq_inputs),
            vectors.transparent_effects([], [], 0, pq_inputs=pq_inputs),
        )

    def test_pq_effects_hash_the_serialized_lists(self):
        prevout = vectors.outpoint(5, 6)
        commitment = vectors.repeat(0x33)
        serialized = (
            b"\x01" + prevout + vectors.le(7, 4)
            + b"\x01" + vectors.le(700, 8) + b"\x00\x01" + commitment
        )
        self.assertEqual(
            vectors.pq_effects([(prevout, 7)], [(700, 0, 1, commitment)]),
            vectors.h(b"ZTxIdPqTrnspHash", serialized),
        )
        self.assertEqual(vectors.pq_effects([], []), vectors.h(b"ZTxIdPqTrnspHash", b"\x00\x00"))

    def test_pq_signature_context_layout(self):
        prevout = vectors.outpoint(5, 6)
        coin = (700, 0, 1, vectors.repeat(0x33))
        context = vectors.pq_context(prevout, coin, 7, 1)
        self.assertEqual(
            context,
            b"ZTxPqSigContext_" + prevout + vectors.le(700, 8) + b"\x00\x01"
            + vectors.repeat(0x33) + vectors.le(7, 4) + b"\x01\x00",
        )
        self.assertEqual(len(context), 16 + 36 + 42 + 4 + 2)

    def test_signature_digests_commit_to_the_spent_pq_coins(self):
        coins = [(700, 0, 1, vectors.repeat(0x33)), (800, 0, 1, vectors.repeat(0x44))]
        self.assertEqual(
            vectors.pq_spent_outputs(coins),
            vectors.h(b"ZTxPqSpentOutHsh", b"".join(vectors.pq_coin(*c) for c in coins)),
        )
        # The empty value given by zcash/zips#1518.
        self.assertEqual(
            vectors.pq_spent_outputs([]).hex(),
            "a75ca9c4c29a38765ce37eeae16602daa650c1b1e89c2b08373602761da37aa9",
        )
        txid = vectors.repeat(0x01)
        context = [("binding", 2, b"")]
        with_coins = vectors.signature_vectors(txid, [], [], context, coins)["binding"]
        self.assertEqual(
            with_coins,
            vectors.h(
                b"ZcashSigHash_v7_",
                b"\x00" + txid + vectors.h(b"ZTxTrAmountsHash") + vectors.h(b"ZTxTrScriptsHash")
                + vectors.pq_spent_outputs(coins) + b"\x02\x00",
            ),
        )
        self.assertNotEqual(with_coins, vectors.signature_vectors(txid, [], [], context)["binding"])

    def test_pq_auth_digest_follows_the_legacy_inputs(self):
        expected = vectors.h(
            b"ZTxAuthTransHash",
            vectors.SIGHASH_INFO + b"\x01\x51"
            + vectors.h(b"ZTxAuthPqTrnHash", vectors.SIGHASH_INFO + b"\x01\x71"),
        )
        self.assertEqual(vectors.transparent_auth([b"\x51"], [b"\x71"]), expected)
        self.assertEqual(
            vectors.transparent_auth([b"\x51"]),
            vectors.h(
                b"ZTxAuthTransHash",
                vectors.SIGHASH_INFO + b"\x01\x51" + vectors.h(b"ZTxAuthPqTrnHash"),
            ),
        )

    def test_named_mismatch_is_not_an_assert(self):
        # This validation must also run with Python's -O optimization.
        with self.assertRaisesRegex(ValueError, "example: expected aa, generated bb"):
            vectors.check_expected({"example": "bb"}, {"example": "aa"})

    def test_named_output_inventory(self):
        nodes = vectors.checked_nodes(vectors.generate())
        self.assertEqual(len(nodes), 170)
        self.assertEqual(len({node["name"] for node in nodes}), len(nodes))
        self.assertTrue(all(len(node["digest"]) == vectors.HASH_SIZE for node in nodes))
        frozen = json.loads((Path(vectors.__file__).parent.parent /
                            "test-vectors/json/zip_0248.json").read_text())
        self.assertEqual(frozen[2:], [[n["name"], n["digest"].hex()] for n in nodes])

    def test_signature_encoding_fixture_uses_a_different_txid(self):
        # The reproducible encoding fixture has a different S.2 input.
        generated = vectors.generate()["signature-encoding"]
        for name, expected in vectors.SIGNATURE_EXPECTED.items():
            with self.subTest(name=name):
                self.assertNotEqual(generated[name].hex(), expected)

    def test_seeded_signature_input_reproduces_existing_constants(self):
        generated = vectors.generate()["signature-mixed"]
        self.assertEqual(generated["txid-input"], vectors.mixed_signature_txid())
        for name, expected in vectors.SIGNATURE_EXPECTED.items():
            with self.subTest(name=name):
                self.assertEqual(generated[name].hex(), expected)

    def test_mixed_signature_txid_commits_to_explicit_shielded_fields(self):
        expected = vectors.mixed_signature_txid()
        original = DATA.read_text()
        # Change the first Sapling spend's cv, retaining counts and field lengths.
        prefix = "sapling="
        offset = len(prefix) + 2
        changed = original[:offset] + ("0" if original[offset] != "0" else "1") + original[offset + 1:]
        with mock.patch.object(Path, "read_text", return_value=changed):
            self.assertNotEqual(vectors.mixed_signature_txid(), expected)

    def test_null_prevout_fixture_matches_all_four_constants(self):
        generated = vectors.generate()["signature-null-prevout"]
        vectors.check_expected(
            {f"signature-null-prevout.{name}": digest.hex()
             for name, digest in generated.items()},
            vectors.NULL_PREVOUT_EXPECTED,
        )

    def test_wrong_signature_txid_fails(self):
        fixtures = vectors.generate()
        fixtures["signature-mixed"] = vectors.signature_fixture(bytes(32).hex())
        with self.assertRaisesRegex(ValueError, "signature-mixed.transparent-0: expected"):
            vectors.checked_nodes(fixtures)

    def test_invalid_signature_txid_is_rejected(self):
        for value in ("not-hex", "00"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                vectors.signature_fixture(value)


if __name__ == "__main__":
    unittest.main()
