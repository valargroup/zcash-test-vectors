"""Checks the pinned post-quantum (PQ) corpus without building Rust or using the network."""

import json
from pathlib import Path
import unittest
from unittest import mock

from zcash_test_vectors import zip_0248, zip_0248_pq as check


class PqCorpusTests(unittest.TestCase):
    def test_frozen_answers(self):
        generated = check.corpus()
        frozen = json.loads((Path(__file__).resolve().parent.parent /
                            "test-vectors/json/zip_0248_pq.json").read_text())
        self.assertEqual(len(frozen) - 2, len(check.VECTORS))
        for row, vector in zip(frozen[2:], generated):
            self.assertEqual(row[0], vector["name"])
            self.assertEqual(row[1], vector["tx"].hex())
            self.assertEqual(row[2], vector["txid"].hex())
            self.assertEqual(row[3], vector["auth_digest"].hex())
            self.assertEqual(row[4], vector["amounts"])
            self.assertEqual(row[5], [s.hex() for s in vector["script_pubkeys"]])
            self.assertEqual(row[6], [c.hex() for c in vector["pq_spent_outputs"]])
            self.assertEqual(row[7], vector["signature_labels"])
            self.assertEqual(row[8], [d.hex() for d in vector["signature_digests"]])

    def test_every_input_is_signed(self):
        for vector, (name, legacy_inputs, pq_inputs, *_) in zip(check.corpus(), check.VECTORS):
            with self.subTest(vector=name):
                labels = vector["signature_labels"].split(";") if legacy_inputs + pq_inputs else []
                self.assertEqual(
                    labels,
                    [f"t {i}" for i in range(legacy_inputs)]
                    + [f"pq {j}" for j in range(pq_inputs)],
                )
                self.assertEqual(len(vector["signature_digests"]), len(labels))

    def test_every_signature_digest_commits_to_the_pq_coins_spent(self):
        """Another value or commitment for a spent PQ coin, or the coins' values swapped,
        changes the digest of every legacy and PQ input of the mixed vector (S.4b)."""
        mixed = check.corpus()[1]
        self.assertEqual(mixed["name"], "MIXED")
        oracle = check.load_oracle()
        _, _, info = oracle.digests(mixed["tx"])
        payloads = dict((t, p) for t, _, p in info["effects"])
        inputs, _, pq, _, _, _ = oracle.transparent_effects(payloads[0])
        (value, fmt, scheme, commitment), other = check.PQ_COINS
        for changed in [
            [(value + 1, fmt, scheme, commitment), other],
            [(value, fmt, scheme, bytes([0x55]) * 32), other],
            [(other[0], fmt, scheme, commitment), (value,) + other[1:]],
        ]:
            with self.subTest(coins=changed):
                _, digests = check.signature_digests(
                    mixed["txid"], inputs, pq, mixed["amounts"], mixed["script_pubkeys"],
                    changed,
                )
                for got, honest in zip(digests, mixed["signature_digests"]):
                    self.assertNotEqual(got, honest)

    def test_a_changed_reference_is_refused(self):
        original = Path.read_bytes

        def changed(path):
            data = original(path)
            return data + b"\n" if path.name == "pq_vectors.rs" else data

        with mock.patch.object(Path, "read_bytes", changed):
            with self.assertRaisesRegex(ValueError, "pq_vectors.rs differs"):
                check.corpus()

    def test_the_mixed_vector_matches_this_generator(self):
        """This generator's own transparent digests reproduce the reference oracle's
        commitments to the mixed vector's PQ lists."""
        values = check.constants((check.ROOT / "pq/pq_vectors.rs").read_text())
        pq_inputs = [(zip_0248.outpoint(2, 5), 0xFFFFFFFE), (zip_0248.outpoint(3, 1), 0)]
        pq_outputs = [(400, 0, 1, zip_0248.repeat(0x11)), (600, 0, 1, zip_0248.repeat(0x22))]
        self.assertEqual(zip_0248.pq_effects(pq_inputs, pq_outputs).hex(),
                         values["PQ_EFFECTS_DIGEST"])
        self.assertEqual(
            zip_0248.transparent_effects(
                [(zip_0248.outpoint(1, 0), 0xFFFFFFFF)],
                [(300, b"\x52"), (200, b"\x53")],
                2_999_990,
                pq_inputs=pq_inputs,
                pq_outputs=pq_outputs,
            ).hex(),
            values["TRANSPARENT_EFFECTS_DIGEST"],
        )
        self.assertEqual(
            zip_0248.transparent_auth(
                [b"\x51"], [bytes.fromhex("02aabb0151"), bytes.fromhex("0151")]
            ).hex(),
            values["TRANSPARENT_AUTH_DIGEST"],
        )


if __name__ == "__main__":
    unittest.main()
