"""Checks the pinned external digest corpus without building Rust or using the network."""

import unittest
import json
from pathlib import Path

from zcash_test_vectors import zip_0248_zakura as check


class ZakuraInteroperabilityTests(unittest.TestCase):
    def test_frozen_answers_and_adapted_corpus(self):
        generated, vectors, signatures = check.corpus()
        self.assertEqual(vectors, 5)
        self.assertEqual(signatures, 24)
        frozen = json.loads((Path(__file__).resolve().parent.parent /
                            "test-vectors/json/zip_0248_zakura.json").read_text())
        self.assertEqual(len(frozen) - 2, vectors)
        for row, vector in zip(frozen[2:], generated):
            self.assertEqual(row[0], vector["tx"].hex())
            self.assertEqual(row[1], vector["txid"].hex())
            self.assertEqual(row[2], vector["auth_digest"].hex())
            self.assertEqual(row[3], vector["amounts"])
            self.assertEqual(row[4], [s.hex() for s in vector["script_pubkeys"]])
            self.assertEqual(row[5], vector["signature_labels"])
            self.assertEqual(row[6], [d.hex() for d in vector["signature_digests"]])

    def test_bridge_adds_empty_pq_lists_and_moves_lock_time_only_for_inputs(self):
        source = check.load_oracle()
        current = check.current_draft_oracle()
        vectors = source.read_vectors(str(check.ROOT / "zakura/vectors.rs"))
        for vector in vectors:
            raw = bytes.fromhex(vector["tx"])
            old_header, _, deltas, effects, auth = source.parse(raw)
            adapted = check.bridge(source, raw)
            header, branch, new_deltas, new_effects, new_auth = current.parse(adapted)
            self.assertEqual(len(header), 16)
            self.assertEqual(branch, check.BRANCH_ID)
            self.assertEqual(new_deltas, deltas)
            self.assertEqual(new_auth, auth)
            for (kind, variant, old), (new_kind, new_variant, new) in zip(effects, new_effects):
                self.assertEqual((kind, variant), (new_kind, new_variant))
                has_inputs = kind == 0 and bool(source.transparent_effects(old)[0])
                if kind == 1:
                    value = int.from_bytes(old[12:20], "little")
                    deposits = b"\x01\x00" + old[12:20] if value else b"\x00"
                    self.assertEqual(new, old[:12] + deposits + old[20:])
                elif kind == 0:
                    lock_time = old_header[12:16] if has_inputs else b""
                    self.assertEqual(new, old + check.EMPTY_PQ_LISTS + lock_time)
                else:
                    self.assertEqual(new, old)


if __name__ == "__main__":
    unittest.main()
