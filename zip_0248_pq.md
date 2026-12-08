# ZIP 248 post-quantum transparent corpus

The reference is `zakura-core/common` at
[`704335f47d9d1a59b2a75ecd437f2f2c35b0bc6b`](https://github.com/zakura-core/common/tree/704335f47d9d1a59b2a75ecd437f2f2c35b0bc6b).

`zcash_test_vectors/zip_0248_data/pq/{oracle.py,pq_vectors.rs}` are unmodified
copies of its `scripts/zip248/oracle.py` and
`crates/zcash_primitives/src/transaction/v7/tests/pq_vectors.rs`. They are
distributed under the accompanying Apache-2.0 license and copyright notice.
Generation checks their SHA-256 checksums first.

```sh
python3 -m zcash_test_vectors.zip_0248_pq -t rust
python3 -m unittest discover -s tests -p test_zip_0248_pq.py
./regenerate.sh all zip_0248_pq
```

The corpus holds five v7 transactions with post-quantum (PQ) transparent inputs
and outputs, as zcash/zips#1518 at
`0a150a665ae03131999416af4b74490a6a3b7f04` defines them:

| Vector | Legacy inputs | Legacy outputs | PQ inputs | PQ outputs |
| --- | --- | --- | --- | --- |
| `LEGACY` | 1 | 2 | 0 | 0 |
| `MIXED` | 1 | 2 | 2 | 2 |
| `PQ_ONLY` | 0 | 0 | 2 | 2 |
| `PQ_OUTPUTS` | 1 | 0 | 0 | 2 |
| `COINBASE` | 0 | 0 | 0 | 1 |

The transactions use the assigned version group ID `0x8787A320` and the assigned
NU8 branch ID `0x42E13092`, so they need no adaptation. Generation recomputes each
transaction's identifier and authorizing data commitment with the reference oracle,
checks them against the pinned values, and emits the wire bytes with both digests.
The unit tests also check that `zip_0248.py`'s own transparent digests reproduce the
reference's PQ effects digest, transparent effects digest and transparent authorizing
data digest for the mixed vector.

The input scripts are fixed bytes, not valid spends. These are digest and encoding
checks, not signature verification or network compatibility evidence.
