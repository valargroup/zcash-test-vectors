# ZIP 248 interoperability checks

The reference is `zakura-core/common` at
[`a50463f481bccb8eff0ac2429bb206293f22174d`](https://github.com/zakura-core/common/tree/a50463f481bccb8eff0ac2429bb206293f22174d).

`zcash_test_vectors/zip_0248_data/zakura/{oracle.py,vectors.rs}` are unmodified copies of its
`scripts/zip248/oracle.py` and
`crates/zcash_primitives/src/transaction/v7/tests/vectors.rs`.
They are distributed under the accompanying Apache-2.0 license and copyright
notice. Their SHA-256 checksums are verified before generation.

## Offline corpus checks

```sh
python3 -m zcash_test_vectors.zip_0248_zakura -t rust
python3 -m unittest discover -s tests -p test_zip_0248_zakura.py
./regenerate.sh all zip_0248_zakura
```

Generation first validates all five original vectors, including their 24
signature digests, against the unmodified reference oracle. Adapted expectations
come from that oracle with explicitly isolated draft adjustments. Each generated
row retains wire bytes, txid, authorizing commitment, prevout amounts/scripts,
signature-context labels and all signature digests. Labels are semicolon-separated
and correspond positionally to the digest list. Tests compare all fields with the
checked-in JSON output.

The revisions do not have the same wire format. The adaptation follows
`zcash/zips` revision `d9a4404fa35331f41c07dba34a0cd7aabad74dc2`.
The adapter:

- substitutes the assigned ZIP 248 version-group ID `0x8787A320` and local
  test branch ID `0xfffffffb`;
- appends empty post-quantum (PQ) input and output lists (two zero counts) to
  transparent effecting data, and commits their digest (`ZTxIdPqTrnspHash`) and the
  digest of no PQ authorizing data (`ZTxAuthPqTrnHash`), following zcash/zips#1518
  at `0a150a665ae03131999416af4b74490a6a3b7f04`;
- moves lock time out of the common header and into transparent effecting data,
  after the PQ lists, exactly when transparent inputs exist;
- includes S.4b, the digest of no spent PQ coins, in every signature digest;
- uses `ZTxIdHeadersH_v7` and `ZTxIdTranspaH_v7`.
- translates the scalar coinbase deposit into an empty map when zero, or a
  single deposit into lockbox identifier 0 otherwise; the coinbase hash domain
  remains `ZTxIdCoinbasHash`.

Non-coinbase bundle payloads apart from transparent lock time, value deltas,
authorizing bytes, previous-output values,
scripts, and signature positions are preserved. The frozen proofs and signatures
are not valid; these are digest and structural/transaction-local checks, not proof
verification or network compatibility evidence.

## Live implementation and interpreter checks

The separate live Rust checks are maintained in `zcash/librustzcash` under
`scripts/zip248_interop/rust/`. That unpublished test crate requires Rust 1.97 or newer because the
pinned Zakura crates require it. It has its own lockfile and does not change the
consumer's MSRV or production dependencies. Its first build fetches the pinned
reference crates.

It compares our bundle commitments with Zakura's native implementations by
supplying our digests to its envelope combiner. For transparent effects, it
compares the unchanged prevout, sequence, and output digests through the reference
draft's transparent root. It compares all authorizing bundle digests directly.
Coinbase comparison uses an explicit projection back to the reference's scalar
format; the new deposit-map commitment is checked against the adapted Python
oracle, not claimed as direct interoperability with the old implementation.
Zakura's native roots must also match its original frozen expectations.
Both validators must accept every source vector and reject matching mutations for
null prevouts, disabled Orchard-family bundles, coinbase Orchard actions, and
transparent output accounting.

The interpreter tests cover failed checks followed by `NOT`, skipped multisig
signatures, both `VERIFY` opcodes, P2SH, empty signatures, dummy elements, and
unexecuted branches. An additional test verifies a real transparent transaction
signed by our builder, then changes only its ECDSA hash-type byte: Zakura's
interpreter accepts the signature without the v7 flag and rejects it with
`SigHashAllOnly`.

The dedicated ZIP 248 interoperability workflow runs these live checks on relevant
pull requests and can also be started manually.

These tests exercise the consumer's script-enforcement responsibility using
Zakura's interpreter. They do not add that flag to the production `zcash_script`
dependency, and do not make `TransactionBytes::validate_v7` execute scripts.
