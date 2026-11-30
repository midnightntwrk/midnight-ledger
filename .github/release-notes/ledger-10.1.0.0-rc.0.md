# ledger 10.1.0.0-rc.0

## Metadata

- **Release type**: major
  The ledger epoch moves from 9 to 10, and `midnight-ledger-v10`, `midnight-zswap` 10.0.0, the `onchain-*` crates 5.0.0, `midnight-storage` 4.0.0, `midnight-transient-crypto` 4.0.0 and `midnight-coin-structure` 4.0.0 are new major versions. The wasm packages and the proof server carry the `-rc.0` suffix.
- **Date**: 2026-11-30
- **Sister-line note**: This release is on the `ledger-10` hard-fork line. Mainnet runs the `ledger-9` line; operators there should track ledger 9.1.0.2 instead.
- **Environment**: Not deployed yet
- **Released artifact(s)**: the npm packages `@midnightntwrk/ledger-v10` and `@midnightntwrk/onchain-runtime-v5` under the `rc` dist-tag, the proof server image, and isolated git tags for the Rust crates, listed under Artifacts below.
- **Component class**: `core/infra`
- **Upgrade scope**: binary + runtime (hard fork)
- **Reset required**: No
- **Governance action required**: Yes

## High-level summary

Ledger 10.1.0.0-rc.0 is the first release candidate of the ledger 10 hard fork, following `10.1.0.0-alpha.1`. This is a pre-release build, not yet deployed to any network; it is not a production release.

Ledger 10 moves proving to `midnight-zk-stdlib` 3, whose keys and proofs do not carry over from ledger 9, and lets a circuit verify another proof inside itself through the new ZKIR `verify_proof` and `inner_proof` instructions. The built-in Zswap and Dust circuits are now compiled from Compact and verified as ZKIR v4. Contracts deployed on ledger 9 keep their verifier keys in a slot of their own and stay callable.

`midnight-storage` 4.0.0 builds Merkle Patricia tries in a canonical shape, so ledger and contract state can differ in structure and hash from what ledger 9 builds, and existing chain state must pass through the ledger 9 to 10 state translation. A new `ProtocolMint` system transaction mints coins of protocol-derived token types.

Almost every serialized tag that holds a proof, a contract operation or a system transaction moves to a new version, so data written by ledger 10 is not readable by ledger 9 tooling.

## Audience

- Node developers integrating the ledger 10 hard fork and its state translation.
- Developers using the ledger WASM bindings, in particular wallets and DApps that spend contract-owned coins or build proving payloads.
- Proof server operators and clients of its `/prove-tx` endpoint, which is removed.
- Integrators who depend on the ledger Rust crates.

## Dependencies

- `midnight-zk-stdlib` 3.0.0-rc.2, `midnight-circuits` 8.0.0-rc.2, `midnight-proofs` 0.9.0-rc.2 and `midnight-curves` 0.4.0-rc.2 are resolved from the `midnight-zk-stdlib-v3.0.0-rc.2` git tag; they are not on crates.io.
- ZKIR v4, `midnight-zkir` 4.0.0-rc.1, is resolved from the `zkir-4.0.0-rc.1` git tag of the `midnight-zkir` repository; ZKIR v2 2.2.0 and v3 3.2.1 come from crates.io.
- The built-in circuits are compiled by `compactc` 0.36.1.
- Nodes need the ledger 9 to 10 state translation to canonicalise existing state.

## Tested-with versions

Build pins, not QA-verified: read from the release branch.

| Component | Tested-with version |
| --- | --- |
| `midnight-zk-stdlib` | `3.0.0-rc.2` |
| `midnight-circuits` | `8.0.0-rc.2` |
| `midnight-zkir`, ZKIR v4 | `4.0.0-rc.1` |
| `midnight-zkir`, ZKIR v3 | `3.2.1` |
| `compactc` | `0.36.1` |

## Test evidence

- **Test evidence**: Pending

## Deployment information

- **Upgrade scope**: binary + runtime: ledger 10 is a hard fork, shipped with a node release and enacted on chain
- **Reset required**: No. Existing state passes through the ledger 9 to 10 state translation rather than a reset
- **Governance action required**: Yes. The hard fork is enacted on chain
- **Downtime / coordination**: coordinated with the hard fork

## Artifacts

Packages on npm, under the `rc` dist-tag:

- `@midnightntwrk/ledger-v10` 1.0.0-rc.0
- `@midnightntwrk/onchain-runtime-v5` 5.0.0-rc.0

Proof server: `midnightntwrk/proof-server` 10.0.0-rc.0.

Rust crates are not published to crates.io for a release candidate. Patch them from these isolated git tags:

- `midnight-ledger-v10` 1.0.0: `crate-ledger-10.1.0.0-rc.0`
- `midnight-zswap` 10.0.0: `zswap-10.0.0-rc.0`
- `midnight-onchain-runtime` 5.0.0: `crate-onchain-runtime-5.0.0-rc.0`
- `midnight-onchain-state` 5.0.0: `onchain-state-5.0.0-rc.0`
- `midnight-onchain-vm` 5.0.0: `onchain-vm-5.0.0-rc.0`
- `midnight-storage` 4.0.0: `storage-4.0.0-rc.0`
- `midnight-storage-core` 1.3.0: `storage-core-1.3.0-rc.0`
- `midnight-transient-crypto` 4.0.0: `transient-crypto-4.0.0-rc.1`
- `midnight-coin-structure` 4.0.0: `coin-structure-4.0.0-rc.0`
- `midnight-ledger-static` 11.0.0: `static-11.0.0-rc.0`

```toml
[patch.crates-io]
midnight-ledger-v10 = { git = "https://github.com/midnightntwrk/midnight-ledger", tag = "crate-ledger-10.1.0.0-rc.0" }
midnight-zswap = { git = "https://github.com/midnightntwrk/midnight-ledger", tag = "zswap-10.0.0-rc.0" }
midnight-onchain-runtime = { git = "https://github.com/midnightntwrk/midnight-ledger", tag = "crate-onchain-runtime-5.0.0-rc.0" }
midnight-onchain-state = { git = "https://github.com/midnightntwrk/midnight-ledger", tag = "onchain-state-5.0.0-rc.0" }
midnight-onchain-vm = { git = "https://github.com/midnightntwrk/midnight-ledger", tag = "onchain-vm-5.0.0-rc.0" }
midnight-storage = { git = "https://github.com/midnightntwrk/midnight-ledger", tag = "storage-4.0.0-rc.0" }
midnight-storage-core = { git = "https://github.com/midnightntwrk/midnight-ledger", tag = "storage-core-1.3.0-rc.0" }
midnight-transient-crypto = { git = "https://github.com/midnightntwrk/midnight-ledger", tag = "transient-crypto-4.0.0-rc.1" }
midnight-coin-structure = { git = "https://github.com/midnightntwrk/midnight-ledger", tag = "coin-structure-4.0.0-rc.0" }
midnight-ledger-static = { git = "https://github.com/midnightntwrk/midnight-ledger", tag = "static-11.0.0-rc.0" }
midnight-zk-stdlib = { git = "https://github.com/midnightntwrk/midnight-zk", tag = "midnight-zk-stdlib-v3.0.0-rc.2" }
midnight-circuits = { git = "https://github.com/midnightntwrk/midnight-zk", tag = "midnight-zk-stdlib-v3.0.0-rc.2" }
midnight-proofs = { git = "https://github.com/midnightntwrk/midnight-zk", tag = "midnight-zk-stdlib-v3.0.0-rc.2" }
midnight-curves = { git = "https://github.com/midnightntwrk/midnight-zk", tag = "midnight-zk-stdlib-v3.0.0-rc.2" }
```

`midnight-base-crypto` 1.1.1, `midnight-serialize` 1.2.1, `midnight-storage-macros` 1.0.1 and the macro crates are unchanged and resolve from crates.io.

## What changed

- Recursive proof verification: ZKIR gains `verify_proof` and `inner_proof`, proofs carry deferred accumulators, and preimages carry inner proof witnesses (#738).
- `midnight-transient-crypto` 4.0.0 moves to `midnight-zk-stdlib` 3 and bounds the number of deferred accumulators a verifier key accepts (#878).
- The proof kind markers get versioned tags (#877).
- `ContractOperation` keeps ledger 9 verifier keys in their own slot (#883).
- Ledger 10 proves circuits of every ZKIR version, and the proof server drops `/prove-tx` (#896).
- `SystemTransaction::ProtocolMint` (#921).
- The built-in Zswap and Dust circuits are built with `compactc` as ZKIR v4 (#927).
- `midnight-storage` 4.0.0 builds canonical Merkle Patricia tries (#914), and exposes the canonical extension builder for the state translation (#926).
- Contract-owned coins are spent from their `CoinInfo`, located in the tree by commitment (#833).
- `midnight-storage-core` 1.3.0 fixes `sp_cache` and reference-count leaks (#812) (#577) (#848), and exposes `StorageBackend::get_root_count` (#806).

## New features

### Recursive proof verification in ZKIR

- **Description**: ZKIR gains `verify_proof` and `inner_proof` instructions, so a circuit can verify another proof. `ProofPreimage` gains `inner_proofs`, one witness per `inner_proof` instruction in instruction order, and `proofDataIntoSerializedPreimage` in the wasm API takes the inner proofs a circuit consumes. A `DeferredAccumulator` is stored as the two points it collapses to, 96 bytes instead of 384, and a point off the curve or outside the prime-order subgroup is refused at deserialization.

### Protocol mints

- **Description**: `SystemTransaction::ProtocolMint` mints one shielded or unshielded coin of a token type derived from a protocol separator and an asset ID (`protocol_mint_token_type`). An unshielded mint is replay-protected for `global_ttl`.

### Proving every ZKIR version

- **Description**: `ledger::proving_versions` proves circuits of every ZKIR version. `IrMinorVersion::V1` marks an `IrSource` carrying `verify_proof_vks` and is the default; `V0` blobs keep their byte layout and still load.

### Storage and crypto APIs

- **Description**: `StorageBackend::get_root_count` returns a key's exact GC-root count, including pending in-memory updates. With `public-internal-structure`, `merkle_patricia_trie::canonical_extension` builds the canonical extension chain above a node. `MerkleTree::position_of_hashed_leaf` and `rposition_of_hashed_leaf` find a leaf's index by its hash, and `ParamsProver::write` writes parameters in the format `ParamsProver::read` reads.

## New features requiring configuration updates

None

## Improvements

### Merkle tree path search

- **Description**: the `MerkleTree::find_path_for_*` searches no longer list every leaf before comparing, and still return the lowest-indexed match.

### Built-in proof sizes

- **Description**: Zswap input and output proofs shrink from 4,835 to 4,519 bytes; Dust spend proofs grow from 2,915 to 2,967.

## Deprecations

None

## Breaking changes

### New proof system

- **What changed**: proving moves to `midnight-zk-stdlib` 3.0.0-rc.2 and `midnight-circuits` 8.0.0-rc.2. The prover key tag moves to `prover-key[v8]`, and a `VerifierKey` records how many deferred accumulators its proofs carry and rejects a proof carrying any other number. The built-in Zswap and Dust circuits are ZKIR v4, verified against `verifier-key[v8]` keys.
- **What breaks**: keys and proofs of the ledger 9 proof system do not carry over. `zswap::prove::zkir_v2::ZkirV2ProvingProvider` is removed.
- **Required actions**: regenerate keys and proofs with the new proof system. Prove the built-in Zswap circuits with `zswap::prove::zkir_v4::ZkirV4ProvingProvider`.

### Serialized tags

- **What changed**: `Proof` moves to `proof[v6]`, `ProofPreimage` to `proof-preimage[v2]`, ZKIR's `Instruction` to `ir-instruction[v4]`, `SystemTransaction` to `system-transaction[v10]` and `ContractOperation` to `contract-operation[v7]`, with every tag containing a contract operation, among them `transaction[v13]`, `ledger-state[v19]` and `contract-state[v9]`. The proof kind markers move from `proof` to `proof-marker[v1]` and from `proof-preimage` to `proof-preimage-marker[v1]`, which renames every tag generic over the proof kind.
- **What breaks**: data serialized under the new tags is not readable by ledger 9 code, and code matching on the old tag strings stops matching.
- **Required actions**: update to the ledger 10 packages and crates together; `ProofVersioned` gains `V4` at discriminant 3, while `V2` and `V3` keep their exact bytes, so transactions already written still deserialize.

### Canonical tries

- **What changed**: `MerklePatriciaTrie` `insert`, `remove` and `prune` build canonical tries directly, and decoding rejects short extension chains unconditionally; `ALLOW_SHORT_EXTENSION_CHAINS` and the `scoped-tls` dependency are removed.
- **What breaks**: ledger and contract state can differ in structure and root hash from what `midnight-storage` 3.x builds from the same operations.
- **Required actions**: canonicalise existing chain state with the ledger 9 to 10 state translation.

### Contract operations with ledger 9 keys

- **What changed**: `ContractOperation` gets a third verifier key field. `v3` holds the `verifier-key[v7]` key of a contract deployed on ledger 9, and the new `v4` holds a `verifier-key[v8]` key. `ContractOperationVersion` and `ContractOperationVersionedVerifierKey` gain `V5` (`'v5'` in the JavaScript API) for `v4`. `ContractOperation.verifierKey` puts a key in the slot its tag names and returns the newest key the operation holds.
- **What breaks**: code that constructs or matches on `ContractOperation` fields and versions.
- **Required actions**: handle the `v4` slot and the `V5` version.

### Contract-owned coin inputs

- **What changed**: `zswap::Input::new_contract_owned` and `zswap::Transient::new_from_contract_owned_output` take a `CoinInfo` instead of a `QualifiedCoinInfo`, and the leaf is found in the tree by the coin's commitment. `Input::new_contract_owned` gains an optional `mt_index_hint`, and `OfferCreationFailed` gains `CommitmentNotInTree`. In the wasm API, `ZswapInput.newContractOwned` and `ZswapTransient.newFromContractOwnedOutput` take a `ShieldedCoinInfo`, and `newContractOwned` gains an optional trailing `mtIndex` hint.
- **What breaks**: Rust callers passing a `QualifiedCoinInfo`. In JavaScript the break is in the declared types only: a `QualifiedShieldedCoinInfo` is still accepted, and its `mt_index` is ignored.
- **Required actions**: pass the coin's `CoinInfo` (`ShieldedCoinInfo` in JavaScript), optionally with the index as a hint.

### Proof server `/prove-tx` removed

- **What changed**: the proof server's deprecated `/prove-tx` endpoint is removed, with `test_utilities::serialize_request_body` and `createProvingTransactionPayload` in the wasm API.
- **What breaks**: clients still calling `/prove-tx`.
- **Required actions**: use `/prove`, or `Transaction.prove` from JavaScript.

### Rust API changes

- **What changed**: `Proof(Vec<u8>)` becomes `Proof { bytes, accumulators }`, and `VerifierKey::mock_verify` takes the `Proof` alongside the statement. `VerifierKey::new` replaces `From<MidnightVK>`, and `DeferredAccumulator` exposes its two points as public fields while `new`, `to_accumulator` and `reconstruct_accumulator` become crate-private. `SystemTransactionError` gains `ZeroMintAmount` and `UtxoAlreadyPresent`. `midnight-coin-structure` 4.0.0 depends on `midnight-transient-crypto` 4.0.0. `storage-core`'s `test_helpers::read_sp_cache` returns `Option<Sp<T, D>>` instead of `Option<Arc<T>>`.
- **What breaks**: Rust code using these items, and exhaustive matches on `SystemTransactionError`.
- **Required actions**: update call sites, and patch every crate listed under Artifacts together so one copy of each resolves.

## Known issues

None

## Links and references

- **Engineering docs**: [CHANGELOG on the release branch](https://github.com/midnightntwrk/midnight-ledger/blob/a59a691c/CHANGELOG.md)

## Fixed defect list

The following defects were fixed in ledger 10.1.0.0-rc.0.

| Defect number | Description |
| --- | --- |
| [#878](https://github.com/midnightntwrk/midnight-ledger/pull/878) | Zswap verification accepted a proof carrying deferred accumulators. |
| [#927](https://github.com/midnightntwrk/midnight-ledger/pull/927) | An unproven transaction's size estimate under-counted contract call proofs, so fees paid before proving could fall short of the proven call. It now counts 5,392 bytes per call proof. |
| [#738](https://github.com/midnightntwrk/midnight-ledger/pull/738) | `zkir-wasm`'s `prove` and `check` converted a preimage for the v1 pipeline by re-deserializing the raw request bytes as the old preimage type. |
| [#833](https://github.com/midnightntwrk/midnight-ledger/pull/833) | `OfferCreationFailed`'s `InvalidIndex` and `Proving` messages read "write creating" instead of "while creating". |
| [#812](https://github.com/midnightntwrk/midnight-ledger/pull/812) | A failed `Sp::downcast` leaked a metadata reference count for its root, keeping the key out of reach of the garbage collector. |
| [#577](https://github.com/midnightntwrk/midnight-ledger/pull/577) | Dropping the last strong reference through an upcast `Sp<dyn Any + Send + Sync>` left its `sp_cache` entry behind, leaking a weak pointer. |
| [#848](https://github.com/midnightntwrk/midnight-ledger/pull/848) | `Sp::into_inner`, and a bare `Arc` escaping an `Sp`, each leaked an `sp_cache` entry. |
