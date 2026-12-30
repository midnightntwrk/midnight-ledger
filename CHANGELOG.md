All notable changes to `ledger`, `ledger-wasm` and `proof-server` are being
tracked here starting with 3.0.0-alpha.3. These packages are tracked together,
with `zswap` being tracked in [Changelog Zswap](./CHANGELOG_zswap.md).

# Change Log

## Unreleased (Ledger 10)

## Proof server 10.0.0-rc.2

- fix: `/prove` answers malformed V3 verifier keys with a 400 that says what is wrong with them. Some made the request panic and return a 500; the server itself kept running. `transient-crypto` 2.x and 3.x move to `2.2.1` and `3.1.1`, and 4.0.0 has the same check.

## Ledger 10.1.0.0-rc.2

## Proof server 10.0.0-rc.1

- chore: ZKIR v4, `midnight-zkir`, moves to `4.0.0-rc.2`, resolved from the `zkir-4.0.0-rc.2` git tag. An `inner_proof` instruction whose guard is off no longer takes a witness.

## Ledger 10.1.0.0-rc.0

- breaking: `zswap::Input::new_contract_owned` and `zswap::Transient::new_from_contract_owned_output` take a `CoinInfo` instead of a `QualifiedCoinInfo`. A contract-owned coin's leaf is located in the tree by the coin's commitment, since the contract address that completes it is public. `Input::new_contract_owned` gains an optional `mt_index_hint`, checked against the leaf's hash, so a wrong hint falls back to the search. `OfferCreationFailed` gains `CommitmentNotInTree` for a coin the tree does not hold.
- breaking: `ZswapInput.newContractOwned` and `ZswapTransient.newFromContractOwnedOutput` in `ledger-wasm` take a `ShieldedCoinInfo` instead of a `QualifiedShieldedCoinInfo`, and `newContractOwned` gains an optional trailing `mtIndex` hint. Breaking in the declared types only: a caller still passing a `QualifiedShieldedCoinInfo` keeps working, since it is assignable to `ShieldedCoinInfo` and its `mt_index` is ignored at runtime.
- fix: `OfferCreationFailed`'s messages for `InvalidIndex` and `Proving` read "while creating", not "write creating".
- breaking: `zswap` 10.0.0 depends on `storage` 4.0.0, whose `Map` and
  `HashMap` types appear in its public API. `storage` 4.0.0 builds canonical
  Merkle Patricia tries, so ledger state can differ in structure and hash from
  what `storage` 3.x builds. Existing chain state must be canonicalised by the
  ledger 10 state translation.
- feat: ZKIR gains `verify_proof` and `inner_proof` instructions.
- breaking: `Proof` wire format bumped to `proof[v6]`. The tuple struct `Proof(Vec<u8>)` becomes `Proof { bytes: Vec<u8>, accumulators: Vec<DeferredAccumulator> }`.
- feat: `DeferredAccumulator` carries a `verify_proof` instruction's deferred KZG accumulator as the two points it collapses to, rather than as its public-input field elements. The always-one side scalars are regenerated rather than stored, taking each accumulator from 384 bytes to 96, and a point off the curve or outside the prime-order subgroup is now refused when the proof is deserialized rather than after it verifies.
- breaking: `VerifierKey::mock_verify` now takes the `Proof` alongside the statement.
- breaking: `transient-crypto` bumped to `4.0.0`. 
- feat: `ProofPreimage` gains `inner_proofs`, a `Vec<InnerProofWitness>` holding one entry per `inner_proof` instruction, in instruction order. `preimage_to_v1` refuses a preimage carrying any, the v1 pipeline having no `verify_proof` to consume them.
- breaking: `ProofPreimage`'s tag moves to `proof-preimage[v2]`, and `ProofPreimageVersioned`'s to `proof-preimage-versioned[v2]`.
- breaking: `ProofVersioned` gains `V4(Proof)` at discriminant 3, carrying `proof[v6]`. `V2` and `V3` now hold `transient_crypto_2::proofs::Proof` and `transient_crypto_3::proofs::Proof`, which are the `proof[v5]` layout they always had on the wire, so every already-written transaction still deserializes. The `proof-versioned` tag is unchanged, since discriminants 1 and 2 keep their exact bytes.
- breaking: ZKIR's `Instruction` tag moves to `ir-instruction[v4]` for the two new variants.
- feat: `IrMinorVersion::V1` marks an `IrSource` carrying `verify_proof_vks`, and is now the default. `IrSource`'s `Serializable` is hand-written and branches on it, so `V0` blobs keep their exact byte layout and still load; serializing a `V0` that carries key material is an error rather than a silent drop.
- fix: `zkir-wasm`'s `prove` and `check` converted a preimage for the v1 pipeline by re-deserializing the raw request bytes as `transient_crypto_old::proofs::ProofPreimage`.
- fix: zswap proofs carrying deferred accumulators are rejected.
- breaking: the proof kind markers get versioned tags: `ProofMarker` moves from `proof` to `proof-marker[v1]`, and `ProofPreimageMarker` from `proof-preimage` to `proof-preimage-marker[v1]`. A type generic over the proof kind names the marker in its tag, so its proven and unproven tags move, for example `transaction[v12](signature[v2],proof,pedersen-schnorr[v1])` to `transaction[v12](signature[v2],proof-marker[v1],pedersen-schnorr[v1])`. A marker's version must be bumped whenever the bytes of its `Proof` or `LatestProof` change.
- chore: `tag_enforcement_test!` also runs for the proven and unproven kinds of `DustSpend`, `ContractCall` and `StandardTransaction`, the types that hold a proof directly, so a proof change that leaves the marker tags alone fails a test.
- breaking: `ContractOperation` gets a third verifier key field. `v3` holds the `verifier-key[v7]` key of a contract deployed on ledger 9, verified with `midnight-transient-crypto` 3.1, and the new `v4` holds the `verifier-key[v8]` key. `ContractOperationVersion` and `ContractOperationVersionedVerifierKey` gain `V5` (`'v5'` in the JavaScript API) for `v4`.
- breaking: the tag moves to `contract-operation[v7]`, and with it every tag that contains a contract operation, among them `transaction[v13]`, `ledger-state[v19]` and the intent signing envelopes.
- feat: `ledger::proving_versions` proves circuits of every ZKIR version.
- breaking: the proof server's deprecated `/prove-tx` endpoint is removed, with `test_utilities::serialize_request_body` and `createProvingTransactionPayload` in the wasm API. Use `/prove`, or `Transaction.prove` from JavaScript.
- feat: `SystemTransaction::ProtocolMint` mints one shielded or unshielded coin of a token type the ledger derives from a protocol separator and an asset ID (`protocol_mint_token_type`). An unshielded mint is replay-protected for `global_ttl`.
- breaking: `SystemTransaction`'s tag moves to `system-transaction[v10]`, and `SystemTransactionError` gains `ZeroMintAmount` and `UtxoAlreadyPresent`.
- breaking: the built-in Zswap and Dust circuits move to ZKIR v4, verified against `verifier-key[v8]` keys. They are compiled from `zswap/zswap.compact` and `ledger/dust.compact` by `compactc` 0.36.1, which emits ZKIR v3, and retargeted to v4 by their version alone. Zswap input and output proofs shrink from 4,835 to 4,519 bytes, and Dust spend proofs grow from 2,915 to 2,967.
- fix: an unproven transaction's size estimate counts 5,392 bytes per contract call proof, the size of a `compactc`-compiled call's largest proof, up from the 4,835 of a Zswap input proof, so fees paid before proving cover the proven call. Transcript partitioning assumes calls' proofs of at least 2,912 bytes, the smallest a call can have.
- breaking: proving the built-in Zswap circuits needs a ZKIR v4 prover: `zswap::prove::zkir_v2::ZkirV2ProvingProvider` is removed, and `zswap::prove::zkir_v4::ZkirV4ProvingProvider` added. Zswap's `SPEND_VK`, `OUTPUT_VK` and `SIGN_VK` are `transient_crypto::proofs::VerifierKey`s.
- chore: `local-params` and `test-artifacts` compile the Compact sources with `compactc` again, replacing the precompiled ZKIR in `zkir-precompiles`. The test contracts now compile to ZKIR v3.
- fix: `ledger`, `onchain-state` and `proof-server` require `transient-crypto` 2.x at `^2.2.1` (as `transient-crypto-2`, also in `ledger-wasm`) and 3.x at `^3.1.1` (as `transient-crypto-3`), which reject malformed verifier keys instead of panicking.
- breaking: Dust decay starts at the later of the backing Night's spend time and the Dust UTXO's creation time, in `DustOutput::updated_value`, the circuit in `ledger/dust.compact` and `spec/dust.md`. A UTXO re-spent after its Night was spent no longer decays again over the time before its creation (midnight-ledger#911). This changes the Dust spend circuit and its verifier key, so it is a consensus change; the static data version moves to 12, and `dust/12` and `zswap/12` must be published.

## Unreleased (Ledger 9)

- fix: `ledger`, `ledger-wasm`, `zswap` and `onchain-state` require `transient-crypto` 2.x at `^2.2.1` (as `transient-crypto-old`), which rejects malformed V2 verifier keys instead of panicking.
- fix: proof-server image passes trailing `docker run` arguments to the server (`docker run <image> -v` now works; previously the `bash -c` entrypoint silently dropped them). The old `midnight-proof-server ...` command forms still work.
- feat: proof-server image sets `MIDNIGHT_PP=/var/cache/midnight/zk-params`; mount a volume there to skip the param download on restart.
- chore: zkir v3 (the external `midnight-zkir`) moves to `3.2.1`, now resolved from crates.io.
- chore: remove the vestigial in-tree `zkir-v3` and `zkir-v3-wasm` crates; zkir v3 lives in the separate `midnight-zkir` repository, which `test-artifacts` now takes its v3 `zkir` binary from.

## Ledger 9.1.0.2-rc.0

- note: alongside the `ledger` crate `1.0.2`, this release candidate ships
  `ledger-wasm` `1.0.2-rc.0`, `onchain-runtime-wasm` `4.0.2-rc.0` and the proof
  server `9.0.2-rc.0`, with `storage` `3.1.0` and `transient-crypto` `3.1.0`.
  Every other crate is unchanged from 9.1.0.1.
- fix: the wasm API deserializes contract state containing a non-canonical
  trie shape that `insert` produces in some cases, instead of rejecting it.
- feat: add `TransactionShape`, the counts of a transaction's non-call parts;
  `TransactionShape::for_calls` derives the balanced transaction's counts from
  the calls.
- feat: add `partition_transcripts_with_tx_shape` and `add_calls_with_tx_shape`
  to partition calls against the final transaction's part counts.
- feat: expose `TransactionShape` in the wasm API as a class obtained from
  `TransactionShape.forCalls`, with an optional `expectedTxShape` argument to
  `partitionTranscripts` and `Transaction.addCalls`.
- feat: for transcript partitioning, the predicted transaction size and the
  reserve are calculated from a mock transaction of the calls'
  `TransactionShape`; `add_calls` folds the Zswap parts it is given into the
  shape.
- fix: transcript partitioning sizes the guaranteed section against the
  predicted transaction's time-to-dismiss allowance,
  `max(min_time_to_dismiss, time_to_dismiss_per_byte * size)`, minus the
  reserve, instead of a floor the reserve could not lower.
- fix: transcript partitioning reserves every call's proof verification,
  including calls that end up fully fallible, and prices each by the call's own
  public inputs rather than its root call's.
- fix: `partition_transcripts` rehearses each call with the widest commitment
  tree indices the chain could assign, so a contract that stores a coin's
  `mt_index` declares enough written bytes. Clients rehearse with an output's
  ordinal in place of the index the chain assigns on inclusion; once the tree
  had grown, the real index took more bytes than the ordinal, and the node
  rejected the transaction for running out of gas budget.

## Ledger 9.1.0.1

- note: alongside the ledger crates, this release ships `ledger-wasm` `1.0.1`,
  `onchain-runtime-wasm` `4.0.1` and the proof server `9.0.1`. `zkir-wasm`
  and `zkir-v3-wasm` are unchanged from 9.1.0.0.
- security: transaction pricing and `well_formed` take time linear in the
  encoding, however storage nodes are shared. Previously a few hundred bytes
  repeating entries through shared subtrees could force exponential work
  before the fee check. Repeated entries are rejected first, then fees are
  computed, and only then do the checks that walk every entry run.
- security: committee signatures repeated in a transaction
  (`MalformedTransaction::RepeatedCommitteeSignature`) and dust registrations
  repeated in a transaction, compared without their signatures
  (`MalformedTransaction::RepeatedDustRegistration`), are rejected. Pricing
  rejects any repeated entry with `FeeCalculationError::RepeatedEntries`.
- security: contracts hold at most `MAX_CONTRACT_OPERATIONS` (256)
  operations. Larger deploys are malformed
  (`MalformedContractDeploy::TooManyOperations`), and maintenance updates
  exceeding the cap fail (`TransactionInvalid::ContractTooManyOperations`).
- security: each deploy is charged for its full state, through a walk bounded
  by the block's write and churn limits.
- security: the time to dismiss counts every path to a call's effects, and a
  call's public-input count includes its transcripts' program lengths.
- breaking: `Transaction::application_cost` and `Transaction::time_to_dismiss`
  take `&LedgerParameters` and return `Result<_, FeeCalculationError>`.
- breaking: `FeeCalculationError` gains `RepeatedEntries` and is
  `#[non_exhaustive]`.
- security: `zswap` offers verify each distinct input, output and transient
  once, however often sharing repeats it.
- security: price each segment's writes separately. Previously, the guaranteed
  and all fallible costs were summed before netting bytes written against bytes
  deleted, so a fallible transcript declaring deletions it never performs could
  offset the writes of segments that commit, lowering their fees and bypassing
  the block limit on net bytes written.
- fix: reject contract calls declaring more than `MAX_CALL_PUBLIC_INPUTS` public inputs, 
  bounding the allocation on paths where fee enforcement is disabled.
- breaking: `ContractCall::public_inputs` returns a `Result`, failing with
  `TooManyPublicInputs` instead of materializing more than
  `MAX_CALL_PUBLIC_INPUTS` field elements.
- fix: don't draw the illegal segment 0 for the `random` and `guaranteedOnly`
  segment specifiers in `addCalls`
- security: contract call transcripts declaring `compute_time` or `read_time`
  beyond the block limits are rejected as malformed, with the new
  `MalformedTransaction::TranscriptGasExceedsBlockLimits`. Previously a
  declaration of `2^63` ps or more was priced as zero compute, bypassing the
  block compute limit and the time-to-dismiss check.
- fix: `LedgerParameters::min_claimable_rewards` no longer drops to zero when a
  night/dust ratio between 0.5 and 1 overflows `FixedPoint` division.
- security: contract call transcripts listing `TokenType::Dust` in
  `unshielded_inputs` or `unshielded_outputs` are rejected as malformed, with
  the new `MalformedTransaction::ContractDustTransfer`. Previously a contract
  could absorb the surplus Dust balance credited by a registration's
  `allow_fee_payment`, while the registration still minted the full
  entitlement to the registrant.
- security: wallet event replay credits a Zswap output only if the recovered
  coin opens the event's commitment. Previously a valid output could pair a
  commitment with an unrelated ciphertext, so a wallet reported coins it could
  not spend, or overwrote the tree index of a coin it held. On-chain state was
  unaffected.
- security: `CardanoBridge` claims must claim at least
  `c_to_m_bridge_min_amount`, or the full, non-zero claimable balance, and
  otherwise fail with `TransactionInvalid::BridgeClaimTooSmall`. Previously
  zero-value claims passed validation without paying fees.
- security: a cached `idx` succeeds only on a path the run has already read.
  Placing persistent state in a new array, or overwriting a slot with `ins` or
  `rem`, previously let later cached reads skip their read charge.
- security: secret material is cleared more thoroughly. The hasher that
  derives coin keys from the wallet seed clears its state on drop, and Zswap
  preimage witness vectors are allocated at their exact size, so reallocation
  no longer leaves copies of the witness in freed memory.

## Ledger 9.1.0.0

First full release of the `ledger-9` line, promoting `9.1.0.0-rc.7`.

- fix: zkir-wasm `prove()` and `provingProvider().prove` apply
  `overwriteBindingInput` for `verifier-key[v6]` circuits, so in-process Dust
  spend proofs are no longer rejected with `InvalidDustSpendProof` (#832).
- chore: zkir v3 (the external `midnight-zkir`) moves to `3.2.0`.
- chore: zkir v2 resolves `midnight-transient-crypto` `2.2.0` from crates.io
  rather than a git tag.

## Ledger 9.1.0.0-rc.7

- fix: refine transcript gas accounting for transcripts that both write and
  delete state.
- breaking: require `midnight-circuits` 7.3.0 and `midnight-zk-stdlib` 2.4.0.
  This changes the verifier keys of zkir V2 circuits that use `hash_to_curve`,
  and of zkir v3 circuits that `encode` a Jubjub scalar. V0 and V1 keys are
  unchanged.
- chore: zkir v3 (the external `midnight-zkir`) moves to `3.2.0-rc.2`.
- chore: `zkir-wasm` moves to `2.2.0-rc.5`, skipping `2.2.0-rc.4` to match the
  `zkir` crate tag.
- chore: `base-crypto` moves to `k256` 0.14 and `signature` 3;
  `transient-crypto` no longer depends on either.

## Ledger 9.1.0.0-rc.6

Security patch, carrying the mainnet `8.1.3` release onto the `ledger-9` line.

- security: contract call transcripts must embed canonical field values, across
  `base-crypto`, `onchain-state` and `onchain-vm`. A `field` atom encoding
  `x + p` has the same proof public inputs as `x`, but the VM compares and
  hashes it differently; such values in `push`, `pushs` and `idx`-style path
  keys are now rejected. This narrows what is well-formed: an rc.6 node
  rejects contract calls an rc.5 node accepts. See the per-crate changelogs
  for the individual rules.
- security: `noop 0` in a contract call transcript is rejected as not
  normalized. It contributes no public inputs, but shifted `branch` and `jmp`
  targets.
- note: `onchain-vm`'s `Key::Value` and `Op::Push` now hold
  `AlignedValueChecked` in place of `AlignedValue`. Rust code constructing
  these directly must convert with `AlignedValueChecked::try_from`.

## Ledger 9.1.0.0-rc.5

Security patch, the `ledger-9` equivalent of the mainnet `8.1.2` release.
Internal dependency requirements are pinned to the new exact versions so that
consumers cannot resolve past the fix.

- security: hardening of low-level deserialization across `serialize`,
  `base-crypto`, `storage`, `onchain-state`, `onchain-vm` and
  `transient-crypto`. Encodings that are not canonical, and values violating
  their type's invariant, are now rejected rather than decoded. This narrows what
  deserializes: an rc.5 node rejects data an rc.4 node accepts. See the
  per-crate changelogs for the individual rules.
- fix: `DustParameters::time_to_cap` guards against a zero
  `generation_decay_rate` instead of dividing by zero.
- fix: Dust `seq` increments saturate.
- fix: Zswap binding randomness extraction no longer panics on a proof preimage
  with no witness to extract from.
- fix: delta accumulation in `normalize_deltas` saturates.
- fix: contract call cost accounting counts public inputs via
  `ContractCall::public_inputs_len`, with saturating arithmetic, rather than
  materializing the inputs to take their length.
- `storage` moves to `2.0.4` and `storage-core` to `1.2.2`, skipping the `2.0.3`
  and `1.2.1` numbers that `8.1.2` published from the `ledger-8` line.

## Ledger 9.1.0.0-rc.4

- fix: dust registration accounting moved to block time, rather than declared
  transaction time.

## Ledger 9.1.0.0-rc.3

- feat: replace `parallelism_factor` with free floating factors for validation-cost, guaranteed application cost, and fallible application cost, part of the parameters. These apply only to the compute cost, and the `validation_cost` function now has the pre-applied, unlike before.
- breaking: unify the construction of signing envelopes
- fix: remove `zkir-old` dependency — v1 verification now dispatches through `transient-crypto-old` directly
- fix: `ContractOperationVersionedVerifierKey::V3` and `V4` serialize independently (no longer share a match arm)
- feat: `IrInsert` / `IrRemove` wasm bindings with `IrBuf` support for IR field in contract operations
- feat: `lookup_key` exposed in ledger-wasm proving path, allowing the prover to use the correct key version
- feat: add explicit price floor, denominated in full blocks, and governed by
  ledger parameters.
- feat: add support for ECDSA signatures
- feat: add `UnlockToTreasury` system transaction, moving funds from the locked
  pool to the treasury.
- feat: expose the `contractLog` variant of `EventDetails` in the ledger-wasm
  matching the new on-chain event format.
- fix: correctly exclude the identity point during coin ciphertext decryption
- feat: `ContractOperation` extended with `v3` field for zk-stdlib v2 verifier keys
- feat: `ProofVersioned::V3` variant for proofs generated against zk-stdlib v2
- feat: `proof_verify` dynamically dispatches v1 or v2 verification based on
  proof version (V2 → `v1_verify`, V3 → current `vk.verify`)
- feat: `ContractOperationVersion::V4` / `ContractOperationVersionedVerifierKey::V4`
  for the new v3 verifier key field
- feat: zswap verification uses `v1_verify` for backwards-compatible v1 proofs
- feat: maintenance updates can insert and remove the IR of a contract operation
  via the `SingleUpdate::IrInsert` / `SingleUpdate::IrRemove` variants (exposed in
  ledger-wasm as `IrInsert` / `IrRemove`)

## Unreleased (8.2)

## Ledger 8.2.0-rc.1

- note: npm packages are now published under the `@midnightntwrk` scope (previously `@midnight-ntwrk`); update
  package.json dependencies accordingly
- feat: add `apply_guaranteed_only` and `GuaranteedApplyResult` for split-phase transaction execution with deferred
  event generation.
- feat: proof-server support for ZKIR 2.1
- fix: fix potential panic in MPT path removal, unlikely to be currently triggerable.
- fix: fix potential panic in bridge fee processing
- fix: address non-associativity of Dust event processing.
- fix: tighten cost heuristic, no longer being overly conservative, moving less transactions to the fallible section.
- fix: `communication_commitment` now hashes the value-only representation of its inputs.
- fix: garbage collect `night_indices`, and remove a potential panic in processing wallet state

## Ledger 8.1.3

Security patch. All bumps are patch-level so that the release reads as one, even
where an individual change carries wider semver implications; internal dependency
requirements are pinned to the new exact versions so that consumers cannot
resolve past the fix.

- security: contract call transcripts must embed canonical field values, across
  `base-crypto`, `onchain-state` and `onchain-vm`. A `field` atom encoding
  `x + p` has the same proof public inputs as `x`, but the VM compares and
  hashes it differently; such values in `push`, `pushs` and `idx`-style path
  keys are now rejected. This narrows what is well-formed: an 8.1.3 node
  rejects contract calls an 8.1.2 node accepts. See the per-crate changelogs
  for the individual rules.
- security: `noop 0` in a contract call transcript is rejected as not
  normalized. It contributes no public inputs, but shifted `branch` and `jmp`
  targets.
- note: `onchain-vm`'s `Key::Value` and `Op::Push` now hold
  `AlignedValueChecked` in place of `AlignedValue`. Rust code constructing
  these directly must convert with `AlignedValueChecked::try_from`.

## Ledger 8.1.2

Security patch. All bumps are patch-level so that the release reads as one, even
where an individual change carries wider semver implications; internal dependency
requirements are pinned to the new exact versions so that consumers cannot
resolve past the fix.

- security: hardening of low-level deserialization across `serialize`,
  `base-crypto`, `storage`, `onchain-state`, `onchain-vm` and
  `transient-crypto`. Encodings that are not canonical, and values violating
  their type's invariant, are now rejected rather than decoded. This narrows what
  deserializes: an 8.1.2 node rejects data an 8.1.1 node accepts. See the
  per-crate changelogs for the individual rules.
- fix: `DustParameters::time_to_cap` guards against a zero
  `generation_decay_rate` instead of dividing by zero.
- fix: Dust `seq` increments saturate.
- fix: Zswap binding randomness extraction no longer panics on a proof preimage
  with no witness to extract from.
- fix: delta accumulation in `normalize_deltas` saturates.
- fix: contract call cost accounting counts public inputs via
  `ContractCall::public_inputs_len`, with saturating arithmetic, rather than
  materializing the inputs to take their length.

## Ledger 8.1.1

- note: npm packages are now published under the `@midnightntwrk` scope (previously `@midnight-ntwrk`); update
  package.json dependencies accordingly
- add array tests

## 8.1.0

- feat: expose finer-grained control for the wallet in wasm bindings.
- feat: expose event contents to the extent that they are useful to the wallet in wasm bindings.
- breaking: fix Zswap root retention period to match spec - global TTL param instead of hardcoded 1 hour;
- breaking: adjust Zswap Ledger state API to take retention duration in the `post_block_update` hook

## 8.0.3

- fix: various fixed to transcript partioning:
  - correct accounting of unshielded inputs and outputs to not be declared as gas use
  - account for proof verification time for processing budget
  - use the smaller of the possible proof sizes as the base for the budget
- fix: correctly retarget newly added Zswap parts when using `addCalls`

## 8.0.2

- fix: removed `gc` call from within `swizzle_to_db` in `test-utilities`

## 8.0.1

- breaking: fix: correctly compute change for Dust spent during registration
- breaking: fix: merkle tree canonicity
- feat: add last block time context variable
- fix: log non-proof-erased tx hashes
- fix: resolve non-determinism and not-to-spec iteration order in sequencing
  check.
- feat: add `with_genesis_settings` ledger state constructor, that allows providing
  initial parameters, and initial pool value allocations
- bugfix: remove accidental structured logging of the full ledger state in some places
- feat: pull in `storage-core` fix, lazy loading of embedded small nodes
- feat: re-add `ZswapLocalState.applyFailed`, along with a new `ZswapLocalState.revertTransaction`
  that applies every offer in a transaction as failed.
- feat: proof server built natively on Arm
- fix: Change divide-by-zero in `dust.rs` from panic to error

## 7.0.0

- breaking: pull in breaking proof-system changes
- breaking: disable system transactions accessing the treasury until treasury
  governance is in place
- fix: bug in JS handling of `undefined` returned by a `ProvingProvider`'s
  `check` method.
- feat: add `replayEventsWithChanges` on `ZswapLocalState` and `DustLocalState`,
  returning `ZswapLocalStateWithChanges` and `DustLocalStateWithChanges` with
  `ZswapStateChanges` and `DustStateChanges` (received and spent coins or UTXOs
  per event). Exposed via wasm.
- fix: fix non-determinism in processing smart-contract GC.

## 6.2.0

- Remove special-casing of validation behaviour depending on the
  `test-utilities` feature being present.
- Change ledger `DustSpendError::BackingNightNotFound`, `ZswapPreimageEvidence::Ciphertext`,
  `EventDetails::ParamChange`, and `ContractAction::Deploy` enum variants to hold their
  data values on the heap (to reduce Enum sizes), i.e. these variants are now defined as
  `BackingNightNotFound(Box<QualifiedDustOutput>)`, `Ciphertext(Box<CoinCiphertext>)`,
  `ParamChange(Sp<LedgerParameters, D>)` and `Deploy(Sp<ContractDeploy<D>, D>)` respectively.
- Change ledger-wasm `ZswapTransientTypes::UnprovenTransient` enum variant to hold its
  data value on the heap (to reduce Enum size), i.e. this variant is now defined as:
  `UnprovenTransient(Box<zswap::Transient<ProofPreimage, InMemoryDB>>)`.
- fix: correctly rehash generation Merkle tree on cNgD processing.
- Pulled in updates to `midnight-zk`
- bugfix: various fixes for `ClaimRewardsTransaction`
- bugfix: updated pricing structure w/ overall cost and dimension weightings
- addressed audit issues:
  - bugfix: zeroizes witness/key material more reliably
  - bugfix: rejects identity ciphertext challenges
  - bugfix: Correctly use >= instead of > during modulus reduction. p = 0 mod p!
  - bugfix: An accross-the-board package update resolves the vulnerable `tracing-subscriber` instance.
  - breaking: improved domain seperators across the board
- breaking: Update `midnight-zk` to 5.0.2
- feat: Transcript partitioning with zswap components via addCalls

## 6.1.0

- breaking: feat: Add real cost model
  - `dummy` prefixes of cost model/limits changed to `initial` prefix
  - Costs are now given in different dimensions instead of a single gas cost
  - Costs are reasonably calibrated, although measurements are not final
  - `post_block_update` now takes block fullness as an input, and adjust pricing accordingly
- fix: Fix accounting issue in Pedersen check that prevented contracts from
  minting shielded tokens.
- fix: proof server now correctly fetches Dust keys on startup
- fix: proof server no longer crashes if trying to fetch keys from within a worker thread
- fix: allow disabling time-to-dismiss check as part of fee computation for balancing
- fix: correct token type computation in contract mints
- feat: proof server now fetches missing artifacts on demand
- feat: add endpoints for estimating fees with a margin depending on allowed
  block adjustment
- fix: fix balancing bug in contracts with multiple intents
- fix: remove special casing of checks on test-utilities feature

## 6.0.0

- breaking: feat: add Dust - full implications of this go beyond the scope of a
  changelog. Dust replaces shielded token 0 as the fee payment token, and is
  generated from Night tokens held over time, if these are registered.
- breaking: feat: emit events on (system)-transaction application. Events
  should now be used to maintain wallet states, and may be used for further
  purposes. This is a stablisation of the previously unstable events, and their
  structure has changed to catch more errors.
- breaking: feat: remove `inputFeeOverhead` and `outputFeeOverhead`. The use of
  these has dwindled with shielded tokens no longer being the fee payment means,
  and they were never fully accurate. As a more flexible replacement,
  `Transaction.mockProve` produces a 'proven' transaction that is accurate
  (modulo a slight overestimation in rare cases) for fee payments. This can be
  used to estimate the fees of any modification without the expensive proving
  step accurately.
- breaking: pull in breaking serialization changes
- breaking: pull in breaking proof system changes
- breaking: `LedgerState` and `Transaction` now carry a network ID, as a UTF-8
  string. These are checked to match during transaction well-formedness, to
  prevent transactions from being processed against the wrong network. This
  takes the place of the `NetworkId` attached to serializations previously.
- breaking: rename `createProvingPayload` in wasm API to `createProvingTransactionPayload`.
- breaking: add `ProvingProvider` abstraction. A proving provider provides a
  means to evaluate and prove individual proofs. This breaks rust-side proving APIs.
- breaking: rename `ProvingData` to `ProvingKeyMaterial` in wasm API, due to
  closeness with `ProofData` output from contracts. (`ProofData` is currently
  used on the rust side)
- breaking: fix: correctly take `CostModel` as an input to the prove step; this
  is required to account for the additional cost of populating `noop`
  instructions in the transcript.
- breaking: move `ProvingData` to `transient_crypto`, where it is now untyped,
  and renamed to `ProofData`.
- breaking: change the `/prove` proof server endpoint payload format to include
  an optional binding commitment override.
  received from Night with a registered Dust address,
- breaking: remove all references to 'minting', and add clear notions of the
  various Night pools under system control, with system transactions to move
  funds between pools. Night is not created or destroyed post genesis.
- feat: add a `/check` proof server endpoint to check proof preimages, and
  provide skip information.
- feat: expose `Transaction.prove` in wasm API, requiring a `ProvingProvider`
  for low-level proofs.
- feat: add testing `ProvingProvider`s for the proof server, and local proving
  using `zkir`.
- feat: re-add `createProvingPayload`, alongside `createCheckPayload` and
  `parseCheckResult` to handle new proof-server API.
- feat: expose `intentHash` on `Intent` in the WASM target, and make
  `signingData` more flexible.
- feat: add system transactions for cNight generates Dust.
- bugfix: enforce various invariants on deserialization of data.
- note: The `proving` feature now only affects tests and test utilities.
- chore: optimise wasm targets size
- bugfix: Various DUST wasm fixes
- bugfix: Corrections to Merkle Tree WASM
- note: Removal of `dust` feature, functionality now included by default
- feature: Serialization tag testing

## 5.0.0

- feature: add data support for intents
- feature: add well formedness check for intents
- feature: add simple signing capability for intents
- feature: add proving for intents
- feature: add apply for intents
- feature: add ttl replay protection for intents
- feature: rework transactions for unshielded tokens
- breaking: rexported breaking changes in `midnight-coin-structure`
- breaking: `erase_proofs` in `ledger-wasm` can no longer fail

## 4.0.0

- breaking: Integrated with the new storage model, making required objects
  `Storable` to allow storing MPT leafs as `Sp`s.
- breaking: Added segment IDs to Zswap constructors. These should be set to `1`
  for fallible offers, and `0` for guaranteed offers.
- breaking: Renamed `ZswapLocalStateNoKeys` to `ZswapLocalState`, removing the
  existing (with keys) state.
- feat: Add a data provider to fetch key material for Midnight. The source of
  this may be overriden with the `MIDNIGHT_PARAM_SOURCE` environment variable.
- breaking: feat: Switch from Pluto-Eris to BLS12-381.
- breaking: feat: Switched to using data providers instead of direct prover
  keys and parameters.
- breaking: feat: Swtich to ESM for JS/TS targets.
- bugfix: Fixed /health proof-server endpoint blocking when proof server is
  serving too many concurrent requests
- feat: Add /ready proof-server endpoint and JOB_CAPACITY config to proof server to
  support deployment behind a load balancer

## 3.0.7

- bugfix: Remove debug prints from proof server.

## 3.0.6

- bugfix: Fix maintenance update Schnorr proofs not surviving serialization
- introduce `coinCommitment` and `coinNullifier` functions
- introduce API separating keys from Zswap local state to Zswap packages

## 3.0.5

- bugfix: Fix a security bug in Schnorr proofs using incorrect information in
  in-memory environments.
- feature: catch breaking change in midnight-storage-0.3, where the
  serialization shape of `Map` has changed. This necessitated minor version
  bumps on all types with nested `Map`s, as until this point `Map` was
  unversioned.

## 3.0.4

- bugfix: fix transaction re-serialization being incorrect
- bugfix: remove debug logging from proof server

## 3.0.3

- security: remove various instances of triggerable panics in the ledger
- breaking: to enable the above, some data structures are no longer directly
  constructable. This is a minor release despite these breaking changes to
  force it to be picked up as a security fix, and because the API broken is not
  currently public-facing. This is an exception.
  - `Transaction` is no longer a public structured enum. It's components have
    been extracted into `StandardTransaction` and `ClaimMintTransaction`, which
    are no longer directly constructable, due to a private field having been
    added.
  - `ContractCall`, `ContractDeploy`, and `MaintenanceUpdate`, are no longer
    directly constructable, due to a private field having been added.
  - Use the `transaction-construction` feature, and methods provided by this,
    to construct your transactions instead.
- bugfix: fix WASM `checkProofData` endpoint.

## 3.0.2

- security: remove vulnerability in balance checking. This is breaking for a
  minority of transactions.
- bugfix: fix WASM API `fees` endpoint.

## 3.0.1

- bugfix: various surface-level bugs in the web-assembly target.

## 3.0.0

- Pull in various upstream performance improvements.
- Pull in breaking serialization changes for proofs, and storage primitives
- Move network ID from being a stateful thread-local variable to a parameter of
  various serialization functions
- Add a verbose mode to the proof server, logging transaction contents.

## 3.0.0-beta.3.1

- Pull in fixed exports from the onchain runtime wasm target.

## 3.0.0-beta.3

- Fix `inputFeeOverhead` and `outputFeeOverhead` to be read-only properties instead of functions
- Fix values for input and output fee overheads.

## 3.0.0-beta.2

- Pull in upstream fixes
- Add a `MaintenanceUpdate` sub-transaction for updating contracts
- Renaming `CallOrDeploy` to `ContractAction`, and include `MaintenanceUpdate`
  in them.

## 3.0.0-beta.1

- Pull in upstream proof-system improvements
- Pull in upstream addition of contract maintenance authorities to contract
  states
- Fix some wasm API endpoints

## 3.0.0-alpha.5

- Fix some wasm API endpoints

## 3.0.0-alpha.4

- Introduce `LedgerParameters`, and `TransactionCostModel`.
- Store `LedgerParameters` in `LedgerState`.
- Add priviledged `SystemTransaction` and `LedgerState::apply_system_tx`
  - Sytem transactions for:
    - Overwriting ledger parameters
    - Minting native tokens to a set of target coin public keys
    - Minting native tokens to the treasury
    - Paying to a set of targets from the treasury
- Change `Transaction::well_formed` signature to
  `Transaction::well_formed(&self, ref_state: &LedgerState, strictness:
&WellFormedStrictness) -> Result<(), MalformedTransaction>`.
  - Add `WellFormedStrictness` for more granular control of well-formedness
    checks.
  - Add `ref_state` to well-formedness, which is used to:
    - Look-up parameters to use for well-formedness checks
    - Look-up contract verifier keys for well-formedness checks
- Move contract proof verification from `LedgerState::try_apply` to
  `Transaction::well_formed`.
- Add `TransactionContext` for supplying the context in which a transaction is applied.
  - This contains a reference `LedgerState`, a `BlockContext`, and the previous `whitelist` input.
- Add `TransactionResult` and `ErasedTransactionResult`, enums for capturing
  how successful a transaction application was, along with error conditions of
  what caused a (partial) failure in the former.
- Add an extension trait `ZswapLocalStateExt` to `ZswapLocalState` that allows
  applying transactions and system transactions to it directly
  - Applying transactions requires knowledge of the `ErasedTransactionResult`
    for this transaction.
- Change `try_apply` to `apply`, with new semantics: It applies both guaranteed
  and fallible sections, returning the result state, and the
  `TransactionResult`. This takes the new `TransactionContext` as an input.
- Add `batch_apply_{independant,all_or_nothing,until_first_failure}`, batch
  application methods for `apply`.
- Add a `ClaimMint` transaction type (renaming the standard type to
  `Standard`), using Zswap's new `AuthorizedMint`. This claims minting rewards
  previously issued to the authorizing public key by a prior system
  transaction.
- Modify `TransactionIdentifier` format.
- Add to `LedgerState`:
  - A treasury balance, a map from token types to an amount of tokens
    controlled by privileged transactions
  - Unclaimed mints, a map from public keys and token types to issued mints
    (block rewards), that are claimable
  - A counter for the unminted native token supply, initialized to 24
    quadrillion atomic units. (Assumed 24 Billion denominated tokens)
- For Zswap:
  - Add an `AuthorizedMint` type, which creates a new commitment with no backing,
    however requires the recipient to approve.
    - This can be created from a `CoinInfo` and a `local::State`.
    - It can be applied to the ledger state independently of standard `Offer`s.
    - Add a `sign` operation and proof for this type
  - Unify zswap versioning with ledger versioning
- Use tagged releases
