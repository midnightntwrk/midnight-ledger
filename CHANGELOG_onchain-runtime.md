# `midnight-onchain-runtime` Changelog

## Version `5.0.0`

Covers `onchain-state` `5.0.0` and `onchain-vm` `5.0.0`.

- breaking: depend on `storage` 4.0.0, whose `Map`, `HashMap` and `Array`
  types appear in the public API of `onchain-state` and `onchain-vm`.
  `storage` 4.0.0 builds canonical Merkle Patricia tries, so contract state
  can differ in structure and hash from what `storage` 3.x builds.
- breaking: pull in breaking transient-crypto changes. `ContractOperation`
  gains a `v4` slot for a `verifier-key[v8]` key. The `v3` slot keeps the
  `verifier-key[v7]` key it holds on ledger 9. The tags move to
  `contract-operation[v7]` and `contract-state[v9]`.
- breaking: `ContractOperation.verifierKey` puts a key in the slot its tag
  names, and returns the newest key the operation holds.
- feat: `proofDataIntoSerializedPreimage` takes the inner proofs a circuit's
  `verify_proof` instructions consume, and emits a `proof-preimage[v2]`.
- fix: rejecting a `ContractOperation.verifierKey` of an unsupported version
  names the offending tag in the error, rather than the literal `{tag}`.

## Version `4.0.1`

- security: sizing shared transcript programs and state values takes time
  linear in their distinct nodes, through `Transcript::public_inputs_len_memoized`
  and `onchain-state`'s `StateValue::field_size_memoized`.
- feat: `onchain-vm`'s cost model gains `tree_copy_bounded`, which prices a
  copy but stops walking once it exceeds a byte budget.
- feat: `Transcript::public_inputs_len` counts the field elements a transcript
  contributes to a contract call's public inputs without materializing them,
  and `transcript::MAX_CALL_PUBLIC_INPUTS` exposes the ledger's per-call bound,
  so consumers outside the ledger can apply the same check.
- security: the field representation of `noop n` is written in fixed-size
  chunks instead of first allocating `n` zero elements, so materializing it
  no longer needs a transient buffer proportional to the untrusted `n`.
- security: `onchain-vm` tracks cache state through `ins` and through cached
  `idx` on bounded Merkle trees, and `ins` and `rem` no longer mark a slot
  read, so a cached `idx` cannot skip the read charge of a path the run has
  not read.

## Version `4.0.0`

- feat: `ContractOperation` includes ir field
- feat: add support for ECDSA signatures.
- feat: Changed the structure of logged events according to events MIP (link tbd).
- security: `Op` deserialization rejects operands outside their legal encoding
  bound: `dup`, `swap` and `ins` with `n >= 16`, and `idx` with a path length
  outside `1..=16`.
- security: serde `StateValue` deserialization now enforces the type's
  invariant.
- security: taking the `type` of an array with more than 16 entries is a type
  error instead of producing an out-of-range tag byte.
- fix: the Merkle tree bound checks in `idx` and `ins` no longer overflow for
  large tree heights.

## Unreleased (3.2)

- fix: `communication_commitment` now hashes the value-only representation of its inputs.

## Version `3.1.2`

Covers `onchain-state` `3.0.2` and `onchain-vm` `3.1.2`.

- security: values embedded in a program (`push`, `pushs` and `idx`-style path
  keys) must be canonical: every `field` atom must be less than the field
  order, and any Merkle tree must be blank. Non-canonical values are rejected
  on construction and deserialization.
- feat: `onchain-state` adds `AlignedValueChecked`, and `StateValue` takes a
  value-type parameter defaulting to `AlignedValue`; `StateValue<D,
  AlignedValueChecked>` is obtained with `StateValue::try_into_checked`.
- note: `onchain-vm`'s `Key::Value` and `Op::Push` now hold
  `AlignedValueChecked` in place of `AlignedValue`. Released as a patch
  regardless, as a security fix; serialization is unchanged.
  
## Version `3.1.1`

Covers `onchain-state` `3.0.1` and `onchain-vm` `3.1.1`.

- security: `Op` deserialization rejects operands outside their legal encoding
  bound: `dup`, `swap` and `ins` with `n >= 16`, and `idx` with a path length
  outside `1..=16`.
- security: serde `StateValue` deserialization now enforces the type's
  invariant.
- security: taking the `type` of an array with more than 16 entries is a type
  error instead of producing an out-of-range tag byte.
- fix: the Merkle tree bound checks in `idx` and `ins` no longer overflow for
  large tree heights.
- pull in hardened `serialize`, `base-crypto` and `storage` deserialization.

## Version `3.1.0`

- feat: add more flexibility to `findPathForLeaf`, allowing it to scan index
  ranges, and find elements by hash instead of by value.

## Version `2.0.0`

- breaking: pull in breaking transient-crypto changes

## Version `1.0.0`

- version bump in preparation for full stablisation
- breaking: contract states are now wrapped in `ChargedState`, which does
  accounting for state space that has been paid for.
- breaking: major refactor of runtime cost-model
- feat: add `key_location` parameter to proof data serializer.
- addressed audit issues:
  - bugfix: VM checks the max stack depth after each instruction
  - breaking: fix: disallow Merkle trees of height 0, as per spec
  - breaking: fix: fix off-by-one error in Merkle tree `new` operation

## Version `0.5.0`

- breaking: pull in breaking serialization changes.
- breaking: remove `checkProofData`. This has been moved to the `zkir` wasm
  crate in a different format.
  - `check` in this module requires a `KeyMaterialProvider`, and a serialized
    preimage as inputs instead, and is an async function.
  - The `KeyMaterialProvider` can provide dummy prover/verifier keys, and must
    provide the binary format IR, rather than the JSON IR.
  - New helper methods have been provided to allow constructing the required
    inputs, including `proofDataIntoSerializedPreimage` in this module, and
    `jsonIrToBinary` in the new zkir module.
- feat: add `proofDataIntoSerializedPreimage`, outputting the right format for
  using the above mentioned replacement for `checkProofData`.

## Version `0.4.0`

- Feature: Added `balance` field to `ContractState`, and added logic
  to constrain values of this map to `0`.

  Also extended `Effects` to contain unshielded token information, and
  added `CallContext` struct.

- Made `Op` and `Key` `Storable`
- Reexported breaking changes in `midnight-coin-structure`

## Version `0.3.0`

- breaking: chore: bump to pull in breaking serialization format changes.
- breaking: chore: bump to pull in breaking `transient-crypto` `0.5.0` changes.

## Version `0.2.6`

- Bug fix: Browser compatibility

## Version `0.2.5`

- Versioning updates to contract state.

## Version `0.2.4`

- Updated to use `transient-crypto`.

## Version `0.2.3`

- Updated to `coin-structure-0.3`, catching the breaking change in a backwards
  compatible way

## Version `0.2.2`

- Added missing sequence number to effects type.
- Fix incorrect JS conversion of contract addresses in effects.
- Remove conditions for null pointers from WASM API.

## Version `0.2.1`

- Pulled in storage changes
- Fixed network id parameter in serialize functions

## Version `0.2.0`

- Pull in serialization format changes
- Pull in base data structure performance improvements
- Make network ID a serialization parameter, and remove it from string-form
  values, such as `ContractAddress`
- Deprecate `QueryContext.intoTranscript` in favor of ledger's new
  `partitionTranscripts`.

## Version `0.2.0-beta.3`

- Expose various API endpoints that were missed properly.

## Version `0.2.0-beta.2`

- Add counter to contract maintenance authorities
- Bump various dependencies

## Version `0.2.0-beta.1`

- Add contract maintenance authorities to contract states
  - These consist of a sequence of signature verifying keys, and a theshold
  - Semantics are not defined here.
- Expose signing keys to wasm
- Prepare `ContractOperation` for the ability to support containing multiple
  versions of keys simultaneously.
- Inherit breaking upstream changes.

## Version `0.2.0-alpha.2`

Initial tracked release.
