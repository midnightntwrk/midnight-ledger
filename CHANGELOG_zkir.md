# `zkir` Changelog

## Version `2.2.0`

- breaking: the library no longer enables `transient-crypto/cli`; the `binary`
  feature does. The progress bars pulled `indicatif`, and on
  `wasm32-unknown-unknown` its `wasm-bindgen` imports, into every verifier.
- chore: require `midnight-circuits` 7.3.0 and `midnight-zk-stdlib` 2.4.0.
  This changes the verifier keys of V2 circuits that use `hash_to_curve`,
  whose in-circuit `is_square` now rejects 0 as a non-square, and of
  `zkir-v3` circuits that `encode` a Jubjub scalar. V0 and V1 keys are
  unchanged.
- fix: zkir-wasm `prove()` (and `provingProvider().prove`) now applies
  `overwriteBindingInput` for `verifier-key[v6]` circuits. Previously the
  override was dropped, so in-process Dust spend proofs were bound to a zero
  binding input and rejected with `InvalidDustSpendProof` (#832).
- breaking: remove `VersionedInnerPK` — `Zkir::ProverKey` is now `MidnightPK<IrSource>` (v2 only)
- breaking: default `IrMinorVersion` changed from `V1` to `V2`
- feat: `LocalProvingProvider` dynamically dispatches V0/V1 circuits through
  the old (zk-stdlib v1) pipeline and V2+ through the current pipeline
- refactor: `ir_v1` module rewritten — implements `midnight_zk_stdlib_v1::Relation`
  directly on `IrSource`, removing the `zkir-old` dependency entirely
- fix: zkir-wasm proving now correctly dispatches v1 vs v2 pipelines based on
  IR version tag, with separate `transient_crypto_old::proofs::ParamsProverProvider`
  implementation for v1 circuits
- fix: precompile hash fixtures updated for new key format

- feat: dual v1/v2 proving and verification pipeline
  - `VersionedInnerPK` enum holds either v1 (zk-stdlib v1) or v2 (zk-stdlib v2)
    prover keys; `read_raw_pk` defaults to v1
  - `IrSource::v2_keygen` for explicit v2 key generation (tests only)
  - Default `keygen`/`keygen_vk`/`k` delegate to v1 via pinned old crates
  - `LocalProvingProvider` uses `ir_v1::v1_prove` (old pipeline end-to-end)
- feat: `ir_v1` module with `v1_prove`, `v1_verify`, `v1_mock_verify` and
  adapters (`V1Params`, `V1Resolver`, `preimage_to_v1`)

## Version `2.1.1`

- pull in hardened `serialize`, `base-crypto` and `transient-crypto`
  deserialization.

## Version `2.1.0`

- breaking: pull in breaking proof system changes
- feat: add ability to compute k value of a circuit in WASM

## Version `2.0.0`

- breaking: pull in breaking serialization changes.
- breaking: move the IR itself into the scope of `zkir`
- feat: add a wasm API to IR proving/checking
- addressed audit issues:
  - bugfix: correctly update the sliding window for in-circuit FAB bytes
    decoding only after the reversed iteration.

## Version `1.3.0`

- breaking: feat: Pull in breaking `transient-crypto` `0.5.0` change
- feat: Add `compile-many` and `mock-compile-many` subcommands
- feat: Provide better progress reporting during compilation

## Version `1.2.1`

- Update `base-crypto` to `0.4.2`, `transient-crypto` to `0.4.2`

## Version `1.2.0`

- Update base-crypto to `0.4.0`

## Version `1.1.1`

- Add `.bzkir` output, to be used in sending to the proof server.

## Version `1.1.0`

- Inherit breaking verifier key format change of `base-crypto-0.3.0`
- Add `mock-compile` subcommand

## Version `1.0.0`

- Initial tracked release
