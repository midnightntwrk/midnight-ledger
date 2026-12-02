# Test fixtures

Everything here except `sample_vk.verifier` is written by one ignored Rust test. Regenerate it after a
change to the transaction, proof or key formats, from the repository root:

```console
$ MIDNIGHT_LEDGER_FIXTURES_DIR="$PWD/integration-tests/resources" \
    cargo test --release -p midnight-ledger-v10 --features proving --test verify-proof \
    -- --ignored write_fixtures
```

It needs the public parameters up to 2^18, which `MIDNIGHT_PP` or the local parameter cache provides.

## `circuits/`

Key material (`.prover`, `.verifier`, `.bzkir`) of the circuits of `circuits_of_every_ir_version` in
`ledger/src/test_utilities.rs`, which is where their source is. There is one for every way a Midnight
ledger has proven a contract call, keyed the way that IR version was keyed when it was current:

| Circuit            | Verifier key       | Proof of a call |
| ------------------ | ------------------ | --------------- |
| `ir-2.0`, `ir-2.1` | `verifier-key[v6]` | `V2`            |
| `ir-2.2`, `ir-3.1` | `verifier-key[v7]` | `V3`            |
| `ir-4.0`           | `verifier-key[v8]` | `V4`            |

Each declares the single public input a one-`noop` transcript field-reprs to, so a
`PrePartitionContractCall` with program `[{ noop: { n: 1 } }]` proves against it.
`TestResource.circuit(name)` serves them to the proof server and to the WASM prover. The Rust test
`ledger/src/structure/tests/proving_versions.rs` proves and verifies the same calls.

## `verify-proof/`

Transactions proven by `ledger/tests/verify-proof.rs`, on the `local-test` network at block time 0:

- `deploy.tx`: deploys a contract whose `verify` operation verifies another proof in-circuit.
- `call.tx`: calls it, carrying a `V4` proof with one deferred accumulator.

The circuit's source is `outer_ir` in that file. It is a handful of instructions; its k=18 comes from the
in-circuit verifier that verifying a proof expands to. Its prover key is about 90 MB, so only the proven
transactions are kept here.
