// This file is part of midnight-ledger.
// Copyright (C) Midnight Foundation
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (the "License");
// You may not use this file except in compliance with the License.
// You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Malformed verifier keys must be rejected with an error. Contract verifier
// keys come from transactions. A failed parse used to happen with the key's
// mutex held, and was not remembered, so every clone re-parsed the key; a
// panic there poisoned the mutex for every clone.
//
// The raw bytes of a key are its accumulator count (`u32`, little-endian),
// then the zk-stdlib key: the commitment scheme's id, the architecture, `k`,
// the number of public inputs (`u32`), then the midnight-proofs key: its
// version byte, its own `k`, and the fixed commitments, one per fixed column.

use midnight_circuits::{
    instructions::{AssignmentInstructions, PublicInputInstructions},
    types::AssignedNative,
};
use midnight_transient_crypto::curve::{Fr, outer};
use midnight_transient_crypto::proofs::{
    PARAMS_VERIFIER, ParamsProver, Proof, TranscriptHash, VerifierKey,
};
use midnight_zk_stdlib::{KZG, Relation, ZkStdLibArch};
use rand::Rng;
use rand::rngs::OsRng;
use serialize::{Deserializable, Serializable};
use std::panic::{AssertUnwindSafe, catch_unwind};

/// A circuit that exposes `no_inputs` public inputs, configured with `arch`.
#[derive(Clone, Debug)]
struct TestIr {
    no_inputs: u64,
    arch: ZkStdLibArch,
}

impl Relation for TestIr {
    type Error = midnight_proofs::plonk::Error;
    type Instance = Vec<Fr>;
    type Witness = ();
    fn format_instance(
        instance: &Self::Instance,
    ) -> Result<Vec<outer::Scalar>, midnight_proofs::plonk::Error> {
        Ok(instance.iter().map(|x| x.0).collect())
    }
    fn write_relation<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        writer.write_all(&self.no_inputs.to_le_bytes())
    }
    fn read_relation<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let mut bytes = [0u8; 8];
        reader.read_exact(&mut bytes)?;
        Ok(TestIr {
            no_inputs: u64::from_le_bytes(bytes),
            arch: ZkStdLibArch::default(),
        })
    }
    fn used_chips(&self) -> ZkStdLibArch {
        self.arch
    }
    fn circuit(
        &self,
        std_lib: &midnight_zk_stdlib::ZkStdLib,
        layouter: &mut impl midnight_proofs::circuit::Layouter<outer::Scalar>,
        instance: midnight_proofs::circuit::Value<Self::Instance>,
        _witness: midnight_proofs::circuit::Value<Self::Witness>,
    ) -> Result<(), midnight_proofs::plonk::Error> {
        for i in 0..self.no_inputs {
            let value = instance.as_ref().map(|v| v[i as usize].0);
            let cell: AssignedNative<outer::Scalar> = std_lib.assign(layouter, value)?;
            std_lib.constrain_as_public_input(layouter, &cell)?;
        }
        Ok(())
    }
}

/// A verifier key as it arrives in a transaction: raw bytes, parsed lazily.
fn from_raw(raw: &[u8]) -> VerifierKey {
    let mut wire = Vec::new();
    Serializable::serialize(&raw.to_vec(), &mut wire).unwrap();
    <VerifierKey as Deserializable>::deserialize(&mut &wire[..], 0).expect("decodes as bytes")
}

fn bundled_params() -> ParamsProver {
    ParamsProver::read(&include_bytes!("../static/bls_midnight_2p14")[..])
        .expect("bundled parameters")
}

/// The raw bytes of an honest key for `ir`.
fn honest_key(params: &ParamsProver, ir: &TestIr) -> Vec<u8> {
    VerifierKey::new(midnight_zk_stdlib::setup_vk(params.as_ref(), ir), 0).original_bytes()
}

/// Offsets into the raw bytes of a key with the default architecture.
struct Layout {
    /// The zk-stdlib architecture.
    arch: usize,
    /// The zk-stdlib `k`, followed by the number of public inputs.
    k: usize,
    /// The midnight-proofs key: version byte, `k`, then the commitments.
    proofs_key: usize,
}

fn default_layout() -> Layout {
    let mut arch = Vec::new();
    ZkStdLibArch::default().write(&mut arch).unwrap();
    // Accumulator count, then the commitment scheme's id.
    let arch_at = 4 + 1;
    let k = arch_at + arch.len();
    Layout {
        arch: arch_at,
        k,
        proofs_key: k + 1 + 4,
    }
}

fn default_ir() -> TestIr {
    TestIr {
        no_inputs: 2,
        arch: ZkStdLibArch::default(),
    }
}

/// Asserts that the key is rejected without unwinding, that the rejection is
/// remembered, and that clones made beforehand keep working.
fn assert_rejected(raw: &[u8]) -> String {
    let vk = from_raw(raw);
    let clone = vk.clone();
    let err = catch_unwind(AssertUnwindSafe(|| vk.init()))
        .expect("init must not unwind")
        .expect_err("init must fail")
        .to_string();
    let again = catch_unwind(AssertUnwindSafe(|| clone.init()))
        .expect("init on a clone must not unwind")
        .expect_err("init on a clone must fail");
    assert_eq!(again.to_string(), "known invalid verifier key");
    assert_eq!(
        clone.original_bytes(),
        raw,
        "the key keeps its original bytes"
    );
    let mut wire = Vec::new();
    Serializable::serialize(&clone, &mut wire).expect("the key still serializes");
    err
}

fn assert_read_error(raw: &[u8], expected: &str) {
    let err = assert_rejected(raw);
    assert!(
        err.starts_with("problem reading the verifier key: ") && err.contains(expected),
        "expected a read error containing {expected:?}, got: {err}"
    );
}

#[test]
fn key_too_short_for_its_accumulator_count_is_not_decoded() {
    let mut wire = Vec::new();
    Serializable::serialize(&vec![0u8; 3], &mut wire).unwrap();
    let err = <VerifierKey as Deserializable>::deserialize(&mut &wire[..], 0)
        .expect_err("three bytes hold no accumulator count");
    assert!(
        err.to_string().contains("too short"),
        "unexpected error: {err}"
    );
}

#[test]
fn truncated_keys_report_the_read_error() {
    let raw = honest_key(&bundled_params(), &default_ir());
    let at = default_layout();
    for cut in [4, at.k, at.proofs_key, at.proofs_key + 2, raw.len() - 1] {
        assert_read_error(&raw[..cut], "failed to fill whole buffer");
    }
}

#[test]
fn out_of_range_k_is_rejected() {
    let raw = honest_key(&bundled_params(), &default_ir());
    let at = default_layout();
    for (offset, k, expected) in [
        (at.k, 0, "key declares k = 0"),
        (at.k, 255, "key declares k = 255"),
        (at.proofs_key + 1, 0, "circuit size value (k): 0"),
        (at.proofs_key + 1, 255, "circuit size value (k): 255"),
    ] {
        let mut bad = raw.clone();
        bad[offset] = k;
        assert_read_error(&bad, expected);
    }
}

#[test]
fn invalid_architectures_are_rejected() {
    let raw = honest_key(&bundled_params(), &default_ir());
    let at = default_layout();
    let mut arch = Vec::new();
    ZkStdLibArch {
        nb_range_check_groups: 0,
        ..ZkStdLibArch::default()
    }
    .write(&mut arch)
    .unwrap();
    let mut bad = raw[..at.arch].to_vec();
    bad.extend(arch);
    bad.extend(&raw[at.k..]);
    assert_read_error(&bad, "invalid nb_arith_cols, nb_range_check_groups");
}

#[test]
fn unknown_proofs_key_version_is_rejected() {
    let mut raw = honest_key(&bundled_params(), &default_ir());
    let at = default_layout();
    assert_eq!(
        raw[at.proofs_key], 3,
        "midnight-proofs verifier key version"
    );
    raw[at.proofs_key] = 2;
    assert_read_error(&raw, "unexpected version byte");
}

#[test]
fn trailing_bytes_are_rejected() {
    let mut raw = honest_key(&bundled_params(), &default_ir());
    raw.push(0);
    assert_eq!(assert_rejected(&raw), "trailing bytes after verifier key");
}

#[test]
fn honest_keys_pass_validation() {
    let params = bundled_params();
    let archs = [
        ZkStdLibArch::default(),
        ZkStdLibArch {
            jubjub: true,
            poseidon: true,
            ..ZkStdLibArch::default()
        },
        ZkStdLibArch {
            sha2_256: true,
            nb_range_check_groups: 2,
            ..ZkStdLibArch::default()
        },
        ZkStdLibArch {
            secp256k1: true,
            bls12_381: true,
            blake2b: true,
            ..ZkStdLibArch::default()
        },
    ];
    for arch in archs {
        let raw = honest_key(&params, &TestIr { no_inputs: 3, arch });
        from_raw(&raw)
            .init()
            .unwrap_or_else(|e| panic!("honest key for {arch:?} rejected: {e}"));
    }
}

#[test]
fn rejected_keys_fail_verification_without_unwinding() {
    let ir = default_ir();
    let params = bundled_params();
    let vk = midnight_zk_stdlib::setup_vk(params.as_ref(), &ir);
    let pk = midnight_zk_stdlib::setup_pk(&ir, &vk);
    let mut rng = OsRng;
    let pis: Vec<Fr> = (0..ir.no_inputs).map(|_| rng.r#gen()).collect();
    let proof = Proof::from_bytes(
        midnight_zk_stdlib::prove::<_, TranscriptHash, KZG>(
            params.as_ref(),
            &pk,
            &ir,
            &pis,
            (),
            &mut rng,
        )
        .expect("proves"),
    );
    let raw = VerifierKey::new(vk, 0).original_bytes();
    from_raw(&raw)
        .verify(&PARAMS_VERIFIER, &proof, pis.iter().copied())
        .expect("the untouched key verifies the proof");

    let at = default_layout();
    let mut bad_k = raw.clone();
    bad_k[at.proofs_key + 1] = 0;
    for bad in [&raw[..raw.len() - 1], &bad_k[..]] {
        let vk = from_raw(bad);
        let res = catch_unwind(AssertUnwindSafe(|| {
            vk.verify(&PARAMS_VERIFIER, &proof, pis.iter().copied())
        }))
        .expect("verify must not unwind");
        assert!(res.is_err());

        let good: Vec<VerifierKey> = (0..7).map(|_| from_raw(&raw)).collect();
        let bad = from_raw(bad);
        let mut parts = vec![(&bad, &proof, pis.clone().into_iter())];
        parts.extend(good.iter().map(|g| (g, &proof, pis.clone().into_iter())));
        let res = catch_unwind(AssertUnwindSafe(|| {
            VerifierKey::batch_verify(&PARAMS_VERIFIER, parts.into_iter())
        }))
        .expect("batch_verify must not unwind");
        assert!(res.is_err());
    }
}
