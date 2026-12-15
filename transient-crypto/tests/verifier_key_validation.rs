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
// keys come from transactions, and some malformed keys make `midnight-proofs`
// or `midnight-zk-stdlib` panic, either while reading the key or later while
// verifying against it. A panic while the key's mutex was held used to poison
// it for every clone, and a panic during batch verification runs on a rayon
// worker thread, where a node cannot contain it.

use midnight_circuits::{
    instructions::{AssignmentInstructions, PublicInputInstructions},
    types::AssignedNative,
};
use midnight_transient_crypto::curve::{Fr, outer};
use midnight_transient_crypto::proofs::{PARAMS_VERIFIER, ParamsProver, Proof, VerifierKey};
use midnight_zk_stdlib::{Relation, ZkStdLibArch};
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

/// The header every key starts with: the zk-stdlib architecture, then `k` and
/// the number of public inputs.
fn header(arch: ZkStdLibArch, k: u8) -> Vec<u8> {
    let mut raw = Vec::new();
    arch.write(&mut raw).unwrap();
    raw.push(k);
    raw.extend(0u32.to_le_bytes());
    raw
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

#[test]
fn inner_k_past_the_domain_bound_is_rejected() {
    // midnight-proofs bounds the inner `k` by `F::S`, then asserts that `k`
    // plus the extension the circuit's degree needs is still within it.
    let mut raw = header(ZkStdLibArch::default(), 2);
    raw.extend([3u8, 31]); // midnight-proofs verifier key version, inner `k`
    let err = assert_rejected(&raw);
    assert!(
        err.starts_with("malformed verifier key: panicked while reading: ")
            && !err.ends_with("<non-string panic payload>"),
        "unexpected error: {err}"
    );
}

#[test]
fn truncated_key_reports_the_read_error() {
    // The header alone: reading the midnight-proofs key after it hits EOF.
    let err = assert_rejected(&header(ZkStdLibArch::default(), 2));
    let prefix = "problem reading the verifier key: ";
    assert!(
        err.starts_with(prefix) && err.len() > prefix.len(),
        "unexpected error: {err}"
    );
}

#[test]
fn out_of_range_pow2range_columns_are_rejected() {
    // zk-stdlib slices the advice columns by `nr_pow2range_cols` unchecked.
    let arch = ZkStdLibArch {
        nr_pow2range_cols: 200,
        ..ZkStdLibArch::default()
    };
    let err = assert_rejected(&header(arch, 4));
    assert!(
        err.starts_with("malformed verifier key: panicked while reading: ")
            && !err.ends_with("<non-string panic payload>"),
        "unexpected error: {err}"
    );
}

#[test]
fn zero_k_is_rejected() {
    // `MidnightVK::read` computes `k - 1`, which overflows (and so panics in
    // builds with overflow checks).
    let err = assert_rejected(&header(ZkStdLibArch::default(), 0));
    assert!(
        err.starts_with("malformed verifier key: panicked while reading: ")
            || err.starts_with("problem reading the verifier key: "),
        "unexpected error: {err}"
    );
}

fn bundled_params() -> ParamsProver {
    ParamsProver::read(&include_bytes!("../static/bls_midnight_2p14")[..])
        .expect("bundled parameters")
}

#[test]
fn honest_keys_pass_validation() {
    // The fixed-commitment check must accept every key the keygen produces,
    // whichever chips the circuit uses.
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
            nr_pow2range_cols: 4,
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
        let ir = TestIr { no_inputs: 3, arch };
        let raw =
            VerifierKey::from(midnight_zk_stdlib::setup_vk(params.as_ref(), &ir)).original_bytes();
        from_raw(&raw)
            .init()
            .unwrap_or_else(|e| panic!("honest key for {arch:?} rejected: {e}"));
    }
}

#[test]
fn keys_missing_fixed_commitments_are_rejected_before_verification() {
    let ir = TestIr {
        no_inputs: 2,
        arch: ZkStdLibArch::default(),
    };
    let params = bundled_params();
    let vk = midnight_zk_stdlib::setup_vk(params.as_ref(), &ir);
    let pk = midnight_zk_stdlib::setup_pk(&ir, &vk);
    let mut rng = OsRng;
    let pis: Vec<Fr> = (0..ir.no_inputs).map(|_| rng.r#gen()).collect();
    let proof = Proof(
        midnight_zk_stdlib::prove::<_, blake2b_simd::State>(
            params.as_ref(),
            &pk,
            &ir,
            &pis,
            (),
            &mut rng,
        )
        .expect("proves"),
    );
    let raw = VerifierKey::from(vk).original_bytes();
    from_raw(&raw)
        .verify(&PARAMS_VERIFIER, &proof, pis.iter().copied())
        .expect("the untouched key verifies the proof");

    // Layout after the header: version byte, inner `k`, the number of fixed
    // commitments, then the commitments themselves.
    let start = header(ZkStdLibArch::default(), 0).len();
    assert_eq!(raw[start], 3, "midnight-proofs verifier key version");
    let count_at = start + 2;
    let fixed = u32::from_le_bytes(raw[count_at..count_at + 4].try_into().unwrap()) as usize;
    let commitments_at = count_at + 4;
    const COMMITMENT: usize = 48;
    let commitments_end = commitments_at + fixed * COMMITMENT;
    assert!(fixed > 0 && commitments_end <= raw.len());

    for kept in [0, fixed / 2, fixed - 1] {
        let mut truncated = raw[..count_at].to_vec();
        truncated.extend((kept as u32).to_le_bytes());
        truncated.extend(&raw[commitments_at..commitments_at + kept * COMMITMENT]);
        truncated.extend(&raw[commitments_end..]);

        let err = assert_rejected(&truncated);
        assert!(err.contains("fixed commitments"), "unexpected error: {err}");

        // Before the fix, these keys parsed and then panicked inside
        // verification, on a rayon worker thread in the batch case.
        let vk = from_raw(&truncated);
        let res = catch_unwind(AssertUnwindSafe(|| {
            vk.verify(&PARAMS_VERIFIER, &proof, pis.iter().copied())
        }))
        .expect("verify must not unwind");
        assert!(res.is_err());

        let good: Vec<VerifierKey> = (0..7).map(|_| from_raw(&raw)).collect();
        let bad = from_raw(&truncated);
        let mut parts = vec![(&bad, &proof, pis.clone().into_iter())];
        parts.extend(good.iter().map(|g| (g, &proof, pis.clone().into_iter())));
        let res = catch_unwind(AssertUnwindSafe(|| {
            VerifierKey::batch_verify(&PARAMS_VERIFIER, parts.into_iter())
        }))
        .expect("batch_verify must not unwind");
        assert!(res.is_err(), "kept {kept} of {fixed}");
    }
}
