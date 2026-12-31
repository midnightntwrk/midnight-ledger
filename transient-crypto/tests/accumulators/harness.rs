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

//! Shared setup for the accumulator tests.
//!
//! Real accumulators come from ZKIR's `verify_proof`, and this crate cannot
//! depend on ZKIR. Instead, [`ExposeAll`] proves any public-input vector, and
//! the tests carry its head as accumulators and pass its tail as the
//! statement, the layout `verify` rebuilds. That covers this crate's verify
//! path; real recursion is covered by ZKIR's own suite and by
//! `ledger/tests/verify-proof.rs`.

use group::prime::PrimeCurveAffine;
use midnight_circuits::instructions::{AssignmentInstructions, PublicInputInstructions};
use midnight_circuits::types::AssignedNative;
use midnight_proofs::circuit::{Layouter, Value};
use midnight_proofs::plonk;
use midnight_transient_crypto::curve::{Fr, outer};
use midnight_transient_crypto::proofs::{
    DeferredAccumulator, PARAMS_VERIFIER, ParamsProver, Proof, TranscriptHash, VerifierKey,
};
use midnight_zk_stdlib::{KZG, Relation, ZkStdLib, ZkStdLibArch, prove, setup_pk, setup_vk};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

/// Fixed seed, so runs are reproducible.
pub fn test_rng() -> ChaCha20Rng {
    ChaCha20Rng::from_seed([7; 32])
}

/// An accumulator that pairs: both sides are the identity.
pub fn passing_accumulator() -> DeferredAccumulator {
    let acc = DeferredAccumulator {
        lhs: outer::Affine::identity(),
        rhs: outer::Affine::identity(),
    };
    assert!(acc.check(&PARAMS_VERIFIER), "the fixture must pair");
    acc
}

/// An accumulator that decodes but does not pair: `lhs` is the generator,
/// `rhs` the identity.
pub fn failing_accumulator() -> DeferredAccumulator {
    let acc = DeferredAccumulator {
        lhs: outer::Affine::generator(),
        rhs: outer::Affine::identity(),
    };
    assert!(!acc.check(&PARAMS_VERIFIER), "the fixture must not pair");
    acc
}

/// Exposes its whole instance as public inputs, so a test controls exactly
/// what the proof commits to.
#[derive(Clone)]
struct ExposeAll(usize);

impl Relation for ExposeAll {
    type Error = plonk::Error;
    type Instance = Vec<outer::Scalar>;
    type Witness = ();

    fn format_instance(instance: &Self::Instance) -> Result<Vec<outer::Scalar>, plonk::Error> {
        Ok(instance.clone())
    }

    fn circuit(
        &self,
        std_lib: &ZkStdLib,
        layouter: &mut impl Layouter<outer::Scalar>,
        instance: Value<Self::Instance>,
        _witness: Value<Self::Witness>,
    ) -> Result<(), plonk::Error> {
        for i in 0..self.0 {
            let cell: AssignedNative<outer::Scalar> =
                std_lib.assign(layouter, instance.as_ref().map(|v| v[i]))?;
            std_lib.constrain_as_public_input(layouter, &cell)?;
        }
        Ok(())
    }

    fn used_chips(&self) -> ZkStdLibArch {
        ZkStdLibArch::default()
    }

    fn write_relation<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        writer.write_all(&(self.0 as u64).to_le_bytes())
    }

    fn read_relation<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let mut bytes = [0u8; 8];
        reader.read_exact(&mut bytes)?;
        Ok(ExposeAll(u64::from_le_bytes(bytes) as usize))
    }
}

/// Proves a circuit exposing the public inputs of `accs`, then `tail`. Returns
/// the circuit's key, the proof carrying `accs`, and `tail` as the statement.
///
/// Nothing in the circuit constrains the accumulators to pair, so the proof
/// is valid whichever are carried.
pub fn proof_carrying(
    accs: &[DeferredAccumulator],
    tail: &[Fr],
    rng: &mut ChaCha20Rng,
) -> (VerifierKey, Proof, Vec<Fr>) {
    let mut pis: Vec<outer::Scalar> = accs.iter().flat_map(|acc| acc.as_public_input()).collect();
    pis.extend(tail.iter().map(|f| f.0));

    let relation = ExposeAll(pis.len());
    let params = ParamsProver::read(&include_bytes!("../../static/bls_midnight_2p14")[..])
        .expect("bundled parameters");
    let vk = setup_vk(params.as_ref(), &relation);
    let pk = setup_pk(&relation, &vk);
    let bytes = prove::<_, TranscriptHash, KZG>(params.as_ref(), &pk, &relation, &pis, (), rng)
        .expect("proves");
    (
        VerifierKey::new(vk, accs.len() as u32),
        Proof {
            bytes,
            accumulators: accs.to_vec(),
        },
        tail.to_vec(),
    )
}
