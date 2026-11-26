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

use crate::Input;
use crate::prove::ZswapResolver;
use crate::structure::ZSWAP_EXPECTED_FILES;
use base_crypto::data_provider::{FetchMode, MidnightDataProvider, OutputMode};
use coin_structure::coin::{
    Info as CoinInfo, QualifiedInfo as QualifiedCoinInfo, SecretKey, ShieldedTokenType,
};
use coin_structure::contract::ContractAddress;
use coin_structure::transfer::SenderEvidence;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::borrow::Cow;
use storage::db::InMemoryDB;
use transient_crypto::curve::Fr;
use transient_crypto::merkle_tree::MerkleTree;
use transient_crypto::proofs::{PARAMS_VERIFIER, ProofPreimage, Zkir};
use coin_structure::custom_spend::ShieldedTokenPreimage;
use zkir_v4::IrSource;

fn spend_v4() -> IrSource {
    crate::spend_ir::spend_ir(false).clone()
}

enum Owner {
    User(SecretKey),
    Contract(ContractAddress),
}

impl Owner {
    fn evidence(&self) -> SenderEvidence<'_> {
        match self {
            Owner::User(sk) => SenderEvidence::User(Cow::Borrowed(sk)),
            Owner::Contract(addr) => SenderEvidence::Contract(*addr),
        }
    }
}

fn random_owner(rng: &mut StdRng, contract: bool) -> Owner {
    if contract {
        Owner::Contract(rng.r#gen())
    } else {
        Owner::User(SecretKey(rng.r#gen()))
    }
}

fn spend(rng: &mut StdRng, owner: &Owner) -> (Input<ProofPreimage, InMemoryDB>, u16) {
    let mt_index = rng.gen_range(0..1024);
    let qcoin = QualifiedCoinInfo {
        nonce: rng.r#gen(),
        type_: ShieldedTokenType(Default::default()),
        value: rng.r#gen(),
        mt_index,
    };
    let preimage = ShieldedTokenPreimage {
        domain_sep: rng.r#gen(),
        contract_address: rng.r#gen(),
        rule: Default::default(),
    };
    let qcoin = QualifiedCoinInfo {
        type_: preimage.token_type(),
        ..qcoin
    };
    let commitment = CoinInfo::from(&qcoin).commitment(&owner.evidence().into());
    let mut tree = MerkleTree::<(), InMemoryDB>::blank(32);
    for _ in 0..rng.gen_range(0..4) {
        let other = rng.gen_range(0..1024);
        if other != mt_index {
            tree = tree
                .try_update_hash(other, rng.r#gen(), ())
                .expect("blank tree accepts updates")
                .rehash();
        }
    }
    let tree = tree
        .try_update_hash(mt_index, commitment.0, ())
        .expect("blank tree accepts updates")
        .rehash();
    let segment = rng.r#gen();
    let inp = Input::new_from_secret_key(
        rng,
        &qcoin,
        Some(segment),
        owner.evidence(),
        &tree,
        &preimage,
        None,
    )
    .expect("spend preimage must build");
    (inp, segment)
}

#[test]
fn spend_v4_accepts_spend_preimages() {
    let ir = spend_v4();
    let mut rng = StdRng::seed_from_u64(0x5e4d);
    for i in 0..16 {
        let owner = random_owner(&mut rng, i % 2 == 1);
        let (inp, _) = spend(&mut rng, &owner);
        ir.check(&inp.proof)
            .unwrap_or_else(|e| panic!("spend {i} must satisfy spend.v4.zkir: {e}"));
    }
}

fn corruptions(preimage: &ProofPreimage, contract: bool) -> Vec<(&'static str, ProofPreimage)> {
    let with_input = |name, idx: usize, f: &dyn Fn(Fr) -> Fr| {
        let mut p = preimage.clone();
        p.inputs[idx] = f(p.inputs[idx]);
        (name, p)
    };
    let plus_one = |x: Fr| x + Fr::from(1u64);
    let flip = |x: Fr| Fr::from(1u64) - x;
    let len = preimage.inputs.len();
    let secret = if contract { 4 } else { 2 };
    let mut out = vec![
        with_input("secret", secret, &plus_one),
        with_input("ownership side", 0, &flip),
        with_input("leaf", 6, &plus_one),
        with_input("sibling", 7, &plus_one),
        with_input("direction", 8, &flip),
        with_input("top sibling", 69, &plus_one),
        with_input("top direction", 70, &flip),
        with_input("domain separator", 72, &plus_one),
        with_input("type contract", 74, &plus_one),
        with_input("nonce", len - 5, &plus_one),
        with_input("token type high byte", len - 4, &plus_one),
        with_input("token type", len - 3, &plus_one),
        with_input("value", len - 2, &plus_one),
        with_input("randomness", len - 1, &plus_one),
    ];
    let mut p = preimage.clone();
    p.public_transcript_outputs[1] = p.public_transcript_outputs[1] + Fr::from(1u64);
    out.push(("segment", p));
    out
}

#[test]
fn spend_v4_rejects_corrupt_preimages() {
    let ir = spend_v4();
    let mut rng = StdRng::seed_from_u64(0xbad);
    for contract in [false, true] {
        let owner = random_owner(&mut rng, contract);
        let (inp, _) = spend(&mut rng, &owner);
        for (name, preimage) in corruptions(&inp.proof, contract) {
            assert!(
                ir.check(&preimage).is_err(),
                "a preimage with a changed {name} (contract: {contract}) must be rejected"
            );
        }
    }
}

#[tokio::test]
async fn spend_v4_proof_verifies_against_the_spend_statement() {
    let ir = spend_v4();
    let params = ZswapResolver(
        MidnightDataProvider::new(
            FetchMode::Synchronous,
            OutputMode::Log,
            ZSWAP_EXPECTED_FILES.to_owned(),
        )
        .expect("zswap data provider"),
    );
    let (pk, vk) = ir.keygen(&params).await.expect("keygen");
    let mut rng = StdRng::seed_from_u64(0x900d);
    for contract in [false, true] {
        let owner = random_owner(&mut rng, contract);
        let (inp, segment) = spend(&mut rng, &owner);
        let (proof, pis, _) = ir
            .prove(&mut rng, &params, pk.clone(), &inp.proof)
            .await
            .expect("prove");
        let statement = inp.spend_statement(segment, false);
        assert_eq!(pis, statement, "contract: {contract}");
        let mut wrong = statement.clone();
        let last = wrong.len() - 1;
        wrong[last] = wrong[last] + Fr::from(1u64);
        vk.verify(&PARAMS_VERIFIER, &proof, statement.into_iter())
            .expect("proof verifies against the ledger's spend statement");
        assert!(
            vk.verify(&PARAMS_VERIFIER, &proof, wrong.into_iter())
                .is_err(),
            "proof must not verify against another statement"
        );
    }
}
