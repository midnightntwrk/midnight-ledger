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

//! The guarded shell circuit spends a coin of a guarded type only with a
//! proof of the guard its descriptor names, on the spend's arguments. The
//! guard here is PoC 1, the hash-preimage guard.
//!
//! Each guarded proof needs about 19 GB: run this test on its own.

#![cfg(feature = "proof-verifying")]

use base_crypto::data_provider::{FetchMode, MidnightDataProvider, OutputMode};
use base_crypto::hash::HashOutput;
use coin_structure::coin::{Info as CoinInfo, QualifiedInfo as QualifiedCoinInfo};
use coin_structure::contract::ContractAddress;
use coin_structure::custom_spend::{ShieldedTokenTypePreimage, SpendRuleDescriptor};
use coin_structure::transfer::{Recipient, SenderEvidence};
use midnight_zswap::prove::ZswapResolver;
use midnight_zswap::spend_ir::{guard_payload, prove_guard, prove_spend, prove_spend_unchecked};
use midnight_zswap::{
    GUARD_RESERVED_LEN, GuardedSpend, Input, ZSWAP_EXPECTED_FILES, guard_args, guarded_nullifier,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::sync::Arc;
use storage::db::InMemoryDB;
use transient_crypto::curve::Fr;
use transient_crypto::merkle_tree::MerkleTree;
use transient_crypto::proofs::{DeferredAccumulator, Proof, ProofPreimage, Zkir};

#[path = "../examples/guards/mod.rs"]
mod guards;
use guards::{
    OTHER_PREIMAGE_VALUE, PREIMAGE_VALUE, other_preimage_guard_ir, preimage_guard_inputs,
    preimage_guard_ir,
};

fn params() -> ZswapResolver {
    ZswapResolver(
        MidnightDataProvider::new(
            FetchMode::Synchronous,
            OutputMode::Log,
            ZSWAP_EXPECTED_FILES.to_owned(),
        )
        .expect("zswap data provider"),
    )
}

/// A contract-held coin of the type `preimage` derives, at index 0 of a
/// one-leaf tree.
fn held_coin(
    rng: &mut StdRng,
    preimage: &ShieldedTokenTypePreimage,
    contract: ContractAddress,
) -> (QualifiedCoinInfo, MerkleTree<(), InMemoryDB>) {
    let coin = CoinInfo {
        nonce: rng.r#gen(),
        type_: preimage.token_type(),
        value: rng.r#gen::<u64>() as u128,
    };
    let tree = MerkleTree::<(), InMemoryDB>::blank(32)
        .try_update_hash(0, coin.commitment(&Recipient::Contract(contract)).0, ())
        .expect("fresh tree")
        .rehash();
    (coin.qualify(0), tree)
}

/// The input with `proof` in place of its preimage.
fn proven(input: &Input<ProofPreimage, InMemoryDB>, proof: Proof) -> Input<Proof, InMemoryDB> {
    Input {
        nullifier: input.nullifier,
        value_commitment: input.value_commitment,
        contract_address: input.contract_address.clone(),
        merkle_tree_root: input.merkle_tree_root,
        proof: Arc::new(proof),
    }
}

#[tokio::test]
async fn guarded_spends_verify_exactly_with_their_guard() {
    let mut rng = StdRng::seed_from_u64(0x9a);
    let params = params();
    let contract = ContractAddress(HashOutput(rng.r#gen()));
    let x = Fr::from(PREIMAGE_VALUE);
    let guard = preimage_guard_ir();
    let guard_vk = guard.keygen_vk(&params).await.expect("guard keygen");
    let gated = ShieldedTokenTypePreimage {
        contract_address: ContractAddress(HashOutput(rng.r#gen())),
        domain_sep: HashOutput(rng.r#gen()),
        descriptor: Some(SpendRuleDescriptor::guard(
            guard_payload(&guard_vk).unwrap(),
        )),
    };
    let (coin, tree) = held_coin(&mut rng, &gated, contract);
    let info = CoinInfo::from(&coin);
    let sender = SenderEvidence::Contract(contract);
    let nullifier = info.nullifier(&sender);
    let root = tree.root().unwrap();
    let path = tree
        .path_for_leaf(0, ((), info.commitment(&Recipient::Contract(contract)).0))
        .unwrap();
    let reserved = vec![Fr::from(0u64); GUARD_RESERVED_LEN];
    let args = guard_args(&info, root, nullifier, Some(contract), &reserved);
    let witnesses = preimage_guard_inputs(&coin, &sender, &path, x);
    let spend = |proof, rng: &mut StdRng| {
        Input::<ProofPreimage, InMemoryDB>::new_contract_owned(
            rng,
            &coin,
            None,
            contract,
            &tree,
            &gated,
            Some(GuardedSpend {
                proof,
                nullifier,
                reserved: reserved.clone(),
            }),
        )
        .expect("spend construction")
    };

    // A proof of the guard on the spend's arguments spends the coin, and
    // publishes the guard's nullifier in the type's namespace.
    let (good, _) = prove_guard(rng.clone(), &params, &guard, &args, &witnesses)
        .await
        .unwrap();
    let input = spend(good, &mut rng);
    assert_eq!(input.nullifier, guarded_nullifier(coin.type_, nullifier));
    let (proof, _) = prove_spend(rng.clone(), &params, &input.proof)
        .await
        .expect("a guarded coin proves with its guard");
    assert_eq!(proof.accumulators.len(), 1);
    let spent = proven(&input, proof.clone());
    spent.well_formed(0).expect("a guarded spend verifies");
    assert!(
        spent.well_formed(1).is_err(),
        "the statement binds the segment"
    );

    // The ledger refuses the proof with its accumulator dropped to the
    // identity, or removed so that it claims the plain circuit.
    let mut identity = proof.clone();
    identity.accumulators = vec![DeferredAccumulator {
        lhs: Default::default(),
        rhs: Default::default(),
    }];
    assert!(proven(&input, identity).well_formed(0).is_err());
    let mut plain = proof;
    plain.accumulators.clear();
    assert!(proven(&input, plain).well_formed(0).is_err());

    // A valid guard proof on other arguments (here a reserved one, which
    // this guard does not read): an honest prover refuses it, and the ledger
    // refuses what a dishonest one makes of it, by the accumulator's pairing
    // check.
    let mut other_args = args.clone();
    *other_args.last_mut().unwrap() = Fr::from(1u64);
    let (wrong_args, _) = prove_guard(rng.clone(), &params, &guard, &other_args, &witnesses)
        .await
        .unwrap();
    let input = spend(wrong_args, &mut rng);
    assert!(
        prove_spend(rng.clone(), &params, &input.proof)
            .await
            .is_err()
    );
    let forged = prove_spend_unchecked(rng.clone(), &params, &input.proof)
        .await
        .expect("an unchecked prover proves a satisfied preimage");
    let err = proven(&input, forged)
        .well_formed(0)
        .expect_err("the ledger refuses a guard proof on other arguments");
    assert!(format!("{err:?}").contains("pairing"), "{err:?}");

    // A proof of another guard does not bind to the descriptor.
    let y = Fr::from(OTHER_PREIMAGE_VALUE);
    let other = other_preimage_guard_ir();
    let (wrong_guard, _) = prove_guard(
        rng.clone(),
        &params,
        &other,
        &args,
        &preimage_guard_inputs(&coin, &sender, &path, y),
    )
    .await
    .unwrap();
    assert!(
        prove_spend(rng.clone(), &params, &spend(wrong_guard, &mut rng).proof)
            .await
            .is_err()
    );
}
