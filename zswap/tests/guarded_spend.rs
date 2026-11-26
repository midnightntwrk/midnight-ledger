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

//! The guarded spend circuit: it spends a coin without a rule with the
//! published `ACCEPT_ALL` proof, and a coin of a guarded type only with a
//! proof of the guard its descriptor names, on the spend's arguments.

#![cfg(feature = "proof-verifying")]

use base_crypto::data_provider::{FetchMode, MidnightDataProvider, OutputMode};
use base_crypto::hash::HashOutput;
use coin_structure::coin::{Info as CoinInfo, QualifiedInfo as QualifiedCoinInfo};
use coin_structure::contract::ContractAddress;
use coin_structure::custom_spend::{ShieldedTokenPreimage, SpendRule};
use coin_structure::transfer::{Recipient, SenderEvidence};
use midnight_zswap::prove::ZswapResolver;
use midnight_zswap::spend_ir::{guard_payload, prove_guard, prove_spend, secret_key_guard_ir};
use midnight_zswap::{
    GUARD_ARGS_LEN, GuardProof, GuardedSpend, Input, SpendRecipient, ZSWAP_EXPECTED_FILES,
    guard_args,
};
use rand::{Rng, SeedableRng};
use rand::rngs::StdRng as ChaCha20Rng;
use std::sync::Arc;
use storage::db::InMemoryDB;
use transient_crypto::curve::Fr;
use transient_crypto::hash::transient_hash;
use transient_crypto::merkle_tree::MerkleTree;
use transient_crypto::proofs::{DeferredAccumulator, Proof, ProofPreimage};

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
fn contract_coin(
    rng: &mut ChaCha20Rng,
    preimage: &ShieldedTokenPreimage,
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

/// The input with its proof in place of its preimage.
fn proven(input: &Input<ProofPreimage, InMemoryDB>, proof: Proof) -> Input<Proof, InMemoryDB> {
    Input {
        nullifier: input.nullifier,
        value_commitment: input.value_commitment,
        contract_address: input.contract_address.clone(),
        merkle_tree_root: input.merkle_tree_root,
        named_output: input.named_output.clone(),
        proof: Arc::new(proof),
    }
}

#[tokio::test]
async fn guarded_spends_verify_exactly_with_their_guard() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x9a);
    let params = params();
    let contract = ContractAddress(HashOutput(rng.r#gen()));
    let recipient = SpendRecipient::Contract(contract);
    let issuer = ContractAddress(HashOutput(rng.r#gen()));
    let sk: Fr = rng.r#gen();
    let guard = secret_key_guard_ir(transient_hash(&[sk]));
    let zeros = vec![Fr::from(0u64); GUARD_ARGS_LEN];
    let (_, guard_vk) = prove_guard(rng.clone(), &params, &guard, &zeros, &[sk])
        .await
        .expect("the guard accepts its secret");
    let plain = ShieldedTokenPreimage {
        domain_sep: HashOutput(rng.r#gen()),
        contract_address: issuer,
        rule: SpendRule::Empty,
    };
    let gated = ShieldedTokenPreimage {
        rule: SpendRule::guard(guard_payload(&guard_vk).unwrap()),
        ..plain
    };

    // A coin without a rule spends through the guarded circuit with
    // `ACCEPT_ALL`, and discloses no output.
    let (qcoin, tree) = contract_coin(&mut rng, &plain, contract);
    let input = Input::<ProofPreimage, InMemoryDB>::new_contract_owned(
        &mut rng,
        &qcoin,
        None,
        contract,
        &tree,
        &plain,
        Some(GuardedSpend {
            recipient,
            output: None,
            guard: None,
        }),
    )
    .expect("spend construction");
    let (proof, _) = prove_spend(rng.clone(), &params, &input.proof)
        .await
        .expect("an unguarded coin proves through the guarded circuit");
    assert_eq!(proof.accumulators.len(), 1);
    let spent = proven(&input, proof);
    spent.well_formed(0).expect("an unguarded guarded spend verifies");
    assert!(spent.well_formed(1).is_err(), "the statement binds the segment");

    // A guarded coin spends with a proof of its guard on its spend's
    // arguments, and names its output.
    let (gcoin, gtree) = contract_coin(&mut rng, &gated, contract);
    let output = CoinInfo {
        nonce: rng.r#gen(),
        type_: gated.token_type(),
        value: gcoin.value,
    };
    let args = guard_args(
        &gcoin,
        &SenderEvidence::Contract(contract),
        &recipient,
        Some(&output),
    );
    let spend = |guard: GuardProof, rng: &mut ChaCha20Rng| {
        Input::<ProofPreimage, InMemoryDB>::new_contract_owned(
            rng,
            &gcoin,
            None,
            contract,
            &gtree,
            &gated,
            Some(GuardedSpend {
                recipient,
                output: Some(output),
                guard: Some(guard),
            }),
        )
        .expect("spend construction")
    };
    let (good, _) = prove_guard(rng.clone(), &params, &guard, &args, &[sk])
        .await
        .unwrap();
    let input = spend(good, &mut rng);
    assert_eq!(
        input.named_output.as_deref().copied(),
        Some(output.commitment(&Recipient::Contract(contract)))
    );
    let (proof, _) = prove_spend(rng.clone(), &params, &input.proof)
        .await
        .expect("a guarded coin proves with its guard");
    let spent = proven(&input, proof);
    spent.well_formed(0).expect("a guarded spend verifies");

    // The proof binds its disclosed output, and its accumulator.
    let mut renamed = spent.clone();
    renamed.named_output = None;
    assert!(renamed.well_formed(0).is_err());
    let mut identity = spent.clone();
    let mut proof = (*identity.proof).clone();
    proof.accumulators = vec![DeferredAccumulator {
        lhs: Default::default(),
        rhs: Default::default(),
    }];
    identity.proof = Arc::new(proof);
    assert!(identity.well_formed(0).is_err());

    // A proof of another guard does not bind to the descriptor.
    let other = secret_key_guard_ir(transient_hash(&[sk + Fr::from(1u64)]));
    let (wrong_guard, _) = prove_guard(rng.clone(), &params, &other, &args, &[sk + Fr::from(1u64)])
        .await
        .unwrap();
    assert!(
        prove_spend(rng.clone(), &params, &spend(wrong_guard, &mut rng).proof)
            .await
            .is_err()
    );
}
