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

//! Which spends a wallet builds for which token types, and what a guarded
//! spend publishes.

use base_crypto::hash::HashOutput;
use coin_structure::coin::{Info as CoinInfo, Nullifier, QualifiedInfo as QualifiedCoinInfo};
use coin_structure::contract::ContractAddress;
use coin_structure::custom_spend::{ShieldedTokenTypePreimage, SpendRuleDescriptor};
use coin_structure::transfer::Recipient;
use midnight_zswap::error::OfferCreationFailed;
use midnight_zswap::{
    GUARD_RESERVED_LEN, GUARDED_SPEND_KEY_LOCATION, GuardProof, GuardedSpend, Input,
    PLAIN_SPEND_KEY_LOCATION, guarded_nullifier,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use storage::db::InMemoryDB;
use transient_crypto::curve::Fr;
use transient_crypto::merkle_tree::MerkleTree;
use transient_crypto::proofs::ProofPreimage;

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
        value: 10,
    };
    let tree = MerkleTree::<(), InMemoryDB>::blank(32)
        .try_update_hash(0, coin.commitment(&Recipient::Contract(contract)).0, ())
        .expect("fresh tree")
        .rehash();
    (coin.qualify(0), tree)
}

fn spend(
    rng: &mut StdRng,
    coin: &QualifiedCoinInfo,
    tree: &MerkleTree<(), InMemoryDB>,
    contract: ContractAddress,
    preimage: &ShieldedTokenTypePreimage,
    guard: Option<GuardedSpend>,
) -> Result<Input<ProofPreimage, InMemoryDB>, OfferCreationFailed> {
    Input::new_contract_owned(rng, coin, None, contract, tree, preimage, guard)
}

/// A guarded type's spend needs a guard proof and uses the guarded circuit;
/// an unguarded type's takes none and uses the plain circuit.
#[test]
fn the_descriptor_selects_the_spend_circuit() {
    let mut rng = StdRng::seed_from_u64(0x9b);
    let contract = ContractAddress(HashOutput(rng.r#gen()));
    let unguarded = ShieldedTokenTypePreimage {
        contract_address: ContractAddress(HashOutput(rng.r#gen())),
        domain_sep: HashOutput(rng.r#gen()),
        descriptor: None,
    };
    let guarded = ShieldedTokenTypePreimage {
        descriptor: Some(SpendRuleDescriptor::guard(HashOutput([5u8; 32]))),
        ..unguarded
    };
    let guard_nullifier: Nullifier = rng.r#gen();
    let proof = GuardedSpend {
        proof: GuardProof {
            verifier_key: vec![1, 2, 3],
            proof: vec![4, 5, 6],
        },
        nullifier: guard_nullifier,
        reserved: vec![Fr::from(0u64); GUARD_RESERVED_LEN],
    };

    let (coin, tree) = held_coin(&mut rng, &unguarded, contract);
    let plain = spend(&mut rng, &coin, &tree, contract, &unguarded, None).expect("plain spend");
    assert_eq!(plain.proof.key_location.0, PLAIN_SPEND_KEY_LOCATION);
    assert!(plain.proof.inner_proofs.is_empty());
    assert!(matches!(
        spend(
            &mut rng,
            &coin,
            &tree,
            contract,
            &unguarded,
            Some(proof.clone())
        ),
        Err(OfferCreationFailed::UnexpectedGuardProof(_))
    ));

    let (gcoin, gtree) = held_coin(&mut rng, &guarded, contract);
    assert!(matches!(
        spend(&mut rng, &gcoin, &gtree, contract, &guarded, None),
        Err(OfferCreationFailed::GuardProofRequired(_))
    ));
    let input = spend(&mut rng, &gcoin, &gtree, contract, &guarded, Some(proof))
        .expect("guarded spend construction");
    assert_eq!(input.proof.key_location.0, GUARDED_SPEND_KEY_LOCATION);
    assert_eq!(input.proof.inner_proofs.len(), 1);
    assert_eq!(input.proof.inner_vks.len(), 1);
    // It publishes the guard's nullifier, in the type's namespace, and
    // takes no secret: the guard proves ownership.
    assert_eq!(
        input.nullifier,
        guarded_nullifier(gcoin.type_, guard_nullifier)
    );
    assert_eq!(input.contract_address.as_deref(), Some(&contract));

    // The preimage must derive the coin's type, and its descriptor must be
    // one the ledger defines.
    assert!(matches!(
        spend(&mut rng, &coin, &tree, contract, &guarded, None),
        Err(OfferCreationFailed::TypePreimageMismatch(_))
    ));
    let undefined = ShieldedTokenTypePreimage {
        descriptor: Some(SpendRuleDescriptor {
            mode: 2,
            version: 1,
            payload: HashOutput([5u8; 32]),
        }),
        ..unguarded
    };
    let (ucoin, utree) = held_coin(&mut rng, &undefined, contract);
    assert!(matches!(
        spend(&mut rng, &ucoin, &utree, contract, &undefined, None),
        Err(OfferCreationFailed::UndefinedSpendRule(_))
    ));
}
