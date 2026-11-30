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

//! The arguments a guard is handed, and which spends a wallet builds for
//! which token types.

use base_crypto::hash::HashOutput;
use coin_structure::coin::{Info as CoinInfo, QualifiedInfo as QualifiedCoinInfo, SecretKey};
use coin_structure::contract::ContractAddress;
use coin_structure::custom_spend::{ShieldedTokenTypePreimage, SpendRuleDescriptor};
use coin_structure::transfer::{Recipient, SenderEvidence};
use midnight_zswap::error::OfferCreationFailed;
use midnight_zswap::{
    GUARD_ARGS_LEN, GUARDED_SPEND_KEY_LOCATION, GuardProof, Input, PLAIN_SPEND_KEY_LOCATION,
    guard_args,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::borrow::Cow;
use storage::db::InMemoryDB;
use transient_crypto::curve::Fr;
use transient_crypto::merkle_tree::MerkleTree;
use transient_crypto::proofs::ProofPreimage;
use transient_crypto::repr::FieldRepr;

fn fields<T: FieldRepr>(value: &T) -> Vec<Fr> {
    let mut out = Vec::new();
    value.field_repr(&mut out);
    out
}

fn coin(rng: &mut StdRng) -> QualifiedCoinInfo {
    CoinInfo {
        nonce: rng.r#gen(),
        type_: rng.r#gen(),
        value: rng.r#gen::<u64>() as u128,
    }
    .qualify(rng.gen_range(0..1024))
}

/// `guard(coin, nullifier, spender, reserved: Vector<16, Field>)`, in the
/// ledger's field encoding.
#[test]
fn guard_arguments_follow_the_guard_header() {
    let mut rng = StdRng::seed_from_u64(0x9a);
    assert_eq!(GUARD_ARGS_LEN, 6 + 2 + 5 + 16);
    let zero = Fr::from(0u64);

    let sk = SecretKey(rng.r#gen());
    let user = SenderEvidence::User(Cow::Borrowed(&sk));
    let qcoin = coin(&mut rng);
    let args = guard_args(&qcoin, &user);
    assert_eq!(args.len(), GUARD_ARGS_LEN);
    assert_eq!(args[..6], fields(&qcoin)[..]);
    assert_eq!(
        args[6..8],
        fields(&CoinInfo::from(&qcoin).nullifier(&user))[..]
    );
    let Recipient::User(pk) = Recipient::from(user.clone()) else {
        unreachable!()
    };
    assert_eq!(args[8], Fr::from(1u64));
    assert_eq!(args[9..11], fields(&pk)[..]);
    assert_eq!(args[11..13], [zero; 2]);
    assert_eq!(args[13..], [zero; 16]);

    let contract = ContractAddress(HashOutput(rng.r#gen()));
    let held = SenderEvidence::Contract(contract);
    let args = guard_args(&qcoin, &held);
    assert_eq!(args.len(), GUARD_ARGS_LEN);
    assert_eq!(
        args[6..8],
        fields(&CoinInfo::from(&qcoin).nullifier(&held))[..]
    );
    assert_eq!(args[8], zero);
    assert_eq!(args[9..11], [zero; 2]);
    assert_eq!(args[11..13], fields(&contract)[..]);
    assert_eq!(args[13..], [zero; 16]);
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
    guard: Option<GuardProof>,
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
    let proof = GuardProof {
        verifier_key: vec![1, 2, 3],
        proof: vec![4, 5, 6],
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
