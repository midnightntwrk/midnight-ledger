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

//! A guarded spend's named output must be an output or transient of its own
//! offer, and no two spends may name the same one.

use base_crypto::hash::HashOutput;
use coin_structure::coin::Info as CoinInfo;
use coin_structure::contract::ContractAddress;
use coin_structure::custom_spend::{ShieldedTokenPreimage, SpendRule};
use coin_structure::transfer::Recipient;
use midnight_zswap::error::MalformedOffer;
use midnight_zswap::{GuardedSpend, Input, Offer, Output, SpendRecipient};
use rand::{Rng, SeedableRng};
use rand::rngs::StdRng as ChaCha20Rng;
use storage::db::InMemoryDB;
use transient_crypto::merkle_tree::MerkleTree;
use transient_crypto::proofs::ProofPreimage;

type Pre = ProofPreimage;

struct Setup {
    rng: ChaCha20Rng,
    contract: ContractAddress,
    preimage: ShieldedTokenPreimage,
    coins: Vec<CoinInfo>,
    tree: MerkleTree<(), InMemoryDB>,
}

impl Setup {
    /// Two coins of an unguarded type, held by one contract.
    fn new() -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(0x4e);
        let contract = ContractAddress(HashOutput(rng.r#gen()));
        let preimage = ShieldedTokenPreimage::genesis(HashOutput(rng.r#gen()), SpendRule::Empty);
        let coins: Vec<CoinInfo> = (0..2)
            .map(|_| CoinInfo {
                nonce: rng.r#gen(),
                type_: preimage.token_type(),
                value: 10,
            })
            .collect();
        let mut tree = MerkleTree::<(), InMemoryDB>::blank(32);
        for (i, coin) in coins.iter().enumerate() {
            tree = tree
                .try_update_hash(
                    i as u64,
                    coin.commitment(&Recipient::Contract(contract)).0,
                    (),
                )
                .expect("fresh tree");
        }
        Setup {
            rng,
            contract,
            preimage,
            coins,
            tree: tree.rehash(),
        }
    }

    fn output(&mut self) -> (CoinInfo, Output<Pre, InMemoryDB>) {
        let coin = CoinInfo {
            nonce: self.rng.r#gen(),
            type_: self.preimage.token_type(),
            value: 10,
        };
        let out = Output::new_contract_owned(&mut self.rng, &coin, None, self.contract)
            .expect("output construction");
        (coin, out)
    }

    /// A guarded spend of coin `i`, naming `named`.
    fn input(&mut self, i: usize, named: CoinInfo) -> Input<Pre, InMemoryDB> {
        Input::new_contract_owned(
            &mut self.rng,
            &self.coins[i].qualify(i as u64),
            None,
            self.contract,
            &self.tree,
            &self.preimage,
            Some(GuardedSpend {
                recipient: SpendRecipient::Contract(self.contract),
                output: Some(named),
                guard: None,
            }),
        )
        .expect("spend construction")
    }
}

fn offer(
    inputs: Vec<Input<Pre, InMemoryDB>>,
    outputs: Vec<Output<Pre, InMemoryDB>>,
) -> Offer<Pre, InMemoryDB> {
    let mut offer = Offer {
        inputs: inputs.into(),
        outputs: outputs.into(),
        transient: vec![].into(),
        deltas: vec![].into(),
    };
    offer.normalize();
    offer
}

#[test]
fn named_output_must_be_in_the_offer() {
    let mut s = Setup::new();
    let (coin, out) = s.output();
    let input = s.input(0, coin);
    let named = *input
        .named_output
        .as_deref()
        .expect("a guarded spend names its output");
    assert_eq!(named, out.coin_com);

    assert!(offer(vec![input.clone()], vec![out]).well_formed(0).is_ok());

    // Another output does not stand in for the named one.
    let (_, other) = s.output();
    assert!(matches!(
        offer(vec![input], vec![other]).well_formed(0),
        Err(MalformedOffer::NamedOutputNotInOffer(com)) if com == named
    ));
}

#[test]
fn an_output_is_named_once() {
    let mut s = Setup::new();
    let (coin, out) = s.output();
    let first = s.input(0, coin);
    let second = s.input(1, coin);
    assert!(matches!(
        offer(vec![first.clone(), second], vec![out.clone()]).well_formed(0),
        Err(MalformedOffer::NamedOutputNamedTwice(com)) if com == out.coin_com
    ));

    // Each spend naming its own output is fine.
    let (coin2, out2) = s.output();
    let second = s.input(1, coin2);
    assert!(
        offer(vec![first, second], vec![out, out2])
            .well_formed(0)
            .is_ok()
    );
}
