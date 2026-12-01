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
//! spend proves and publishes.

#[path = "../examples/guards/mod.rs"]
mod guards;

use base_crypto::data_provider::{FetchMode, MidnightDataProvider, OutputMode};
use base_crypto::hash::HashOutput;
use coin_structure::coin::{Info as CoinInfo, QualifiedInfo as QualifiedCoinInfo};
use coin_structure::contract::ContractAddress;
use coin_structure::custom_spend::{ShieldedTokenTypePreimage, SpendRuleDescriptor};
use coin_structure::transfer::{Recipient, SenderEvidence};
use midnight_zswap::error::OfferCreationFailed;
use midnight_zswap::keys::SecretKeys;
use midnight_zswap::local::State;
use midnight_zswap::prove::ZswapResolver;
use midnight_zswap::spend_ir::{check_spend, guard_payload, prove_guard};
use midnight_zswap::{
    GUARD_RESERVED_LEN, GUARDED_SPEND_KEY_LOCATION, GuardProof, GuardedSpend, Input, Output,
    PLAIN_SPEND_KEY_LOCATION, ZSWAP_EXPECTED_FILES, guard_args,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::borrow::Cow;
use storage::db::InMemoryDB;
use transient_crypto::curve::Fr;
use transient_crypto::merkle_tree::MerkleTree;
use transient_crypto::proofs::{ProofPreimage, Zkir};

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

fn zero_reserved() -> Vec<Fr> {
    vec![Fr::from(0u64); GUARD_RESERVED_LEN]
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
    let proof = GuardedSpend {
        proof: GuardProof {
            verifier_key: vec![1, 2, 3],
            proof: vec![4, 5, 6],
        },
        reserved: zero_reserved(),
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
    // It publishes today's nullifier of the coin.
    assert_eq!(
        input.nullifier,
        CoinInfo::from(&gcoin).nullifier(&SenderEvidence::Contract(contract))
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

/// A type guarded by the accept-all guard, whose guard proofs the test
/// makes on any arguments.
struct OpenGuard {
    guard: zkir_v4::IrSource,
    preimage: ShieldedTokenTypePreimage,
    params: ZswapResolver,
}

impl OpenGuard {
    async fn new(rng: &mut StdRng) -> Self {
        let params = params();
        let guard = guards::open_guard_ir();
        let vk = guard.keygen_vk(&params).await.expect("guard keygen");
        let preimage = ShieldedTokenTypePreimage {
            contract_address: ContractAddress(HashOutput(rng.r#gen())),
            domain_sep: HashOutput(rng.r#gen()),
            descriptor: Some(SpendRuleDescriptor::guard(
                guard_payload(&vk).expect("a guard key"),
            )),
        };
        OpenGuard {
            guard,
            preimage,
            params,
        }
    }

    fn coin(&self, rng: &mut StdRng) -> CoinInfo {
        CoinInfo {
            nonce: rng.r#gen(),
            type_: self.preimage.token_type(),
            value: 10,
        }
    }

    /// A guard proof on the arguments of a spend of `coin` from `tree` by
    /// `sender`, as that sender computes them.
    async fn spend(
        &self,
        rng: &mut StdRng,
        coin: &CoinInfo,
        tree: &MerkleTree<(), InMemoryDB>,
        sender: &SenderEvidence<'_>,
    ) -> GuardedSpend {
        let contract = match sender {
            SenderEvidence::Contract(addr) => Some(*addr),
            SenderEvidence::User(_) => None,
        };
        let args = guard_args(
            coin,
            tree.root().expect("a rehashed tree"),
            coin.nullifier(sender),
            contract,
            &zero_reserved(),
        );
        let (proof, _) = prove_guard(rng.clone(), &self.params, &self.guard, &args, &[])
            .await
            .expect("the open guard accepts any arguments");
        GuardedSpend {
            proof,
            reserved: zero_reserved(),
        }
    }
}

/// A guarded spend of a user's coin proves the coin's secret key, as today:
/// even with a guard that accepts every spend, a wallet with another key
/// cannot spend the coin.
#[tokio::test]
async fn a_guarded_spend_of_a_users_coin_needs_its_key() {
    let mut rng = StdRng::seed_from_u64(0x9c);
    let open = OpenGuard::new(&mut rng).await;
    let owner = SecretKeys::from_rng_seed(&mut rng);
    let coin = open.coin(&mut rng);
    let output = Output::<ProofPreimage, InMemoryDB>::new(
        &mut rng,
        &coin,
        None,
        &owner.coin_public_key(),
        None,
    )
    .expect("output creation");
    let tree = MerkleTree::<(), InMemoryDB>::blank(32)
        .try_update_hash(0, output.coin_com.0, ())
        .expect("fresh tree")
        .rehash();

    let attempt = async |rng: &mut StdRng, keys: &SecretKeys| {
        let sender = SenderEvidence::User(Cow::Borrowed(&keys.coin_secret_key));
        let guard = open.spend(rng, &coin, &tree, &sender).await;
        let (_, transient) = State::<InMemoryDB>::new()
            .spend_from_output(
                rng,
                keys,
                &coin.qualify(0),
                None,
                output.clone(),
                &open.preimage,
                Some(guard),
            )
            .expect("spend construction");
        assert_eq!(transient.nullifier, coin.nullifier(&sender));
        check_spend(&transient.proof_input)
    };

    attempt(&mut rng, &owner)
        .await
        .expect("the owner's key spends the coin");
    let thief = SecretKeys::from_rng_seed(&mut rng);
    assert!(
        attempt(&mut rng, &thief).await.is_err(),
        "another key must not spend the coin"
    );
}

/// A guarded spend of a contract's coin proves the contract that holds it,
/// as today: another contract cannot spend it, whatever the guard.
#[tokio::test]
async fn a_guarded_spend_of_a_contracts_coin_needs_its_contract() {
    let mut rng = StdRng::seed_from_u64(0x9d);
    let open = OpenGuard::new(&mut rng).await;
    let holder = ContractAddress(HashOutput(rng.r#gen()));
    let coin = open.coin(&mut rng);
    let tree = MerkleTree::<(), InMemoryDB>::blank(32)
        .try_update_hash(0, coin.commitment(&Recipient::Contract(holder)).0, ())
        .expect("fresh tree")
        .rehash();

    let attempt = async |rng: &mut StdRng, contract: ContractAddress| {
        let sender = SenderEvidence::Contract(contract);
        let guard = open.spend(rng, &coin, &tree, &sender).await;
        let input = spend(
            rng,
            &coin.qualify(0),
            &tree,
            contract,
            &open.preimage,
            Some(guard),
        )
        .expect("spend construction");
        assert_eq!(input.nullifier, coin.nullifier(&sender));
        check_spend(&input.proof)
    };

    attempt(&mut rng, holder)
        .await
        .expect("the holding contract spends the coin");
    let other = ContractAddress(HashOutput(rng.r#gen()));
    assert!(
        attempt(&mut rng, other).await.is_err(),
        "another contract must not spend the coin"
    );
}
