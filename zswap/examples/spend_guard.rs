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

//! A guarded spend, end to end.
//!
//! The guarded spend circuit makes today's spend checks: the coin's
//! membership in the tree, its commitment, its ownership by the coin secret
//! key and today's nullifier. It also verifies the guard that the coin's
//! token type names. This example uses the open guard (`guards/open.zkir`),
//! which adds no condition, so the guarded spend proves what a plain spend
//! proves, and publishes the same nullifier.
//!
//! The example creates a token type whose descriptor names the open guard,
//! gives a wallet a coin of that type, proves the guard, proves the spend
//! through the guarded circuit with the wallet's key and verifies the
//! result.
//!
//! Run it with:
//!
//! ```text
//! cargo run --release -p midnight-zswap --example spend_guard
//! ```
//!
//! The guarded spend proof needs about 19 GB of memory. The example
//! downloads any missing public parameters into the local cache (see
//! `MidnightDataProvider`).

#[path = "guards/mod.rs"]
mod guards;

use base_crypto::data_provider::{FetchMode, MidnightDataProvider, OutputMode};
use base_crypto::hash::HashOutput;
use coin_structure::coin::Info as CoinInfo;
use coin_structure::contract::ContractAddress;
use coin_structure::custom_spend::{ShieldedTokenTypePreimage, SpendRuleDescriptor};
use coin_structure::transfer::SenderEvidence;
use midnight_zswap::keys::SecretKeys;
use midnight_zswap::local::State;
use midnight_zswap::prove::ZswapResolver;
use midnight_zswap::spend_ir::{guard_payload, prove_guard, prove_spend};
use midnight_zswap::{GUARD_RESERVED_LEN, GuardedSpend, Input, ZSWAP_EXPECTED_FILES, guard_args};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::borrow::Cow;
use std::sync::Arc;
use storage::db::InMemoryDB;
use transient_crypto::curve::Fr;
use transient_crypto::proofs::Zkir;

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let mut rng = StdRng::seed_from_u64(0x5e);
    let params = ZswapResolver(MidnightDataProvider::new(
        FetchMode::OnDemand,
        OutputMode::Log,
        ZSWAP_EXPECTED_FILES.to_owned(),
    )?);

    // 1. The open guard, and the descriptor payload that names it.
    let guard = guards::open_guard_ir();
    let model = guard.model();
    println!("open guard: k = {}, rows = {}", model.k(), model.rows());
    let guard_vk = guard.keygen_vk(&params).await?;
    let payload = guard_payload(&guard_vk)?;
    println!("guard vk_id payload: {}", hex::encode(payload.0));

    // 2. A token type guarded by the open guard.
    let preimage = ShieldedTokenTypePreimage {
        contract_address: ContractAddress(HashOutput(rng.r#gen())),
        domain_sep: HashOutput(rng.r#gen()),
        descriptor: Some(SpendRuleDescriptor::guard(payload)),
    };
    let token_type = preimage.token_type();
    println!("guarded token type: {}", hex::encode(token_type.0.0));

    // 3. A wallet that holds a coin of that type.
    let keys = SecretKeys::from_rng_seed(&mut rng);
    let coin = CoinInfo {
        nonce: rng.r#gen(),
        type_: token_type,
        value: 1_000,
    };
    let wallet = State::<InMemoryDB>::new().insert_coin(&keys, coin)?;
    let qualified = coin.qualify(0);
    let root = wallet.merkle_tree.root().expect("the tree is rehashed");

    // 4. The guard proof, on the spend's arguments. The nullifier is the
    // coin's nullifier, as today's spend derives it from the coin's key.
    let sender = SenderEvidence::User(Cow::Borrowed(&keys.coin_secret_key));
    let nullifier = coin.nullifier(&sender);
    let reserved = vec![Fr::from(0u64); GUARD_RESERVED_LEN];
    let args = guard_args(&coin, root, nullifier, None, &reserved);
    let (guard_proof, _) = prove_guard(rng.clone(), &params, &guard, &args, &[]).await?;
    println!("guard proof: {} bytes", guard_proof.proof.len());

    // 5. The spend, through the guarded circuit, with the coin's key.
    let (_, input) = wallet.spend(
        &mut rng,
        &keys,
        &qualified,
        None,
        &preimage,
        Some(GuardedSpend {
            proof: guard_proof,
            reserved,
        }),
    )?;
    let (proof, _) = prove_spend(rng.clone(), &params, &input.proof).await?;
    println!(
        "guarded spend proof: {} accumulator(s)",
        proof.accumulators.len()
    );

    // 6. The ledger's check of the proven input.
    let proven = Input::<_, InMemoryDB> {
        nullifier: input.nullifier,
        value_commitment: input.value_commitment,
        contract_address: input.contract_address.clone(),
        merkle_tree_root: input.merkle_tree_root,
        proof: Arc::new(proof),
    };
    proven.well_formed(0)?;
    println!("the guarded spend verifies");

    // 7. The published nullifier is today's nullifier of the coin.
    assert_eq!(proven.nullifier, nullifier);
    println!("published nullifier: {}", hex::encode(proven.nullifier.0.0));
    Ok(())
}
