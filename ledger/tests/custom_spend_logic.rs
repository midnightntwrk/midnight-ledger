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

//! Tests for custom spend logic, mode 2 (guards): a shielded token type whose
//! descriptor names a guard must only be spendable by also proving that
//! guard, on the spend's arguments.
//!
//! The guard here is a ZKIR inner circuit that checks knowledge of an
//! additional secret key: it proves `transient_hash(sk) = pk` for a `pk`
//! fixed in the circuit, so its verifying key, and hence the token type, is
//! bound to that key.

// As this test proves real zswap spends.
#![cfg(feature = "proving")]

use base_crypto::hash::HashOutput;
use base_crypto::rng::SplittableRng;
use coin_structure::coin::{Commitment, Info as CoinInfo, QualifiedInfo as QualifiedCoinInfo};
use coin_structure::contract::ContractAddress;
use coin_structure::custom_spend::{ShieldedTokenPreimage, SpendRule};
use coin_structure::transfer::SenderEvidence;
use lazy_static::lazy_static;
use midnight_ledger::error::MalformedTransaction;
use midnight_ledger::semantics::TransactionResult;
use midnight_ledger::structure::{
    ProofPreimageMarker, Signature, StandardTransaction, Transaction,
};
use midnight_ledger::test_utilities::{
    PUBLIC_PARAMS, Resolver, TestState, Tx, test_resolver, tx_prove,
};
use midnight_ledger::verify::WellFormedStrictness;
use midnight_ledger_v10 as midnight_ledger;
use rand::{Rng, SeedableRng, rngs::StdRng};
use std::borrow::Cow;
use std::sync::Arc;
use storage::arena::Sp;
use storage::db::InMemoryDB;
use transient_crypto::commitment::PedersenRandomness;
use transient_crypto::curve::Fr;
use transient_crypto::hash::transient_hash;
use transient_crypto::proofs::{DeferredAccumulator, Proof, VerifierKey, Zkir};
use zswap::error::{MalformedOffer, OfferCreationFailed};
use zswap::spend_ir::{guard_payload, prove_guard, prove_spend_unchecked, secret_key_guard_ir};
use zswap::{
    GUARD_ARGS_LEN, GuardProof, GuardedSpend, Input, Offer, Output, SpendRecipient, guard_args,
};

lazy_static! {
    static ref RESOLVER: Resolver = test_resolver("");
}

/// A guard for the holder of a secret key.
struct Guard {
    ir: zkir_v4::IrSource,
    vk: VerifierKey,
}

impl Guard {
    /// Keys the guard for the holder of `sk`.
    async fn setup(sk: Fr) -> Self {
        let ir = secret_key_guard_ir(transient_hash(&[sk]));
        let vk = ir.keygen_vk(&*PUBLIC_PARAMS).await.expect("guard keygen");
        Guard { ir, vk }
    }

    /// The mode 2 spend rule naming this guard: its `vk_id`.
    fn rule(&self) -> SpendRule {
        SpendRule::guard(guard_payload(&self.vk).expect("a guard key"))
    }

    /// A guard proof with `sk` on `args`, if the guard accepts `sk`.
    async fn prove(&self, rng: &mut StdRng, args: &[Fr], sk: Fr) -> Option<GuardProof> {
        prove_guard(rng.split(), &*PUBLIC_PARAMS, &self.ir, args, &[sk])
            .await
            .ok()
            .map(|(proof, _)| proof)
    }
}

/// How a test spends its coin.
enum Spend<'a> {
    /// Through the plain circuit.
    Plain,
    /// Through the guarded circuit, with no guard proof.
    Unproven,
    /// Through the guarded circuit, with a proof of `guard` by the holder of
    /// `sk`, on the spend's arguments, or with `tamper`, on other ones.
    Guarded {
        guard: &'a Guard,
        sk: Fr,
        tamper: bool,
    },
}

/// How far a spend got.
#[derive(Debug)]
#[allow(dead_code, reason = "read through `Debug`, in failure messages")]
enum Outcome {
    /// The wallet refused to construct it.
    NotConstructed(OfferCreationFailed),
    /// The prover refused to prove it.
    NotProven,
    /// The ledger refused it as malformed.
    Malformed(MalformedTransaction<InMemoryDB>),
    /// The ledger applied it, but it failed.
    Failed,
    Accepted,
}

type PreTx = Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>;

/// The state's coin of the type `preimage` derives.
fn coin_of(state: &TestState<InMemoryDB>, preimage: &ShieldedTokenPreimage) -> QualifiedCoinInfo {
    let token = preimage.token_type();
    *state
        .zswap
        .coins
        .iter()
        .find(|kv| kv.1.type_ == token)
        .expect("state must hold a coin of the token type")
        .1
}

/// A spend of the state's coin of the type `preimage` derives, back to the
/// state's own address: the input, and the output it pays.
///
/// The spender knows the type's preimage, as it must to spend it: every
/// spend circuit re-derives the type from it. It learns it privately, here
/// by construction.
async fn spend_to_self_offer(
    state: &TestState<InMemoryDB>,
    rng: &mut StdRng,
    preimage: &ShieldedTokenPreimage,
    spend: Spend<'_>,
) -> Result<PreTx, OfferCreationFailed> {
    let coin = coin_of(state, preimage);
    let new_coin = CoinInfo {
        nonce: rng.r#gen(),
        value: coin.value,
        type_: coin.type_,
    };
    // A self-transfer declares the spender's own address, and names the
    // output paying it.
    let recipient = SpendRecipient::User {
        coin_key: state.zswap_keys.coin_public_key(),
        encryption_key: state.zswap_keys.enc_public_key(),
    };
    let guarded = |guard| GuardedSpend {
        recipient,
        output: Some(new_coin),
        guard,
    };
    let guarded = match spend {
        Spend::Plain => None,
        Spend::Unproven => Some(guarded(None)),
        Spend::Guarded { guard, sk, tamper } => {
            let sender = SenderEvidence::User(Cow::Borrowed(&state.zswap_keys.coin_secret_key));
            let mut args = guard_args(&coin, &sender, &recipient, Some(&new_coin));
            assert_eq!(args.len(), GUARD_ARGS_LEN);
            if tamper {
                args[0] = args[0] + Fr::from(1u64);
            }
            Some(guarded(guard.prove(&mut rng.split(), &args, sk).await))
        }
    };
    let (_, input) =
        state
            .zswap
            .spend(rng, &state.zswap_keys, &coin, Some(0), preimage, guarded)?;
    let output = Output::new(
        rng,
        &new_coin,
        Some(0),
        &state.zswap_keys.coin_public_key(),
        Some(state.zswap_keys.enc_public_key()),
    )
    .expect("output creation must succeed");
    let offer = Offer {
        inputs: vec![input].into(),
        outputs: vec![output].into(),
        transient: vec![].into(),
        deltas: vec![].into(),
    };
    Ok(Transaction::new(
        "local-test",
        Default::default(),
        Some(offer),
        Default::default(),
    ))
}

/// Fees are out of scope: only the spend itself is under test.
fn strictness() -> WellFormedStrictness {
    let mut strictness = WellFormedStrictness::default();
    strictness.enforce_balancing = false;
    strictness
}

fn outcome(
    result: Result<TransactionResult<InMemoryDB>, MalformedTransaction<InMemoryDB>>,
) -> Outcome {
    match result {
        Ok(TransactionResult::Success(..)) => Outcome::Accepted,
        Ok(_) => Outcome::Failed,
        Err(e) => Outcome::Malformed(e),
    }
}

/// Spends the state's coin of the type `preimage` derives back to itself,
/// proves it, and applies it.
async fn spend_to_self(
    state: &mut TestState<InMemoryDB>,
    rng: &mut StdRng,
    preimage: &ShieldedTokenPreimage,
    spend: Spend<'_>,
) -> Outcome {
    let tx = match spend_to_self_offer(state, rng, preimage, spend).await {
        Ok(tx) => tx,
        Err(e) => return Outcome::NotConstructed(e),
    };
    let Ok(tx) = tx_prove(rng.split(), &tx, &RESOLVER).await else {
        return Outcome::NotProven;
    };
    outcome(state.apply(&tx, strictness()))
}

#[tokio::test]
async fn guarded_spend_requires_guard_proof() {
    let mut rng = StdRng::seed_from_u64(0x6a7e);
    let guard_sk: Fr = rng.r#gen();
    let guard = Guard::setup(guard_sk).await;

    // The guard accepts the additional secret key, and only that key.
    let args = vec![Fr::from(0u64); GUARD_ARGS_LEN];
    assert!(guard.prove(&mut rng, &args, guard_sk).await.is_some());
    let wrong_sk: Fr = rng.r#gen();
    assert!(guard.prove(&mut rng, &args, wrong_sk).await.is_none());

    // The preimages of both token types, as the spender learns them privately.
    let contract_address = ContractAddress(HashOutput(rng.r#gen()));
    let domain_sep = HashOutput(rng.r#gen());
    let unguarded = ShieldedTokenPreimage {
        domain_sep,
        contract_address,
        rule: SpendRule::Empty,
    };
    let guarded = ShieldedTokenPreimage {
        rule: guard.rule(),
        ..unguarded
    };
    assert_eq!(
        unguarded.token_type(),
        contract_address.custom_shielded_token_type(domain_sep, &SpendRule::Empty)
    );
    assert_ne!(unguarded.token_type(), guarded.token_type());

    let mut state: TestState<InMemoryDB> = TestState::new(&mut rng);
    state.rewards_shielded(&mut rng, unguarded, 1_000);
    state.rewards_shielded(&mut rng, guarded, 1_000);

    // Control: the same spend of an unguarded token is accepted.
    let res = spend_to_self(&mut state, &mut rng, &unguarded, Spend::Plain).await;
    assert!(
        matches!(res, Outcome::Accepted),
        "an ordinary spend of an unguarded token must be accepted: {res:?}"
    );

    // The owner holds the coin's zswap key, but not the guard's secret key,
    // and supplies no guard proof: no honest wallet builds either spend. (A
    // dishonest one is the subject of `ledger_refuses_forged_guarded_spends`.)
    let res = spend_to_self(&mut state, &mut rng, &guarded, Spend::Plain).await;
    assert!(
        matches!(
            res,
            Outcome::NotConstructed(OfferCreationFailed::GuardedSpendRequired(_))
        ),
        "a plain spend of a guarded token must be refused: {res:?}"
    );
    let res = spend_to_self(&mut state, &mut rng, &guarded, Spend::Unproven).await;
    assert!(
        matches!(
            res,
            Outcome::NotConstructed(OfferCreationFailed::GuardProofRequired(_))
        ),
        "a spend of a guarded token without a guard proof must be refused: {res:?}"
    );
}

#[tokio::test]
async fn guarded_spend_with_guard_proof() {
    let mut rng = StdRng::seed_from_u64(0x6a7f);
    let holder_sk: Fr = rng.r#gen();
    let guard = Guard::setup(holder_sk).await;
    let other_sk: Fr = rng.r#gen();
    let other_guard = Guard::setup(other_sk).await;

    let guarded = ShieldedTokenPreimage {
        domain_sep: HashOutput(rng.r#gen()),
        contract_address: ContractAddress(HashOutput(rng.r#gen())),
        rule: guard.rule(),
    };

    let mut state: TestState<InMemoryDB> = TestState::new(&mut rng);
    state.rewards_shielded(&mut rng, guarded, 1_000);

    // A proof of a guard other than the one the descriptor names is
    // rejected, even though it verifies against its own key.
    let spend = Spend::Guarded {
        guard: &other_guard,
        sk: other_sk,
        tamper: false,
    };
    let res = spend_to_self(&mut state, &mut rng, &guarded, spend).await;
    assert!(
        matches!(res, Outcome::NotProven),
        "a spend authorised by a guard the descriptor does not name must be rejected: {res:?}"
    );

    // A proof of the named guard, by the holder of its secret key, on other
    // arguments than the spend's, is rejected.
    let spend = Spend::Guarded {
        guard: &guard,
        sk: holder_sk,
        tamper: true,
    };
    let res = spend_to_self(&mut state, &mut rng, &guarded, spend).await;
    assert!(
        matches!(res, Outcome::NotProven),
        "a guard proof on other arguments must be rejected: {res:?}"
    );

    // A proof of the named guard, by the holder of its secret key, is accepted.
    let spend = Spend::Guarded {
        guard: &guard,
        sk: holder_sk,
        tamper: false,
    };
    let res = spend_to_self(&mut state, &mut rng, &guarded, spend).await;
    assert!(
        matches!(res, Outcome::Accepted),
        "a spend authorised by the guard the descriptor names must be accepted: {res:?}"
    );
}

type ProvenTx = Tx<Signature, InMemoryDB>;

/// `tx` with its one guaranteed input replaced by `f` of it.
fn with_input(
    tx: &ProvenTx,
    f: impl Fn(&Input<Proof, InMemoryDB>) -> Input<Proof, InMemoryDB>,
) -> ProvenTx {
    let Transaction::Standard(stx) = tx else {
        panic!("a standard transaction");
    };
    let offer = stx.guaranteed_coins.as_ref().expect("guaranteed coins");
    let inputs: Vec<_> = offer.inputs.iter_deref().map(f).collect();
    Transaction::Standard(StandardTransaction {
        guaranteed_coins: Some(Sp::new(Offer {
            inputs: inputs.into(),
            ..(**offer).clone()
        })),
        ..stx.clone()
    })
}

/// Expects the ledger to refuse `tx` for an invalid spend proof whose error
/// mentions `reason`, leaving the state as it was.
fn assert_refused(state: &mut TestState<InMemoryDB>, tx: &ProvenTx, reason: &str, what: &str) {
    let before = state.ledger.state_hash();
    match state.apply(tx, strictness()) {
        Err(MalformedTransaction::Zswap(MalformedOffer::InvalidProof(e))) => assert!(
            format!("{e:#}").contains(reason),
            "{what}: refused, but for {e:#}, not \"{reason}\""
        ),
        res => panic!(
            "{what}: must be refused as an invalid spend proof, got {:?}",
            res.map(|r| outcome(Ok(r)))
        ),
    }
    assert_eq!(state.ledger.state_hash(), before);
}

/// The ledger, not the prover, refuses spends of a guarded coin whose proof a
/// dishonest prover made: proved without its own checks, or altered after.
///
/// A proof of a guard the descriptor does not name cannot be forged this
/// way: witness generation already refuses its key, and the circuit binds it.
#[tokio::test]
async fn ledger_refuses_forged_guarded_spends() {
    let mut rng = StdRng::seed_from_u64(0x6a80);
    let holder_sk: Fr = rng.r#gen();
    let guard = Guard::setup(holder_sk).await;
    let guarded = ShieldedTokenPreimage {
        domain_sep: HashOutput(rng.r#gen()),
        contract_address: ContractAddress(HashOutput(rng.r#gen())),
        rule: guard.rule(),
    };
    let mut state: TestState<InMemoryDB> = TestState::new(&mut rng);
    state.rewards_shielded(&mut rng, guarded, 1_000);

    // The honest spend, proven and checked by the prover. The forgery below
    // is the same spend (the same coins, randomness and transaction) with
    // only its proof changed, so the proof is all the ledger can refuse.
    const SPEND_SEED: u64 = 0x5eed;
    let offer = async |tamper| {
        spend_to_self_offer(
            &state,
            &mut StdRng::seed_from_u64(SPEND_SEED),
            &guarded,
            Spend::Guarded {
                guard: &guard,
                sk: holder_sk,
                tamper,
            },
        )
        .await
    };
    let honest = offer(false).await.expect("spend construction");
    let honest = tx_prove(rng.split(), &honest, &RESOLVER)
        .await
        .expect("an honest spend proves");

    // A valid proof of the named guard, on arguments other than the spend's,
    // proven by a prover that skips its own checks: the spend proof itself
    // verifies, but its accumulator fails the pairing check only the ledger
    // makes.
    let forged = offer(true).await.expect("spend construction");
    let Transaction::Standard(stx) = &forged else {
        unreachable!()
    };
    let input = stx
        .guaranteed_coins
        .as_ref()
        .unwrap()
        .inputs
        .iter_deref()
        .next()
        .unwrap()
        .clone();
    let proof = prove_spend_unchecked(rng.split(), &*PUBLIC_PARAMS, &input.proof)
        .await
        .expect("an unchecked prover proves any satisfied preimage");
    let wrong_args = with_input(&honest, |honest_input| {
        assert_eq!(honest_input.nullifier, input.nullifier);
        assert_eq!(honest_input.value_commitment, input.value_commitment);
        Input {
            proof: Arc::new(proof.clone()),
            ..honest_input.clone()
        }
    });
    assert_refused(
        &mut state,
        &wrong_args,
        "pairing check",
        "a guard proof on other arguments",
    );

    // The honest proof, with its accumulator dropped to the identity.
    let identity = with_input(&honest, |input| {
        let mut proof = (*input.proof).clone();
        proof.accumulators = vec![DeferredAccumulator {
            lhs: Default::default(),
            rhs: Default::default(),
        }];
        Input {
            proof: Arc::new(proof),
            ..input.clone()
        }
    });
    assert_refused(&mut state, &identity, "identity", "an identity accumulator");

    // The honest proof, with its accumulator removed, so it claims the plain
    // circuit.
    let plain = with_input(&honest, |input| {
        let mut proof = (*input.proof).clone();
        proof.accumulators.clear();
        Input {
            proof: Arc::new(proof),
            ..input.clone()
        }
    });
    assert_refused(
        &mut state,
        &plain,
        "names no output",
        "a guarded proof claiming the plain circuit",
    );

    // The honest proof, naming another output than the one it disclosed.
    let renamed = with_input(&honest, |input| Input {
        named_output: Some(Sp::new(Commitment(HashOutput([7u8; 32])))),
        ..input.clone()
    });
    assert_refused(
        &mut state,
        &renamed,
        "Invalid outer proof",
        "a renamed output",
    );

    // Control: the honest spend itself is accepted.
    let res = outcome(state.apply(&honest, strictness()));
    assert!(
        matches!(res, Outcome::Accepted),
        "the honest spend: {res:?}"
    );
}
