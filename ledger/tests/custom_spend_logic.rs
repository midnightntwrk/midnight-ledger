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

//! Tests for custom spend logic, mode 1 (guards), through the ledger, with
//! the example guards.
//!
//! A guarded coin is spent through the guarded circuit, which makes today's
//! spend checks (the coin's membership, its ownership by the coin secret
//! key, and its nullifier) and verifies its type's guard:
//!
//! - the hash-preimage guard requires that the spender knows a preimage of
//!   the hash it fixes;
//! - the issuer guard requires the issuer's signature of the coin's
//!   nullifier and the payment's digest.

// As this test proves real zswap spends.
#![cfg(feature = "proving")]

use base_crypto::hash::HashOutput;
use base_crypto::rng::SplittableRng;
use coin_structure::coin::{Info as CoinInfo, QualifiedInfo as QualifiedCoinInfo};
use coin_structure::contract::ContractAddress;
use coin_structure::custom_spend::{ShieldedTokenTypePreimage, SpendRuleDescriptor};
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
use transient_crypto::proofs::{DeferredAccumulator, Proof, VerifierKey, Zkir};
use transient_crypto::repr::FieldRepr;
use zswap::error::{MalformedOffer, OfferCreationFailed};
#[path = "../../zswap/examples/guards/mod.rs"]
mod guards;
use guards::{
    IssuerKey, OTHER_PREIMAGE_VALUE, PREIMAGE_VALUE, issuer_guard_inputs, issuer_guard_ir,
    other_preimage_guard_ir, preimage_guard_inputs, preimage_guard_ir,
};
use zswap::spend_ir::{guard_payload, prove_guard, prove_spend_unchecked};
use zswap::{GUARD_RESERVED_LEN, GuardProof, GuardedSpend, Input, Offer, Output, guard_args};

lazy_static! {
    static ref RESOLVER: Resolver = test_resolver("");
}

/// A guard, keyed.
struct Guard {
    ir: zkir_v4::IrSource,
    vk: VerifierKey,
}

impl Guard {
    async fn setup(ir: zkir_v4::IrSource) -> Self {
        let vk = ir.keygen_vk(&*PUBLIC_PARAMS).await.expect("guard keygen");
        Guard { ir, vk }
    }

    /// The mode 1 descriptor naming this guard: its `vk_id`.
    fn descriptor(&self) -> SpendRuleDescriptor {
        SpendRuleDescriptor::guard(guard_payload(&self.vk).expect("a guard key"))
    }

    /// A guard proof on `args` with `witnesses`, if the guard accepts them.
    async fn prove(&self, rng: &mut StdRng, args: &[Fr], witnesses: &[Fr]) -> Option<GuardProof> {
        prove_guard(rng.split(), &*PUBLIC_PARAMS, &self.ir, args, witnesses)
            .await
            .ok()
            .map(|(proof, _)| proof)
    }
}

/// How a test spends its coin.
enum Spend<'a> {
    /// With no guard proof.
    Unproven,
    /// With a proof of the hash-preimage `guard` by a spender knowing `x`,
    /// on the spend's arguments, or with `tamper`, on other ones.
    Preimage {
        guard: &'a Guard,
        x: Fr,
        tamper: bool,
    },
    /// With a proof of the issuer `guard` on `signer`'s signature of the
    /// spend's nullifier and payment, or with `misbound`, of another
    /// payment.
    Issuer {
        guard: &'a Guard,
        signer: &'a IssuerKey,
        misbound: bool,
    },
}

/// How far a spend got.
#[derive(Debug)]
#[allow(dead_code, reason = "read through `Debug`, in failure messages")]
enum Outcome {
    /// The wallet refused to construct it.
    NotConstructed(OfferCreationFailed),
    /// The guard refused the spend's arguments and witnesses.
    GuardNotProven,
    /// The prover refused to prove it.
    NotProven,
    /// The ledger refused it as malformed.
    Malformed(MalformedTransaction<InMemoryDB>),
    /// The ledger applied it, but it failed, for this reason.
    Failed(String),
    Accepted,
}

type PreTx = Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>;

fn zero_reserved() -> Vec<Fr> {
    vec![Fr::from(0u64); GUARD_RESERVED_LEN]
}

/// The state's coin of the type `preimage` derives.
fn coin_of(
    state: &TestState<InMemoryDB>,
    preimage: &ShieldedTokenTypePreimage,
) -> QualifiedCoinInfo {
    let token = preimage.token_type();
    *state
        .zswap
        .coins
        .iter()
        .find(|kv| kv.1.type_ == token)
        .expect("state must hold a coin of the token type")
        .1
}

fn offer_tx(
    input: Input<transient_crypto::proofs::ProofPreimage, InMemoryDB>,
    output: Output<transient_crypto::proofs::ProofPreimage, InMemoryDB>,
) -> PreTx {
    let offer = Offer {
        inputs: vec![input].into(),
        outputs: vec![output].into(),
        transient: vec![].into(),
        deltas: vec![].into(),
    };
    Transaction::new(
        "local-test",
        Default::default(),
        Some(offer),
        Default::default(),
    )
}

/// The payment digest an issuer approves: here, of the one output the
/// payment creates. The ledger does not yet check it against the
/// transaction.
fn payment_digest(output: &Output<transient_crypto::proofs::ProofPreimage, InMemoryDB>) -> [Fr; 2] {
    let mut fields = Vec::new();
    output.coin_com.field_repr(&mut fields);
    [fields[0], fields[1]]
}

fn reserved_with(digest: &[Fr; 2]) -> Vec<Fr> {
    let mut reserved = zero_reserved();
    reserved[0] = digest[0];
    reserved[1] = digest[1];
    reserved
}

/// A spend of the state's coin of the type `preimage` derives, back to the
/// state's own address: the input, and the output it pays.
///
/// The spender knows the type's preimage, as it must to spend it: every
/// spend circuit re-derives the type from it. It learns it privately, here
/// by construction. The spend takes the wallet's coin secret key, whatever
/// the guard.
async fn spend_to_self_offer(
    state: &TestState<InMemoryDB>,
    rng: &mut StdRng,
    preimage: &ShieldedTokenTypePreimage,
    spend: Spend<'_>,
) -> Result<PreTx, Outcome> {
    let coin = coin_of(state, preimage);
    let new_coin = CoinInfo {
        nonce: rng.r#gen(),
        value: coin.value,
        type_: coin.type_,
    };
    let output = Output::new(
        rng,
        &new_coin,
        Some(0),
        &state.zswap_keys.coin_public_key(),
        Some(state.zswap_keys.enc_public_key()),
    )
    .expect("output creation must succeed");
    // The guard's arguments: the guarded circuit computes the root and the
    // nullifier from the coin, its path and the wallet's key, as today's
    // spend does.
    let sender = SenderEvidence::User(Cow::Borrowed(&state.zswap_keys.coin_secret_key));
    let info = CoinInfo::from(&coin);
    let nullifier = info.nullifier(&sender);
    let root = state.zswap.merkle_tree.root().expect("a rehashed tree");
    let (guard, reserved, witnesses, tamper) = match spend {
        Spend::Unproven => (None, zero_reserved(), vec![], false),
        Spend::Preimage { guard, x, tamper } => (
            Some(guard),
            zero_reserved(),
            preimage_guard_inputs(x),
            tamper,
        ),
        Spend::Issuer {
            guard,
            signer,
            misbound,
        } => {
            // The holder sends the nullifier and the payment's digest to
            // the issuer, which signs them.
            let digest = payment_digest(&output);
            let signed = if misbound {
                [digest[0] + Fr::from(1u64), digest[1]]
            } else {
                digest
            };
            let signature = signer.sign(rng, &nullifier, &signed);
            (
                Some(guard),
                reserved_with(&digest),
                issuer_guard_inputs(&signature),
                false,
            )
        }
    };
    let guard = match guard {
        None => None,
        Some(guard) => {
            let mut args = guard_args(&info, root, nullifier, None, &reserved);
            if tamper {
                *args.last_mut().expect("arguments") = Fr::from(1u64);
            }
            let proof = guard
                .prove(&mut rng.split(), &args, &witnesses)
                .await
                .ok_or(Outcome::GuardNotProven)?;
            Some(GuardedSpend { proof, reserved })
        }
    };
    let (_, input) = state
        .zswap
        .spend(rng, &state.zswap_keys, &coin, Some(0), preimage, guard)
        .map_err(Outcome::NotConstructed)?;
    assert_eq!(
        input.nullifier, nullifier,
        "a spend publishes today's nullifier"
    );
    Ok(offer_tx(input, output))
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
        Ok(TransactionResult::Failure(e)) => Outcome::Failed(format!("{e:?}")),
        Ok(other) => Outcome::Failed(format!("{other:?}")),
        Err(e) => Outcome::Malformed(e),
    }
}

/// Proves `tx` and applies it.
async fn prove_and_apply(
    state: &mut TestState<InMemoryDB>,
    rng: &mut StdRng,
    tx: &PreTx,
) -> Outcome {
    let Ok(tx) = tx_prove(rng.split(), tx, &RESOLVER).await else {
        return Outcome::NotProven;
    };
    outcome(state.apply(&tx, strictness()))
}

/// Spends the state's coin of the type `preimage` derives back to itself,
/// proves it, and applies it.
async fn spend_to_self(
    state: &mut TestState<InMemoryDB>,
    rng: &mut StdRng,
    preimage: &ShieldedTokenTypePreimage,
    spend: Spend<'_>,
) -> Outcome {
    match spend_to_self_offer(state, rng, preimage, spend).await {
        Ok(tx) => prove_and_apply(state, rng, &tx).await,
        Err(outcome) => outcome,
    }
}

/// The hash-preimage guard: a coin of a type it guards is spent by its
/// owner knowing the preimage, and by nobody else.
#[tokio::test]
async fn preimage_guard_spend() {
    let mut rng = StdRng::seed_from_u64(0x6a7e);
    let x = Fr::from(PREIMAGE_VALUE);
    let guard = Guard::setup(preimage_guard_ir()).await;

    // The preimages of both token types, as the spender learns them privately.
    let contract_address = ContractAddress(HashOutput(rng.r#gen()));
    let domain_sep = HashOutput(rng.r#gen());
    let unguarded = ShieldedTokenTypePreimage {
        domain_sep,
        contract_address,
        descriptor: None,
    };
    let guarded = ShieldedTokenTypePreimage {
        descriptor: Some(guard.descriptor()),
        ..unguarded
    };
    assert_eq!(
        unguarded.token_type(),
        contract_address.custom_shielded_token_type(domain_sep, None)
    );
    assert_ne!(unguarded.token_type(), guarded.token_type());

    let mut state: TestState<InMemoryDB> = TestState::new(&mut rng);
    state.rewards_shielded(&mut rng, unguarded, 1_000);
    state.rewards_shielded(&mut rng, guarded, 1_000);

    // Control: the same spend of an unguarded token is accepted.
    let res = spend_to_self(&mut state, &mut rng, &unguarded, Spend::Unproven).await;
    assert!(
        matches!(res, Outcome::Accepted),
        "an ordinary spend of an unguarded token must be accepted: {res:?}"
    );

    // The owner holds the coin's key but supplies no guard proof: no honest
    // wallet builds the spend.
    let res = spend_to_self(&mut state, &mut rng, &guarded, Spend::Unproven).await;
    assert!(
        matches!(
            res,
            Outcome::NotConstructed(OfferCreationFailed::GuardProofRequired(_))
        ),
        "a spend of a guarded token without a guard proof must be refused: {res:?}"
    );

    // The owner without the preimage cannot prove the guard.
    let spend = Spend::Preimage {
        guard: &guard,
        x: x + Fr::from(1u64),
        tamper: false,
    };
    let res = spend_to_self(&mut state, &mut rng, &guarded, spend).await;
    assert!(
        matches!(res, Outcome::GuardNotProven),
        "a spend without the preimage must be refused: {res:?}"
    );

    // A proof of another preimage guard does not bind to the descriptor.
    let y = Fr::from(OTHER_PREIMAGE_VALUE);
    let other = Guard::setup(other_preimage_guard_ir()).await;
    let spend = Spend::Preimage {
        guard: &other,
        x: y,
        tamper: false,
    };
    let res = spend_to_self(&mut state, &mut rng, &guarded, spend).await;
    assert!(
        matches!(res, Outcome::NotProven),
        "a spend authorised by a guard the descriptor does not name must be rejected: {res:?}"
    );

    // The owner with the preimage spends the coin.
    let spend = Spend::Preimage {
        guard: &guard,
        x,
        tamper: false,
    };
    let res = spend_to_self(&mut state, &mut rng, &guarded, spend).await;
    assert!(
        matches!(res, Outcome::Accepted),
        "the owner with the preimage must spend the coin: {res:?}"
    );
}

/// The nullifier of a transaction's one guaranteed input.
fn input_nullifier(tx: &PreTx) -> coin_structure::coin::Nullifier {
    let Transaction::Standard(stx) = tx else {
        unreachable!()
    };
    stx.guaranteed_coins
        .as_ref()
        .expect("guaranteed coins")
        .inputs
        .iter_deref()
        .next()
        .expect("one input")
        .nullifier
}

/// The issuer guard: a coin of a type it guards is spent by its holder,
/// with the holder's coin key, only with the issuer's approval of the spend;
/// it has today's nullifier, whatever the payment.
#[tokio::test]
async fn issuer_guard_spend() {
    let mut rng = StdRng::seed_from_u64(0x6a81);
    let guard = Guard::setup(issuer_guard_ir()).await;
    let issuer = IssuerKey::example();
    let preimage = ShieldedTokenTypePreimage {
        contract_address: ContractAddress(HashOutput(rng.r#gen())),
        domain_sep: HashOutput(rng.r#gen()),
        descriptor: Some(guard.descriptor()),
    };
    let mut state: TestState<InMemoryDB> = TestState::new(&mut rng);
    state.rewards_shielded(&mut rng, preimage, 1_000);

    // The holder alone cannot build the spend.
    let res = spend_to_self(&mut state, &mut rng, &preimage, Spend::Unproven).await;
    assert!(
        matches!(
            res,
            Outcome::NotConstructed(OfferCreationFailed::GuardProofRequired(_))
        ),
        "a spend without the issuer's approval must be refused: {res:?}"
    );
    // Another key's signature does not prove the guard.
    let forger = IssuerKey::random(&mut rng);
    let spend = Spend::Issuer {
        guard: &guard,
        signer: &forger,
        misbound: false,
    };
    let res = spend_to_self(&mut state, &mut rng, &preimage, spend).await;
    assert!(
        matches!(res, Outcome::GuardNotProven),
        "another key's signature must not prove the guard: {res:?}"
    );
    // The issuer's signature of another payment does not prove the guard.
    let spend = Spend::Issuer {
        guard: &guard,
        signer: &issuer,
        misbound: true,
    };
    let res = spend_to_self(&mut state, &mut rng, &preimage, spend).await;
    assert!(
        matches!(res, Outcome::GuardNotProven),
        "an approval must not prove another payment: {res:?}"
    );

    // Two payments of the coin, each approved by the issuer, with the same
    // nullifier: today's, of the coin and the holder's key.
    let approved = async |rng: &mut StdRng| {
        let spend = Spend::Issuer {
            guard: &guard,
            signer: &issuer,
            misbound: false,
        };
        spend_to_self_offer(&state, rng, &preimage, spend)
            .await
            .expect("the issuer's approval proves the guard")
    };
    let first = approved(&mut rng).await;
    let second = approved(&mut rng).await;
    assert_eq!(input_nullifier(&first), input_nullifier(&second));

    let res = prove_and_apply(&mut state, &mut rng, &first).await;
    assert!(
        matches!(res, Outcome::Accepted),
        "the approved payment must be accepted: {res:?}"
    );
    let res = prove_and_apply(&mut state, &mut rng, &second).await;
    assert!(
        matches!(&res, Outcome::Failed(reason) if reason.contains("NullifierAlreadyPresent")),
        "a second payment of the same coin must be refused as a double spend: {res:?}"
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
    let x = Fr::from(PREIMAGE_VALUE);
    let guard = Guard::setup(preimage_guard_ir()).await;
    let guarded = ShieldedTokenTypePreimage {
        domain_sep: HashOutput(rng.r#gen()),
        contract_address: ContractAddress(HashOutput(rng.r#gen())),
        descriptor: Some(guard.descriptor()),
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
            Spend::Preimage {
                guard: &guard,
                x,
                tamper,
            },
        )
        .await
    };
    let honest = offer(false).await.expect("spend construction");
    let honest = tx_prove(rng.split(), &honest, &RESOLVER)
        .await
        .expect("an honest spend proves");

    // A valid proof of the named guard, on arguments other than the spend's
    // (a reserved one, which this guard does not read),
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
        "Invalid outer proof",
        "a guarded proof claiming the plain circuit",
    );

    // Control: the honest spend itself is accepted.
    let res = outcome(state.apply(&honest, strictness()));
    assert!(
        matches!(res, Outcome::Accepted),
        "the honest spend: {res:?}"
    );
}
