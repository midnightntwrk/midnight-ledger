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

//! A walkthrough of the issuer guard, through the ledger.
//!
//! The issuer guard (`zswap/examples/guards/issuer.zkir`) fixes an issuer's
//! Jubjub key. A spend of a coin of a type it guards needs the coin's key,
//! as every spend does, and the issuer's Schnorr signature of the coin's
//! nullifier and the payment's digest.
//!
//! The example gives a holder one coin of a guarded type, then tries six
//! spends of it. It prints each attempt, who refuses it and why, and exits
//! with an error if an outcome is not the expected one.
//!
//! Run it from the checkout root, with a parameter directory `$PP` that
//! holds the public parameters for 2^20:
//!
//! ```text
//! nix develop .#ci -c env MIDNIGHT_PP="$PP" \
//!   cargo run --release -p midnight-ledger-v10 --features proving --example issuer_guard
//! ```
//!
//! The last two attempts make real guarded spend proofs. The first takes
//! about 3 minutes, key generation included; the second about 1 minute. The
//! run needs about 20 GB of memory. Add `-- --no-prove` to stop before the
//! proofs; the first four attempts take seconds.

use base_crypto::hash::HashOutput;
use base_crypto::rng::SplittableRng;
use coin_structure::coin::{Info as CoinInfo, QualifiedInfo as QualifiedCoinInfo};
use coin_structure::contract::ContractAddress;
use coin_structure::custom_spend::{ShieldedTokenTypePreimage, SpendRuleDescriptor};
use coin_structure::transfer::SenderEvidence;
use lazy_static::lazy_static;
use midnight_ledger::semantics::TransactionResult;
use midnight_ledger::structure::{ProofPreimageMarker, Signature, Transaction};
use midnight_ledger::test_utilities::{
    PUBLIC_PARAMS, Resolver, TestState, test_resolver, tx_prove,
};
use midnight_ledger::verify::WellFormedStrictness;
use midnight_ledger_v10 as midnight_ledger;
use rand::{Rng, SeedableRng, rngs::StdRng};
use std::borrow::Cow;
use std::time::Instant;
use storage::db::InMemoryDB;
use transient_crypto::commitment::PedersenRandomness;
use transient_crypto::curve::Fr;
use transient_crypto::proofs::{ProofPreimage, Zkir};
use transient_crypto::repr::FieldRepr;
use zswap::keys::SecretKeys;
use zswap::spend_ir::{check_spend, guard_payload, guard_preimage, prove_guard};
use zswap::{GUARD_RESERVED_LEN, GuardedSpend, Input, Offer, Output, guard_args};

#[path = "../../zswap/examples/guards/mod.rs"]
mod guards;
use guards::{IssuerKey, issuer_guard_inputs, issuer_guard_ir};

lazy_static! {
    static ref RESOLVER: Resolver = test_resolver("");
}

type PreTx = Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB>;

/// What the holder brings to a spend besides the coin's key.
enum Approval<'a> {
    /// Nothing: no signature, so no guard proof.
    None,
    /// `signer`'s signature of the spend's nullifier and payment, or, with
    /// `other_payment`, of another payment.
    Signed {
        signer: &'a IssuerKey,
        other_payment: bool,
    },
}

/// How far an attempt got.
#[derive(Debug, PartialEq)]
enum Outcome {
    /// The wallet refused to build the spend.
    NotBuilt(String),
    /// The guard's constraints failed, so no guard proof exists.
    GuardNotProven,
    /// The guarded circuit's constraints failed on the spend.
    CircuitRefused,
    /// The spend passed every check before proving; proving was skipped.
    NotProven,
    /// The ledger applied the transaction, which failed for this reason.
    LedgerRefused(String),
    /// The ledger accepted the transaction.
    Accepted,
}

/// The payment digest the issuer signs: here, of the payment's one output.
fn payment_digest(output: &Output<ProofPreimage, InMemoryDB>) -> [Fr; 2] {
    let mut fields = Vec::new();
    output.coin_com.field_repr(&mut fields);
    [fields[0], fields[1]]
}

fn reserved_with(digest: &[Fr; 2]) -> Vec<Fr> {
    let mut reserved = vec![Fr::from(0u64); GUARD_RESERVED_LEN];
    reserved[..2].copy_from_slice(digest);
    reserved
}

fn short(bytes: &[u8]) -> String {
    let hex = hex::encode(bytes);
    format!("{}..{}", &hex[..8], &hex[hex.len() - 4..])
}

struct Demo {
    state: TestState<InMemoryDB>,
    guard: zkir_v4::IrSource,
    preimage: ShieldedTokenTypePreimage,
    coin: QualifiedCoinInfo,
    prove: bool,
}

impl Demo {
    /// Builds a spend of the holder's coin by the wallet with `keys`, paying
    /// the coin's value to that wallet. Returns the transaction, and checks
    /// the guarded circuit's constraints on it.
    async fn build(
        &self,
        rng: &mut StdRng,
        keys: &SecretKeys,
        approval: Approval<'_>,
    ) -> Result<PreTx, Outcome> {
        let info = CoinInfo::from(&self.coin);
        let new_coin = CoinInfo {
            nonce: rng.r#gen(),
            ..info
        };
        let output = Output::new(
            rng,
            &new_coin,
            Some(0),
            &keys.coin_public_key(),
            Some(keys.enc_public_key()),
        )
        .expect("output creation");
        // The guard's arguments, as the spender computes them: the coin,
        // the tree's root, and today's nullifier of the coin under the
        // spender's key.
        let sender = SenderEvidence::User(Cow::Borrowed(&keys.coin_secret_key));
        let nullifier = info.nullifier(&sender);
        let root = self
            .state
            .zswap
            .merkle_tree
            .root()
            .expect("a rehashed tree");
        let guard = match approval {
            Approval::None => None,
            Approval::Signed {
                signer,
                other_payment,
            } => {
                // The holder sends the nullifier and the payment's digest to
                // the issuer, which signs them.
                let digest = payment_digest(&output);
                let signed = if other_payment {
                    [digest[0] + Fr::from(1u64), digest[1]]
                } else {
                    digest
                };
                let signature = signer.sign(rng, &nullifier, &signed);
                let reserved = reserved_with(&digest);
                let args = guard_args(&info, root, nullifier, None, &reserved);
                let witnesses = issuer_guard_inputs(&signature);
                // The guard's constraints decide; a proving error is a fault.
                let inputs = args.iter().chain(&witnesses).copied().collect();
                self.guard
                    .check(&guard_preimage(&args, inputs, vec![]))
                    .map_err(|_| Outcome::GuardNotProven)?;
                let (proof, _) =
                    prove_guard(rng.split(), &*PUBLIC_PARAMS, &self.guard, &args, &witnesses)
                        .await
                        .expect("a guard whose constraints hold proves");
                println!("      guard proof: {} bytes", proof.proof.len());
                Some(GuardedSpend { proof, reserved })
            }
        };
        let (_, input) = self
            .state
            .zswap
            .spend(rng, keys, &self.coin, Some(0), &self.preimage, guard)
            .map_err(|e| {
                let name = format!("{e:?}");
                Outcome::NotBuilt(name.split('(').next().unwrap_or_default().to_string())
            })?;
        check_spend(&input.proof).map_err(|_| Outcome::CircuitRefused)?;
        println!(
            "      guarded circuit: constraints hold; nullifier {}",
            short(&input.nullifier.0.0)
        );
        Ok(offer_tx(input, output))
    }

    /// Proves `tx` and gives it to the ledger.
    async fn prove_and_apply(&mut self, rng: &mut StdRng, tx: &PreTx) -> Outcome {
        if !self.prove {
            return Outcome::NotProven;
        }
        let start = Instant::now();
        let tx = tx_prove(rng.split(), tx, &RESOLVER)
            .await
            .expect("a spend that passes its checks proves");
        println!(
            "      spend proved in {:.0} s",
            start.elapsed().as_secs_f64()
        );
        let mut strictness = WellFormedStrictness::default();
        // Fees are out of scope: only the spend is under test.
        strictness.enforce_balancing = false;
        match self.state.apply(&tx, strictness) {
            Ok(TransactionResult::Success(..)) => Outcome::Accepted,
            Ok(other) => Outcome::LedgerRefused(format!("{other:?}")),
            Err(e) => Outcome::LedgerRefused(format!("{e:?}")),
        }
    }
}

fn offer_tx(
    input: Input<ProofPreimage, InMemoryDB>,
    output: Output<ProofPreimage, InMemoryDB>,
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

/// The nullifier of a transaction's one guaranteed input.
fn input_nullifier(tx: &PreTx) -> coin_structure::coin::Nullifier {
    let Transaction::Standard(stx) = tx else {
        unreachable!("a standard transaction")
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

/// Prints an attempt's outcome, and whether it is the expected one.
fn report(number: usize, outcome: &Outcome, expected: impl Fn(&Outcome) -> bool) -> bool {
    let verdict = match outcome {
        Outcome::NotBuilt(reason) => format!("REFUSED by the wallet: {reason}"),
        Outcome::GuardNotProven => {
            "REFUSED: the guard's constraints fail, so no guard proof exists".to_string()
        }
        Outcome::CircuitRefused => {
            "REFUSED: the guarded circuit's constraints fail on this spend".to_string()
        }
        Outcome::NotProven => "passes every check; proving skipped (--no-prove)".to_string(),
        Outcome::LedgerRefused(reason) if reason.contains("NullifierAlreadyPresent") => {
            "REFUSED by the ledger: NullifierAlreadyPresent, the coin is spent".to_string()
        }
        Outcome::LedgerRefused(reason) => format!("REFUSED by the ledger: {reason}"),
        Outcome::Accepted => "ALLOWED: the ledger applied the spend".to_string(),
    };
    let ok = expected(outcome);
    println!(
        "  [{number}] {verdict}{}\n",
        if ok { "" } else { "   <-- UNEXPECTED" }
    );
    ok
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let prove = !std::env::args().any(|a| a == "--no-prove");
    let mut rng = StdRng::seed_from_u64(0x15);

    println!("Issuer guard walkthrough\n");
    let issuer = IssuerKey::example();
    let p = guards::coords(&issuer.public_key());
    println!("issuer key P: x = {}", short(&p[0].as_le_bytes()[..32]));

    let guard = issuer_guard_ir();
    let model = guard.model();
    let vk = guard
        .keygen_vk(&*PUBLIC_PARAMS)
        .await
        .expect("guard keygen");
    let payload = guard_payload(&vk).expect("a guard key");
    println!(
        "issuer guard: {} of a guard's 2^14 = 16384 rows; vk_id = {}",
        model.rows(),
        short(&payload.0)
    );
    let preimage = ShieldedTokenTypePreimage {
        contract_address: ContractAddress(HashOutput(rng.r#gen())),
        domain_sep: HashOutput(rng.r#gen()),
        descriptor: Some(SpendRuleDescriptor::guard(payload)),
    };
    println!("guarded token type: {}", short(&preimage.token_type().0.0));

    let mut state: TestState<InMemoryDB> = TestState::new(&mut rng);
    state.rewards_shielded(&mut rng, preimage, 1_000);
    let token = preimage.token_type();
    let coin = *state
        .zswap
        .coins
        .iter()
        .find(|kv| kv.1.type_ == token)
        .expect("the holder holds a coin of the type")
        .1;
    println!("the holder holds a coin of value {}\n", coin.value);

    let mut demo = Demo {
        state,
        guard,
        preimage,
        coin,
        prove,
    };
    let holder = demo.state.zswap_keys.clone();
    let thief = SecretKeys::from_rng_seed(&mut rng);
    let forger = IssuerKey::random(&mut rng);
    let mut all_ok = true;

    println!("[1] The holder spends with its coin key, without the issuer's approval.");
    let outcome = demo
        .build(&mut rng, &holder, Approval::None)
        .await
        .expect_err("no spend without a guard proof");
    all_ok &= report(
        1,
        &outcome,
        |o| matches!(o, Outcome::NotBuilt(r) if r == "GuardProofRequired"),
    );

    println!("[2] The holder brings a signature by another key.");
    let outcome = demo
        .build(
            &mut rng,
            &holder,
            Approval::Signed {
                signer: &forger,
                other_payment: false,
            },
        )
        .await
        .expect_err("no guard proof with another key's signature");
    all_ok &= report(2, &outcome, |o| *o == Outcome::GuardNotProven);

    println!("[3] The holder brings the issuer's signature of another payment.");
    let outcome = demo
        .build(
            &mut rng,
            &holder,
            Approval::Signed {
                signer: &issuer,
                other_payment: true,
            },
        )
        .await
        .expect_err("no guard proof for another payment");
    all_ok &= report(3, &outcome, |o| *o == Outcome::GuardNotProven);

    println!("[4] A thief, with another coin key, gets the issuer's approval.");
    let outcome = demo
        .build(
            &mut rng,
            &thief,
            Approval::Signed {
                signer: &issuer,
                other_payment: false,
            },
        )
        .await
        .expect_err("no spend with the wrong coin key");
    all_ok &= report(4, &outcome, |o| *o == Outcome::CircuitRefused);

    println!("[5] The holder spends with its coin key and the issuer's approval.");
    let first = demo
        .build(
            &mut rng,
            &holder,
            Approval::Signed {
                signer: &issuer,
                other_payment: false,
            },
        )
        .await
        .expect("the approved spend passes its checks");
    println!("[6] The holder gets a second approval, for another payment of the same coin.");
    let second = demo
        .build(
            &mut rng,
            &holder,
            Approval::Signed {
                signer: &issuer,
                other_payment: false,
            },
        )
        .await
        .expect("the second approved spend passes its checks");
    let same = input_nullifier(&first) == input_nullifier(&second);
    all_ok &= same;
    println!(
        "      [5] and [6] have {} nullifier: today's, for this coin and key.\n",
        if same { "the same" } else { "a DIFFERENT" }
    );
    if prove {
        println!("Proving and applying [5], then [6]. This takes about 4 minutes.\n");
    }
    let outcome = demo.prove_and_apply(&mut rng, &first).await;
    all_ok &= report(5, &outcome, |o| {
        *o == if prove {
            Outcome::Accepted
        } else {
            Outcome::NotProven
        }
    });
    let outcome = demo.prove_and_apply(&mut rng, &second).await;
    all_ok &= report(6, &outcome, |o| {
        if prove {
            matches!(o, Outcome::LedgerRefused(r) if r.contains("NullifierAlreadyPresent"))
        } else {
            *o == Outcome::NotProven
        }
    });

    if !all_ok {
        eprintln!("An outcome was not the expected one.");
        std::process::exit(1);
    }
    println!("Every outcome is the expected one.");
}
