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

//! The example guards, checked against their circuits without proving.
//!
//! The guarded spend circuit makes today's spend checks itself: the coin's
//! membership, its commitment, its ownership by the coin secret key or the
//! contract, and its nullifier. A guard only adds a condition, on the
//! spend's arguments and its own witnesses.

use base_crypto::hash::HashOutput;
use coin_structure::coin::{Info as CoinInfo, Nullifier, ShieldedTokenType};
use coin_structure::contract::ContractAddress;
#[path = "../examples/guards/mod.rs"]
mod guards;
use guards::{
    IssuerKey, OTHER_PREIMAGE_VALUE, PREIMAGE_VALUE, issuer_guard_inputs, issuer_guard_ir,
    issuer_message, open_guard_ir, other_preimage_guard_ir, preimage_guard_inputs,
    preimage_guard_ir,
};
use midnight_zswap::spend_ir::guard_preimage;
use midnight_zswap::{GUARD_ARGS_LEN, GUARD_RESERVED_LEN, guard_args};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use transient_crypto::curve::{EmbeddedFr, Fr};
use transient_crypto::merkle_tree::MerkleTreeDigest;
use transient_crypto::proofs::Zkir;
use transient_crypto::repr::FieldRepr;
use transient_crypto::schnorr::{self, SchnorrSignature};
use zkir_v4::IrSource;

fn fields<T: FieldRepr + ?Sized>(value: &T) -> Vec<Fr> {
    let mut out = Vec::new();
    value.field_repr(&mut out);
    out
}

fn coin(rng: &mut StdRng, type_: ShieldedTokenType) -> CoinInfo {
    CoinInfo {
        nonce: rng.r#gen(),
        type_,
        value: rng.r#gen::<u64>() as u128,
    }
}

fn zero_reserved() -> Vec<Fr> {
    vec![Fr::from(0u64); GUARD_RESERVED_LEN]
}

/// Whether `guard` accepts `witnesses` for a spend with the arguments
/// `args`.
fn accepts(guard: &IrSource, args: &[Fr], witnesses: &[Fr]) -> bool {
    let mut inputs = args.to_vec();
    inputs.extend_from_slice(witnesses);
    guard.check(&guard_preimage(args, inputs, vec![])).is_ok()
}

/// Random arguments of a spend: of a user's coin, or a contract's.
fn random_args(rng: &mut StdRng, reserved: &[Fr]) -> (Nullifier, Vec<Fr>) {
    let type_ = rng.r#gen();
    let c = coin(rng, type_);
    let nullifier: Nullifier = rng.r#gen();
    let contract = rng
        .r#gen::<bool>()
        .then(|| ContractAddress(HashOutput(rng.r#gen())));
    let args = guard_args(
        &c,
        MerkleTreeDigest(rng.r#gen()),
        nullifier,
        contract,
        reserved,
    );
    (nullifier, args)
}

/// `guard(type, value, root, nullifier, spender, reserved)`, in the
/// ledger's field encoding.
#[test]
fn guard_arguments_follow_the_spend_header() {
    let mut rng = StdRng::seed_from_u64(0x61);
    assert_eq!(GUARD_RESERVED_LEN, 16);
    assert_eq!(GUARD_ARGS_LEN, 2 + 1 + 1 + 2 + 1 + 2 + GUARD_RESERVED_LEN);
    let type_ = rng.r#gen();
    let c = coin(&mut rng, type_);
    let root = MerkleTreeDigest(rng.r#gen());
    let nullifier: Nullifier = rng.r#gen();
    let reserved: Vec<Fr> = (0..GUARD_RESERVED_LEN as u64).map(Fr::from).collect();
    let zero = Fr::from(0u64);

    let args = guard_args(&c, root, nullifier, None, &reserved);
    assert_eq!(args.len(), GUARD_ARGS_LEN);
    assert_eq!(args[0..2], fields(&c.type_)[..]);
    assert_eq!(args[2], Fr::from(c.value as u64));
    assert_eq!(args[3], root.0);
    assert_eq!(args[4..6], fields(&nullifier)[..]);
    assert_eq!(args[6], Fr::from(1u64));
    assert_eq!(args[7..9], [zero; 2]);
    assert_eq!(args[9..], reserved[..]);

    let contract = ContractAddress(HashOutput(rng.r#gen()));
    let args = guard_args(&c, root, nullifier, Some(contract), &reserved);
    assert_eq!(args[6], zero);
    assert_eq!(args[7..9], fields(&contract)[..]);
}

/// The open guard adds no condition: it accepts every spend.
#[test]
fn open_guard_accepts_every_spend() {
    let mut rng = StdRng::seed_from_u64(0x62);
    let guard = open_guard_ir();
    for _ in 0..4 {
        let reserved: Vec<Fr> = (0..GUARD_RESERVED_LEN).map(|_| rng.r#gen()).collect();
        let (_, args) = random_args(&mut rng, &reserved);
        assert!(accepts(&guard, &args, &[]));
    }
}

/// The hash-preimage guard accepts a spend exactly when the spender knows
/// the preimage it fixes, whatever the spend.
#[test]
fn preimage_guard_accepts_exactly_its_preimage() {
    let mut rng = StdRng::seed_from_u64(0x63);
    let guard = preimage_guard_ir();
    let x = Fr::from(PREIMAGE_VALUE);
    for _ in 0..4 {
        let (_, args) = random_args(&mut rng, &zero_reserved());
        assert!(accepts(&guard, &args, &preimage_guard_inputs(x)));
        assert!(
            !accepts(&guard, &args, &preimage_guard_inputs(x + Fr::from(1u64))),
            "a wrong preimage"
        );
    }
    // The other preimage guard fixes another preimage.
    let other = other_preimage_guard_ir();
    let (_, args) = random_args(&mut rng, &zero_reserved());
    let y = Fr::from(OTHER_PREIMAGE_VALUE);
    assert!(accepts(&other, &args, &preimage_guard_inputs(y)));
    assert!(!accepts(&other, &args, &preimage_guard_inputs(x)));
    assert!(!accepts(&guard, &args, &preimage_guard_inputs(y)));
}

fn digest(rng: &mut StdRng) -> [Fr; 2] {
    let f = fields(&HashOutput(rng.r#gen()));
    [f[0], f[1]]
}

fn with_digest(d: &[Fr; 2]) -> Vec<Fr> {
    let mut r = zero_reserved();
    r[..2].copy_from_slice(d);
    r
}

/// The issuer guard accepts a spend exactly when the issuer whose key it
/// fixes signed the coin's nullifier and the payment's digest,
/// `reserved[0..2]`.
#[test]
fn issuer_guard_accepts_exactly_the_issuers_signature() {
    let mut rng = StdRng::seed_from_u64(0x64);
    let guard = issuer_guard_ir();
    let issuer = IssuerKey::example();
    let d = digest(&mut rng);
    let reserved = with_digest(&d);
    let (nullifier, args) = random_args(&mut rng, &reserved);

    let sig = issuer.sign(&mut rng, &nullifier, &d);
    assert!(schnorr::verify(
        issuer.public_key(),
        &issuer_message(&nullifier, &d),
        &sig
    ));
    assert!(
        accepts(&guard, &args, &issuer_guard_inputs(&sig)),
        "the issuer's signature"
    );
    // A signature binds its coin: it spends no other coin.
    let (_, other_coin) = random_args(&mut rng, &reserved);
    assert!(
        !accepts(&guard, &other_coin, &issuer_guard_inputs(&sig)),
        "another coin's signature"
    );
    // It binds its payment.
    let other_digest = digest(&mut rng);
    let other_payment = issuer.sign(&mut rng, &nullifier, &other_digest);
    assert!(
        !accepts(&guard, &args, &issuer_guard_inputs(&other_payment)),
        "another payment's signature"
    );
    // Only the issuer's key signs.
    let forger = IssuerKey::random(&mut rng);
    assert!(
        !accepts(
            &guard,
            &args,
            &issuer_guard_inputs(&forger.sign(&mut rng, &nullifier, &d))
        ),
        "another key's signature"
    );
    // The signature is the issuer's, not the prover's, to choose.
    let tampered = SchnorrSignature {
        response: sig.response + EmbeddedFr::from(1u64),
        ..sig
    };
    assert!(
        !accepts(&guard, &args, &issuer_guard_inputs(&tampered)),
        "a tampered response"
    );
    let other_sig = issuer.sign(&mut rng, &nullifier, &d);
    let mixed = SchnorrSignature {
        announcement: other_sig.announcement,
        ..sig
    };
    assert!(
        !accepts(&guard, &args, &issuer_guard_inputs(&mixed)),
        "a tampered announcement"
    );
}
