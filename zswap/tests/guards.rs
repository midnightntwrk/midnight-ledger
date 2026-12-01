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

//! The two proof-of-concept guards, checked against their circuits without
//! proving: the hash-preimage guard (PoC 1) and the VRF guard (PoC 2).
//!
//! Under the guarded shell circuit, a guard does all of a spend's checks
//! but the value commitment, the nullifier's namespace and the guard's
//! binding, so each guard here also proves the coin's membership, its
//! commitment and its nullifier.

use base_crypto::hash::{HashOutput, persistent_hash};
use coin_structure::coin::{
    Info as CoinInfo, Nullifier, PublicKey as CoinPublicKey, QualifiedInfo as QualifiedCoinInfo,
    SecretKey, ShieldedTokenType,
};
use coin_structure::contract::ContractAddress;
use coin_structure::transfer::{Recipient, SenderEvidence};
#[path = "../examples/guards/mod.rs"]
mod guards;
use guards::{
    PREIMAGE_VALUE, VrfAuthorization, VrfKey, preimage_guard_inputs, preimage_guard_ir,
    vrf_guard_ir, vrf_proving_request,
};
use midnight_zswap::spend_ir::guard_preimage;
use midnight_zswap::{GUARD_ARGS_LEN, GUARD_RESERVED_LEN, guard_args, guarded_nullifier};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::borrow::Cow;
use storage::db::InMemoryDB;
use transient_crypto::curve::Fr;
use transient_crypto::merkle_tree::{MerklePath, MerkleTree, MerkleTreeDigest};
use transient_crypto::proofs::Zkir;
use transient_crypto::repr::FieldRepr;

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

/// `coin`, paid to `recipient`, at a random index of a fresh tree: the
/// qualified coin, its path and the tree's root.
fn in_tree(
    rng: &mut StdRng,
    coin: &CoinInfo,
    recipient: &Recipient,
) -> (
    QualifiedCoinInfo,
    MerklePath<((), HashOutput)>,
    MerkleTreeDigest,
) {
    let index = rng.gen_range(0..1024);
    let com = coin.commitment(recipient);
    let tree = MerkleTree::<(), InMemoryDB>::blank(32)
        .try_update_hash(index, com.0, ())
        .expect("fresh tree")
        .rehash();
    let path = tree.path_for_leaf(index, ((), com.0)).expect("leaf path");
    (coin.qualify(index), path, tree.root().expect("rehashed"))
}

fn zero_reserved() -> Vec<Fr> {
    vec![Fr::from(0u64); GUARD_RESERVED_LEN]
}

/// `guard(type, value, root, nullifier, spender, reserved)`, in the ledger's
/// field encoding.
#[test]
fn guard_arguments_follow_the_shell_header() {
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

/// The nullifier a guarded spend publishes is the guard's, in the coin
/// type's namespace: no guard can publish another type's nullifier.
#[test]
fn guarded_nullifiers_are_namespaced_by_type() {
    let mut rng = StdRng::seed_from_u64(0x62);
    let nullifier: Nullifier = rng.r#gen();
    let a: ShieldedTokenType = rng.r#gen();
    let b: ShieldedTokenType = rng.r#gen();
    let expected =
        persistent_hash(&[&b"midnight:zswap-gn[v1]"[..], &a.0.0, &nullifier.0.0].concat());
    assert_eq!(guarded_nullifier(a, nullifier).0, expected);
    assert_ne!(
        guarded_nullifier(a, nullifier),
        guarded_nullifier(b, nullifier)
    );
    assert_ne!(guarded_nullifier(a, nullifier), nullifier);
}

/// PoC 1: the guard accepts a spend by the coin's owner who knows the
/// preimage of the hash it fixes, and nothing else.
#[test]
fn preimage_guard_accepts_exactly_its_spend() {
    let mut rng = StdRng::seed_from_u64(0x63);
    let x = Fr::from(PREIMAGE_VALUE);
    let guard = preimage_guard_ir();
    let type_ = rng.r#gen();

    let check = |c: &QualifiedCoinInfo,
                 sender: &SenderEvidence<'_>,
                 path: &MerklePath<((), HashOutput)>,
                 root: MerkleTreeDigest,
                 nullifier: Nullifier,
                 preimage: Fr| {
        let contract = match sender {
            SenderEvidence::Contract(addr) => Some(*addr),
            SenderEvidence::User(_) => None,
        };
        let args = guard_args(
            &CoinInfo::from(c),
            root,
            nullifier,
            contract,
            &zero_reserved(),
        );
        let mut inputs = args.clone();
        inputs.extend(preimage_guard_inputs(c, sender, path, preimage));
        guard.check(&guard_preimage(&args, inputs, vec![]))
    };

    // A user's coin.
    let sk = SecretKey(rng.r#gen());
    let user = SenderEvidence::User(Cow::Borrowed(&sk));
    let c = coin(&mut rng, type_);
    let (qc, path, root) = in_tree(&mut rng, &c, &Recipient::from(user.clone()));
    let nf = c.nullifier(&user);
    check(&qc, &user, &path, root, nf, x).expect("the owner with the preimage spends");
    assert!(
        check(&qc, &user, &path, root, nf, x + Fr::from(1u64)).is_err(),
        "wrong preimage"
    );
    assert!(
        check(&qc, &user, &path, MerkleTreeDigest(rng.r#gen()), nf, x).is_err(),
        "a coin under another root"
    );
    assert!(
        check(&qc, &user, &path, root, rng.r#gen(), x).is_err(),
        "another nullifier"
    );
    let other = SecretKey(rng.r#gen());
    let thief = SenderEvidence::User(Cow::Borrowed(&other));
    assert!(
        check(&qc, &thief, &path, root, c.nullifier(&thief), x).is_err(),
        "another key"
    );
    let forged = QualifiedCoinInfo {
        value: qc.value + 1,
        ..qc
    };
    assert!(
        check(&forged, &user, &path, root, nf, x).is_err(),
        "another value"
    );

    // A contract's coin.
    let contract = SenderEvidence::Contract(ContractAddress(HashOutput(rng.r#gen())));
    let c = coin(&mut rng, type_);
    let (qc, path, root) = in_tree(&mut rng, &c, &Recipient::from(contract.clone()));
    check(&qc, &contract, &path, root, c.nullifier(&contract), x)
        .expect("a contract's coin spends with the preimage");
}

/// PoC 2's statement, for `auth` on the coin at `path`.
fn vrf_check(
    guard: &zkir_v4::IrSource,
    c: &QualifiedCoinInfo,
    path: &MerklePath<((), HashOutput)>,
    root: MerkleTreeDigest,
    auth: &VrfAuthorization,
    reserved: &[Fr],
) -> Result<(), String> {
    let args = guard_args(&CoinInfo::from(c), root, auth.nullifier, None, reserved);
    let request = vrf_proving_request(&args, c, path, auth);
    let mut inputs = request.arguments().to_vec();
    inputs.extend_from_slice(request.witnesses());
    guard
        .check(&guard_preimage(request.arguments(), inputs, vec![]))
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
}

fn digest(rng: &mut StdRng) -> [Fr; 2] {
    let bytes: [u8; 32] = rng.r#gen();
    let f = fields(&HashOutput(bytes));
    [f[0], f[1]]
}

fn with_digest(d: &[Fr; 2]) -> Vec<Fr> {
    let mut r = zero_reserved();
    r[0] = d[0];
    r[1] = d[1];
    r
}

/// PoC 2: the guard accepts a spend the coin's owner authorised for a
/// payment, with the owner's VRF nullifier, and nothing else; and the
/// owner's key never enters what the prover receives.
#[test]
fn vrf_guard_accepts_exactly_the_owners_authorization() {
    let mut rng = StdRng::seed_from_u64(0x64);
    let guard = vrf_guard_ir();
    let key = VrfKey::random(&mut rng);
    let owner: CoinPublicKey = key.owner();
    let type_ = rng.r#gen();
    let c = coin(&mut rng, type_);
    let (qc, path, root) = in_tree(&mut rng, &c, &Recipient::User(owner));

    let d1 = digest(&mut rng);
    let auth = key.authorize(&mut rng, &c, &d1);
    vrf_check(&guard, &qc, &path, root, &auth, &with_digest(&d1))
        .expect("the owner's authorisation spends the coin");

    // One nullifier per coin, whatever the payment.
    let d2 = digest(&mut rng);
    let auth2 = key.authorize(&mut rng, &c, &d2);
    assert_eq!(auth.nullifier, auth2.nullifier);
    assert_eq!(auth.nullifier, key.nullifier(&c));
    let other = coin(&mut rng, c.type_);
    assert_ne!(key.nullifier(&other), auth.nullifier);

    // The authorisation binds its payment.
    assert!(
        vrf_check(&guard, &qc, &path, root, &auth, &with_digest(&d2)).is_err(),
        "an authorisation for another payment"
    );
    // Only the owner's key authorises the coin.
    let thief = VrfKey::random(&mut rng);
    let stolen = thief.authorize(&mut rng, &c, &d1);
    assert!(
        vrf_check(&guard, &qc, &path, root, &stolen, &with_digest(&d1)).is_err(),
        "another key's authorisation"
    );
    // An authorisation of one coin spends no other coin of the owner's.
    let sibling = coin(&mut rng, c.type_);
    let (qs, spath, sroot) = in_tree(&mut rng, &sibling, &Recipient::User(owner));
    assert!(
        vrf_check(&guard, &qs, &spath, sroot, &auth, &with_digest(&d1)).is_err(),
        "another coin's authorisation"
    );
    // The nullifier is the VRF's, not the prover's choice.
    let mut renamed = auth.clone();
    renamed.nullifier = rng.r#gen();
    assert!(
        vrf_check(&guard, &qc, &path, root, &renamed, &with_digest(&d1)).is_err(),
        "another nullifier"
    );
    // The response is the owner's, not the prover's choice.
    let mut tampered = auth.clone();
    tampered.response = tampered.response + Fr::from(1u64);
    assert!(
        vrf_check(&guard, &qc, &path, root, &tampered, &with_digest(&d1)).is_err(),
        "a tampered response"
    );
    // The coin must be in the tree.
    assert!(
        vrf_check(
            &guard,
            &qc,
            &path,
            MerkleTreeDigest(rng.r#gen()),
            &auth,
            &with_digest(&d1)
        )
        .is_err(),
        "a coin under another root"
    );
    // A contract's coin has no VRF owner.
    let args = guard_args(
        &c,
        root,
        auth.nullifier,
        Some(ContractAddress(HashOutput(rng.r#gen()))),
        &with_digest(&d1),
    );
    let request = vrf_proving_request(&args, &qc, &path, &auth);
    let mut inputs = request.arguments().to_vec();
    inputs.extend_from_slice(request.witnesses());
    assert!(
        guard
            .check(&guard_preimage(request.arguments(), inputs, vec![]))
            .is_err()
    );

    // The complete request crossing into the proof-generation process carries
    // no owner secret.
    let secret = key.secret_field();
    let args = guard_args(&c, root, auth.nullifier, None, &with_digest(&d1));
    let request = vrf_proving_request(&args, &qc, &path, &auth);
    assert!(!request.fields().any(|field| field == &secret));
}
