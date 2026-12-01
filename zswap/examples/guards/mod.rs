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

//! Two example proof-of-concept guards for the guarded shell circuit.
//!
//! The circuits themselves are the adjacent `preimage.zkir` and `vrf.zkir`
//! files. This module only loads them and builds their witnesses.
//!
//! - **The hash-preimage guard** ([`preimage_guard_ir`]) proves today's
//!   spend logic, the coin secret key's ownership and nullifier, and that
//!   the spender knows the preimage fixed in `preimage.zkir`.
//! - **The VRF guard** ([`vrf_guard_ir`]) proves a user's coin is spent
//!   with its owner's authorisation, which the owner gives without handing
//!   its key to the prover. The owner key `P = s·G` is a Jubjub key; the
//!   coin's commitment names `transient_hash(P)` as its owner. The owner
//!   computes the coin's VRF output `V = s·H`, for the coin's base
//!   `H = hash_to_curve(commitment)`, and a Chaum-Pedersen proof that `P`
//!   and `V` share the discrete logarithm `s`, whose challenge binds the
//!   payment's digest, `reserved[0..2]`. The coin's nullifier is a hash of
//!   `8·V` and the commitment: one per coin, whatever the payment, and only
//!   the owner can compute it before the spend.
//!
//! The VRF flow has three explicit boundaries: the owner creates a
//! [`VrfAuthorization`], a witness-generation process combines it with the
//! coin and Merkle path into a [`VrfProvingRequest`], and a delegated prover
//! consumes only that request. The owner's key crosses neither boundary.
//!
//! Neither guard is part of the protocol: a token type's issuer chooses its
//! guard. The ledger does not yet check the VRF guard's payment digest
//! against the transaction: until it does, a prover can redirect the coin
//! it proves, though it can reuse the owner's authorisation for no other
//! coin.

#![allow(dead_code)]

use base_crypto::hash::HashOutput;
use coin_structure::coin::{
    Info as CoinInfo, Nullifier, PublicKey as CoinPublicKey, QualifiedInfo as QualifiedCoinInfo,
};
use coin_structure::transfer::{Recipient, SenderEvidence};
use rand::{CryptoRng, Rng};
use transient_crypto::curve::{EmbeddedFr, EmbeddedGroupAffine, Fr};
use transient_crypto::hash::{hash_to_curve, transient_hash};
use transient_crypto::repr::FieldRepr;
use zkir_v4::IrSource;

const GUARD_K: u8 = 14;
const PREIMAGE_GUARD: &str = include_str!("preimage.zkir");
const OTHER_PREIMAGE_GUARD: &str = include_str!("preimage-other.zkir");
const VRF_GUARD: &str = include_str!("vrf.zkir");

/// The preimage fixed by `preimage.zkir`.
pub(crate) const PREIMAGE_VALUE: u64 = 7;
/// The preimage fixed by `preimage-other.zkir`, used to test key binding.
pub(crate) const OTHER_PREIMAGE_VALUE: u64 = 8;

fn load_guard(source: &str, name: &str) -> IrSource {
    IrSource::load(source.as_bytes()).unwrap_or_else(|e| panic!("the {name} guard parses: {e}"))
}

/// PoC 1, loaded directly from `preimage.zkir`.
pub(crate) fn preimage_guard_ir() -> IrSource {
    load_guard(PREIMAGE_GUARD, "preimage")
}

/// Another fixed preimage guard, used only to test descriptor key binding.
pub(crate) fn other_preimage_guard_ir() -> IrSource {
    load_guard(OTHER_PREIMAGE_GUARD, "other preimage")
}

/// PoC 2, loaded directly from `vrf.zkir`.
pub(crate) fn vrf_guard_ir() -> IrSource {
    load_guard(VRF_GUARD, "VRF")
}

/// [`preimage_guard_ir`]'s witnesses for a spend of `coin`, at `path`, by
/// `sender`, with `preimage`.
pub(crate) fn preimage_guard_inputs(
    coin: &QualifiedCoinInfo,
    sender: &SenderEvidence<'_>,
    path: &impl FieldRepr,
    preimage: Fr,
) -> Vec<Fr> {
    let mut inputs = Vec::new();
    match sender {
        SenderEvidence::User(sk) => sk.field_repr(&mut inputs),
        SenderEvidence::Contract(_) => inputs.extend([Fr::from(0u64); 2]),
    }
    path.field_repr(&mut inputs);
    coin.nonce.field_repr(&mut inputs);
    inputs.push(preimage);
    inputs
}

/// Domain separators of the VRF guard's hashes, as field elements.
fn domain(tag: &[u8]) -> Fr {
    Fr::from_le_bytes(tag).expect("a domain separator fits in a field element")
}

fn vrf_owner_domain() -> Fr {
    domain(b"midnight:zswap-vrf-owner[v1]")
}

fn vrf_base_domain() -> Fr {
    domain(b"midnight:zswap-vrf-base[v1]")
}

fn vrf_dleq_domain() -> Fr {
    domain(b"midnight:zswap-vrf-dleq[v1]")
}

fn vrf_nullifier_domain() -> Fr {
    domain(b"midnight:zswap-vrf-nf[v1]")
}

fn coords(p: &EmbeddedGroupAffine) -> [Fr; 2] {
    [
        p.x().unwrap_or(Fr::from(0u64)),
        p.y().unwrap_or(Fr::from(1u64)),
    ]
}

fn field_bytes(f: Fr) -> HashOutput {
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&f.as_le_bytes()[..32]);
    HashOutput(bytes)
}

fn fields<T: FieldRepr + ?Sized>(value: &T) -> Vec<Fr> {
    let mut out = Vec::new();
    value.field_repr(&mut out);
    out
}

/// A coin owner's VRF key: the Jubjub secret `s` of its key `P = s·G`.
/// It never leaves the owner.
#[derive(Clone)]
pub(crate) struct VrfKey(EmbeddedFr);

/// What a coin's VRF owner hands the prover to authorise one spend of the
/// coin: its key, the coin's VRF output, its nullifier, and a proof of the
/// output bound to the payment's digest. It carries no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VrfAuthorization {
    /// The owner's key, `P`.
    pub public_key: EmbeddedGroupAffine,
    /// The coin's VRF output, `V = s·H`.
    pub output: EmbeddedGroupAffine,
    /// The proof's commitments, `k·G` and `k·H`.
    pub commitments: [EmbeddedGroupAffine; 2],
    /// The proof's response, `k + c·s`.
    pub response: Fr,
    /// The coin's nullifier, the guard's to prove.
    pub nullifier: Nullifier,
}

/// The complete, key-free request sent to a delegated proof-generation
/// process. Witness generation and proof generation need not share a process:
/// the former combines the owner's [`VrfAuthorization`] with the coin and its
/// path, while the latter needs only these field elements and the public IR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VrfProvingRequest {
    arguments: Vec<Fr>,
    witnesses: Vec<Fr>,
}

impl VrfProvingRequest {
    /// The guard's public arguments.
    pub(crate) fn arguments(&self) -> &[Fr] {
        &self.arguments
    }

    /// The private witness handed to the delegated prover.
    pub(crate) fn witnesses(&self) -> &[Fr] {
        &self.witnesses
    }

    /// Everything crossing the proof-generation process boundary.
    pub(crate) fn fields(&self) -> impl Iterator<Item = &Fr> {
        self.arguments.iter().chain(&self.witnesses)
    }
}

impl VrfKey {
    pub(crate) fn random<R: Rng + CryptoRng + ?Sized>(rng: &mut R) -> Self {
        VrfKey(rng.r#gen())
    }

    /// The owner's key, `P = s·G`.
    pub(crate) fn public_key(&self) -> EmbeddedGroupAffine {
        EmbeddedGroupAffine::generator() * self.0
    }

    /// The coin key a commitment names for this owner: the key's hash.
    pub(crate) fn owner(&self) -> CoinPublicKey {
        vrf_owner(&self.public_key())
    }

    /// The secret, as a field element, for tests that it reaches no prover.
    #[doc(hidden)]
    pub(crate) fn secret_field(&self) -> Fr {
        Fr::from_le_bytes(&self.0.as_le_bytes()).expect("a Jubjub scalar fits in a field element")
    }

    /// `coin`'s VRF output, `V = s·H`.
    fn output(&self, coin: &CoinInfo) -> EmbeddedGroupAffine {
        vrf_base(&self.commitment_fields(coin)) * self.0
    }

    fn commitment_fields(&self, coin: &CoinInfo) -> Vec<Fr> {
        fields(&coin.commitment(&Recipient::User(self.owner())))
    }

    /// `coin`'s nullifier, which only the owner can compute.
    pub(crate) fn nullifier(&self, coin: &CoinInfo) -> Nullifier {
        vrf_nullifier(&self.output(coin), &self.commitment_fields(coin))
    }

    /// Authorises one spend of `coin`, for the payment whose digest is
    /// `digest`.
    pub(crate) fn authorize<R: Rng + CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        coin: &CoinInfo,
        digest: &[Fr; 2],
    ) -> VrfAuthorization {
        let com = self.commitment_fields(coin);
        let base = vrf_base(&com);
        let public_key = self.public_key();
        let output = base * self.0;
        let k: EmbeddedFr = rng.r#gen();
        let commitments = [EmbeddedGroupAffine::generator() * k, base * k];
        let c = dleq_challenge(&public_key, &base, &output, &commitments, digest);
        let response = k + c * self.0;
        VrfAuthorization {
            public_key,
            output,
            commitments,
            response: Fr::from_le_bytes(&response.as_le_bytes())
                .expect("a Jubjub scalar fits in a field element"),
            nullifier: vrf_nullifier(&output, &com),
        }
    }
}

fn vrf_owner(public_key: &EmbeddedGroupAffine) -> CoinPublicKey {
    let [x, y] = coords(public_key);
    CoinPublicKey(field_bytes(transient_hash(&[vrf_owner_domain(), x, y])))
}

fn vrf_base(commitment: &[Fr]) -> EmbeddedGroupAffine {
    let mut input = vec![vrf_base_domain()];
    input.extend_from_slice(commitment);
    hash_to_curve(&input[..])
}

fn vrf_nullifier(output: &EmbeddedGroupAffine, commitment: &[Fr]) -> Nullifier {
    let [x, y] = coords(&(*output * EmbeddedFr::from(8u64)));
    let mut input = vec![vrf_nullifier_domain(), x, y];
    input.extend_from_slice(commitment);
    Nullifier(field_bytes(transient_hash(&input)))
}

fn dleq_challenge(
    public_key: &EmbeddedGroupAffine,
    base: &EmbeddedGroupAffine,
    output: &EmbeddedGroupAffine,
    commitments: &[EmbeddedGroupAffine; 2],
    digest: &[Fr; 2],
) -> EmbeddedFr {
    let mut input = vec![vrf_dleq_domain()];
    for p in [public_key, base, output, &commitments[0], &commitments[1]] {
        input.extend(coords(p));
    }
    input.extend(digest);
    EmbeddedFr::from_le_bytes_wide(&transient_hash(&input).as_le_bytes())
        .expect("a field element fits in 32 bytes")
}

/// Generates the key-free request for a separate process to prove
/// [`vrf_guard_ir`]. This step needs the coin, its path, and the owner's
/// authorisation; proof generation needs none of them separately.
pub(crate) fn vrf_proving_request(
    arguments: &[Fr],
    coin: &QualifiedCoinInfo,
    path: &impl FieldRepr,
    auth: &VrfAuthorization,
) -> VrfProvingRequest {
    let mut witnesses = Vec::new();
    path.field_repr(&mut witnesses);
    coin.nonce.field_repr(&mut witnesses);
    for p in [
        &auth.public_key,
        &auth.output,
        &auth.commitments[0],
        &auth.commitments[1],
    ] {
        witnesses.extend(coords(p));
    }
    witnesses.push(auth.response);
    VrfProvingRequest {
        arguments: arguments.to_vec(),
        witnesses,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every guard is an inner circuit of size `2^GUARD_K`, so each must fit.
    #[test]
    fn guards_fit_the_guard_size() {
        for (name, ir) in [
            ("preimage", preimage_guard_ir()),
            ("other preimage", other_preimage_guard_ir()),
            ("vrf", vrf_guard_ir()),
        ] {
            let m = ir.model();
            println!("{name} guard: k = {}, rows = {}", m.k(), m.rows());
            assert!(m.k() <= GUARD_K, "the {name} guard needs 2^{}", m.k());
        }
    }
}
