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

//! Two proof-of-concept guards for the guarded shell circuit.
//!
//! The shell checks only what protects other token types (see
//! [`crate::spend_ir`]), so a guard proves everything else a spend of its
//! coin needs: that the coin's commitment is in the tree under the spend's
//! root, who may spend it, and its nullifier. Each guard's inputs are its
//! [`guard_args`](crate::guard_args), then its witnesses.
//!
//! - **The hash-preimage guard** ([`preimage_guard_ir`]) proves today's
//!   spend logic, the coin secret key's ownership and nullifier, and that
//!   the spender knows a preimage of a hash the guard fixes.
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
//! Neither guard is part of the protocol: a token type's issuer chooses its
//! guard. The ledger does not yet check the VRF guard's payment digest
//! against the transaction: until it does, a prover can redirect the coin
//! it proves, though it can reuse the owner's authorisation for no other
//! coin.

use crate::spend_ir::{
    GUARD_K, Section, guard_arg_names, imm, membership_ops, ownership_ops, path_input_names,
};
use base_crypto::hash::HashOutput;
use coin_structure::coin::{
    Info as CoinInfo, Nullifier, PublicKey as CoinPublicKey, QualifiedInfo as QualifiedCoinInfo,
};
use coin_structure::transfer::{Recipient, SenderEvidence};
use rand::{CryptoRng, Rng};
use serde_json::json;
use transient_crypto::curve::{EmbeddedFr, EmbeddedGroupAffine, Fr};
use transient_crypto::hash::{hash_to_curve, transient_hash};
use transient_crypto::repr::FieldRepr;
use zkir_v4::IrSource;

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

/// The coin commitment's domain separator, as a byte-atom operand.
const CC_DOMAIN_SEP: &[u8; 21] = b"midnight:zswap-cc[v1]";

/// A new guard, its inputs being its arguments, then `witnesses`, and its
/// first instruction exposing its arguments.
fn guard_section(witnesses: &[String]) -> Section {
    let mut s = Section::default();
    for name in guard_arg_names().iter().chain(witnesses) {
        s.input(name);
    }
    s.impact(guard_arg_names());
    s
}

/// PoC 1: a guard for a spend by the coin's owner, as today's spend proves
/// it, of a spender knowing `x` with `transient_hash(x) = hash`.
///
/// Its witnesses are the coin secret key (zero for a contract's coin), the
/// coin's path, its nonce and `x`, as [`preimage_guard_inputs`] lists them.
pub fn preimage_guard_ir(hash: Fr) -> IrSource {
    let mut witnesses = vec!["%sk_left_hi".to_string(), "%sk_left_lo".to_string()];
    witnesses.extend(path_input_names());
    witnesses.extend([
        "%nonce_hi".to_string(),
        "%nonce_lo".to_string(),
        "%x".to_string(),
    ]);
    let mut s = guard_section(&witnesses);
    // Today's spend: membership, ownership by the key or the contract, and
    // the nullifier.
    for op in ownership_ops() {
        s.op(op);
    }
    s.eq("%mt_31", "%root");
    s.eq("%nullifier_hi", "%gn_hi");
    s.eq("%nullifier_lo", "%gn_lo");
    // The preimage.
    s.op(json!({"op": "transient_hash", "inputs": ["%x"], "output": "%x_hash"}));
    s.eq("%x_hash", &imm(hash));
    s.into_ir(Some(GUARD_K))
}

/// [`preimage_guard_ir`]'s witnesses for a spend of `coin`, at `path`, by
/// `sender`, with the preimage `x`.
pub fn preimage_guard_inputs(
    coin: &QualifiedCoinInfo,
    sender: &SenderEvidence<'_>,
    path: &impl FieldRepr,
    x: Fr,
) -> Vec<Fr> {
    let mut inputs = Vec::new();
    match sender {
        SenderEvidence::User(sk) => sk.field_repr(&mut inputs),
        SenderEvidence::Contract(_) => inputs.extend([Fr::from(0u64); 2]),
    }
    path.field_repr(&mut inputs);
    coin.nonce.field_repr(&mut inputs);
    inputs.push(x);
    inputs
}

/// PoC 2: a guard for a spend of a user's coin, authorised by its VRF
/// owner, as the module documentation describes.
///
/// Its witnesses are the coin's path and nonce, then the owner's key, the
/// VRF output, the proof's two commitments and its response, as
/// [`vrf_guard_inputs`] lists them.
pub fn vrf_guard_ir() -> IrSource {
    let mut witnesses = path_input_names();
    for name in [
        "%nonce_hi",
        "%nonce_lo",
        "%px",
        "%py",
        "%vx",
        "%vy",
        "%a1x",
        "%a1y",
        "%a2x",
        "%a2y",
        "%z",
    ] {
        witnesses.push(name.to_string());
    }
    let mut s = guard_section(&witnesses);
    // A user's coin, in the tree.
    s.eq("%sk_is_left", "0x01");
    for op in membership_ops() {
        s.op(op);
    }
    s.eq("%mt_31", "%root");

    // Its commitment names the owner key's hash.
    for (p, (x, y)) in [
        ("%p", ("%px", "%py")),
        ("%v", ("%vx", "%vy")),
        ("%a1", ("%a1x", "%a1y")),
        ("%a2", ("%a2x", "%a2y")),
    ] {
        s.op(json!({"op": "from_coordinates", "inputs": [x, y], "output": p}));
    }
    s.op(json!({"op": "transient_hash", "inputs": [imm(vrf_owner_domain()), "%px", "%py"], "output": "%owner_field"}));
    s.field_bytes("%owner_field", "%owner");
    s.persistent_hash(
        &[21, 32, 32, 16, 1, 32],
        &[
            format!("0x{}", hex::encode(CC_DOMAIN_SEP)),
            "%nonce_hi".into(),
            "%nonce_lo".into(),
            "%color_hi".into(),
            "%color_lo".into(),
            "%value".into(),
            "0x01".into(),
            "%owner_hi".into(),
            "%owner_lo".into(),
        ],
        "%commitment",
    );
    s.eq("%commitment_hi", "%leaf_hi");
    s.eq("%commitment_lo", "%leaf_lo");

    // The coin's base, and the owner's proof that `log_G(P) = log_H(V)`,
    // bound to the payment's digest.
    s.op(json!({"op": "hash_to_curve", "inputs": [imm(vrf_base_domain()), "%commitment_hi", "%commitment_lo"], "output": "%h"}));
    s.op(json!({"op": "into_coordinates", "point": "%h", "outputs": ["%hx", "%hy"]}));
    s.op(json!({
        "op": "transient_hash",
        "inputs": [
            imm(vrf_dleq_domain()), "%px", "%py", "%hx", "%hy", "%vx", "%vy",
            "%a1x", "%a1y", "%a2x", "%a2y", "%reserved_0", "%reserved_1",
        ],
        "output": "%c",
    }));
    s.op(json!({"op": "jubjub_scalar_from_native", "native": "%c", "output": "%c_scalar"}));
    s.op(json!({"op": "jubjub_scalar_from_native", "native": "%z", "output": "%z_scalar"}));
    for (base, public, commitment, tag) in [("G", "%p", "%a1", "g"), ("%h", "%v", "%a2", "h")] {
        let lhs = format!("%z{tag}");
        if base == "G" {
            s.op(json!({"op": "ec_mul_generator", "scalar": "%z_scalar", "output": lhs}));
        } else {
            s.op(json!({"op": "ec_mul", "a": base, "scalar": "%z_scalar", "output": lhs}));
        }
        let cp = format!("%c{tag}");
        let rhs = format!("%rhs_{tag}");
        s.op(json!({"op": "ec_mul", "a": public, "scalar": "%c_scalar", "output": cp}));
        s.add(commitment, &cp, &rhs);
        let coords = |p: &str| [format!("{p}_x"), format!("{p}_y")];
        let [lx, ly] = coords(&lhs);
        let [rx, ry] = coords(&rhs);
        s.op(json!({"op": "into_coordinates", "point": lhs, "outputs": [lx, ly]}));
        s.op(json!({"op": "into_coordinates", "point": rhs, "outputs": [rx, ry]}));
        s.eq(&lx, &rx);
        s.eq(&ly, &ry);
    }

    // The nullifier: of `8·V`, so that no small-order component of `V`
    // gives the coin a second one.
    s.op(json!({"op": "jubjub_scalar_from_native", "native": "0x08", "output": "%cofactor"}));
    s.op(json!({"op": "ec_mul", "a": "%v", "scalar": "%cofactor", "output": "%w"}));
    s.op(json!({"op": "into_coordinates", "point": "%w", "outputs": ["%wx", "%wy"]}));
    s.op(json!({"op": "transient_hash", "inputs": [imm(vrf_nullifier_domain()), "%wx", "%wy", "%commitment_hi", "%commitment_lo"], "output": "%nf_field"}));
    s.field_bytes("%nf_field", "%nf");
    s.eq("%nf_hi", "%gn_hi");
    s.eq("%nf_lo", "%gn_lo");
    s.into_ir(Some(GUARD_K))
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
pub struct VrfKey(EmbeddedFr);

/// What a coin's VRF owner hands the prover to authorise one spend of the
/// coin: its key, the coin's VRF output, its nullifier, and a proof of the
/// output bound to the payment's digest. It carries no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VrfAuthorization {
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

impl VrfKey {
    pub fn random<R: Rng + CryptoRng + ?Sized>(rng: &mut R) -> Self {
        VrfKey(rng.r#gen())
    }

    /// The owner's key, `P = s·G`.
    pub fn public_key(&self) -> EmbeddedGroupAffine {
        EmbeddedGroupAffine::generator() * self.0
    }

    /// The coin key a commitment names for this owner: the key's hash.
    pub fn owner(&self) -> CoinPublicKey {
        vrf_owner(&self.public_key())
    }

    /// The secret, as a field element, for tests that it reaches no prover.
    #[doc(hidden)]
    pub fn secret_field(&self) -> Fr {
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
    pub fn nullifier(&self, coin: &CoinInfo) -> Nullifier {
        vrf_nullifier(&self.output(coin), &self.commitment_fields(coin))
    }

    /// Authorises one spend of `coin`, for the payment whose digest is
    /// `digest`.
    pub fn authorize<R: Rng + CryptoRng + ?Sized>(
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

/// [`vrf_guard_ir`]'s witnesses for a spend of `coin`, at `path`, under the
/// owner's authorisation `auth`.
pub fn vrf_guard_inputs(
    coin: &QualifiedCoinInfo,
    path: &impl FieldRepr,
    auth: &VrfAuthorization,
) -> Vec<Fr> {
    let mut inputs = Vec::new();
    path.field_repr(&mut inputs);
    coin.nonce.field_repr(&mut inputs);
    for p in [
        &auth.public_key,
        &auth.output,
        &auth.commitments[0],
        &auth.commitments[1],
    ] {
        inputs.extend(coords(p));
    }
    inputs.push(auth.response);
    inputs
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every guard is an inner circuit of size `2^GUARD_K`, so each must fit.
    #[test]
    fn guards_fit_the_guard_size() {
        for (name, ir) in [
            ("preimage", preimage_guard_ir(Fr::from(7u64))),
            ("vrf", vrf_guard_ir()),
        ] {
            let m = ir.model();
            println!("{name} guard: k = {}, rows = {}", m.k(), m.rows());
            assert!(m.k() <= GUARD_K, "the {name} guard needs 2^{}", m.k());
        }
    }
}
