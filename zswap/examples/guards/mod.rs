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

//! Example guards for the guarded spend circuit.
//!
//! The circuits themselves are the adjacent `.zkir` files. This module only
//! loads them and builds their witnesses.
//!
//! The guarded spend circuit makes today's spend checks itself: the coin's
//! membership in the commitment tree, its commitment, its ownership by the
//! coin secret key or the holding contract, and today's nullifier. A guard
//! adds a condition on the spend's arguments (see
//! `midnight_zswap::guard_args`) and on its own witnesses. A guarded spend
//! therefore needs both the coin's key and a proof of the guard.
//!
//! - **The open guard** ([`open_guard_ir`]) adds no condition. A guarded
//!   spend with it proves what a plain spend proves.
//! - **The hash-preimage guard** ([`preimage_guard_ir`]) requires that the
//!   spender knows the preimage that `preimage.zkir` fixes.
//! - **The issuer guard** ([`issuer_guard_ir`]) fixes an issuer's key `P`
//!   and requires the issuer's approval of each spend: a Schnorr signature
//!   on Jubjub (see `transient_crypto::schnorr`) of the coin's nullifier
//!   and the payment's digest, `reserved[0..2]`. The coin's holder sends
//!   the nullifier and the digest to the issuer, and the issuer signs them.
//!   The issuer learns no key of the coin, and the holder cannot spend
//!   without the issuer.
//!
//! No guard is part of the protocol: a token type's issuer chooses its
//! guard. The ledger does not yet check the issuer guard's payment digest
//! against the transaction: until it does, an approval binds the coin but
//! not its payment.

#![allow(dead_code)]

use base_crypto::hash::persistent_hash;
use coin_structure::coin::Nullifier;
use rand::{CryptoRng, Rng};
use transient_crypto::curve::{EmbeddedFr, EmbeddedGroupAffine, Fr};
use transient_crypto::repr::FieldRepr;
use transient_crypto::schnorr::{self, SchnorrSignature};
use zkir_v4::IrSource;

const GUARD_K: u8 = 14;
const OPEN_GUARD: &str = include_str!("open.zkir");
const PREIMAGE_GUARD: &str = include_str!("preimage.zkir");
const OTHER_PREIMAGE_GUARD: &str = include_str!("preimage-other.zkir");
const ISSUER_GUARD: &str = include_str!("issuer.zkir");

/// The preimage fixed by `preimage.zkir`.
pub(crate) const PREIMAGE_VALUE: u64 = 7;
/// The preimage fixed by `preimage-other.zkir`, used to test key binding.
pub(crate) const OTHER_PREIMAGE_VALUE: u64 = 8;

fn load_guard(source: &str, name: &str) -> IrSource {
    IrSource::load(source.as_bytes()).unwrap_or_else(|e| panic!("the {name} guard parses: {e}"))
}

/// The open guard, loaded directly from `open.zkir`. It accepts every
/// spend.
pub(crate) fn open_guard_ir() -> IrSource {
    load_guard(OPEN_GUARD, "open")
}

/// The hash-preimage guard, loaded directly from `preimage.zkir`.
pub(crate) fn preimage_guard_ir() -> IrSource {
    load_guard(PREIMAGE_GUARD, "preimage")
}

/// Another fixed preimage guard, used only to test descriptor key binding.
pub(crate) fn other_preimage_guard_ir() -> IrSource {
    load_guard(OTHER_PREIMAGE_GUARD, "other preimage")
}

/// The issuer guard, loaded directly from `issuer.zkir`. It fixes the key
/// of [`IssuerKey::example`].
pub(crate) fn issuer_guard_ir() -> IrSource {
    load_guard(ISSUER_GUARD, "issuer")
}

/// [`preimage_guard_ir`]'s witnesses: the preimage.
pub(crate) fn preimage_guard_inputs(preimage: Fr) -> Vec<Fr> {
    vec![preimage]
}

/// The message an issuer signs to approve the spend of the coin whose
/// nullifier is `nullifier`, for the payment whose digest is `digest`.
pub(crate) fn issuer_message(nullifier: &Nullifier, digest: &[Fr; 2]) -> Vec<Fr> {
    let mut message = vec![
        Fr::from_le_bytes(b"midnight:zswap-issuer-sig[v1]")
            .expect("a domain separator fits in a field element"),
    ];
    nullifier.field_repr(&mut message);
    message.extend(digest);
    message
}

pub(crate) fn coords(p: &EmbeddedGroupAffine) -> [Fr; 2] {
    [
        p.x().unwrap_or(Fr::from(0u64)),
        p.y().unwrap_or(Fr::from(1u64)),
    ]
}

/// An issuer's signing key: the Jubjub secret `s` of its key `P = s·G`.
#[derive(Clone)]
pub(crate) struct IssuerKey(EmbeddedFr);

impl IssuerKey {
    /// The key that `issuer.zkir` fixes. Its secret is public: it is only
    /// for examples and tests.
    pub(crate) fn example() -> Self {
        let seed = persistent_hash(b"midnight:zswap-example-issuer[v1]");
        IssuerKey(
            EmbeddedFr::from_le_bytes_wide(&seed.0).expect("32 bytes reduce to a Jubjub scalar"),
        )
    }

    pub(crate) fn random<R: Rng + CryptoRng + ?Sized>(rng: &mut R) -> Self {
        IssuerKey(rng.r#gen())
    }

    /// The issuer's key, `P = s·G`.
    pub(crate) fn public_key(&self) -> EmbeddedGroupAffine {
        schnorr::vk(self.0)
    }

    /// Approves the spend of the coin whose nullifier is `nullifier`, for
    /// the payment whose digest is `digest`.
    pub(crate) fn sign<R: Rng + CryptoRng>(
        &self,
        rng: &mut R,
        nullifier: &Nullifier,
        digest: &[Fr; 2],
    ) -> SchnorrSignature {
        schnorr::sign(rng, self.0, &issuer_message(nullifier, digest))
    }
}

/// [`issuer_guard_ir`]'s witnesses: the issuer's signature, its
/// announcement `R` and its response `z`.
pub(crate) fn issuer_guard_inputs(signature: &SchnorrSignature) -> Vec<Fr> {
    let mut inputs = coords(&signature.announcement).to_vec();
    inputs.push(
        Fr::from_le_bytes(&signature.response.as_le_bytes())
            .expect("a Jubjub scalar fits in a field element"),
    );
    inputs
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every guard is an inner circuit of size `2^GUARD_K`, so each must fit.
    #[test]
    fn guards_fit_the_guard_size() {
        for (name, ir) in [
            ("open", open_guard_ir()),
            ("preimage", preimage_guard_ir()),
            ("other preimage", other_preimage_guard_ir()),
            ("issuer", issuer_guard_ir()),
        ] {
            let m = ir.model();
            println!("{name} guard: k = {}, rows = {}", m.k(), m.rows());
            assert!(m.k() <= GUARD_K, "the {name} guard needs 2^{}", m.k());
        }
    }
}
