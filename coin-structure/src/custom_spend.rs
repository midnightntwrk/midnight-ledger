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

//! Custom spend rules for shielded tokens (the custom spend logic MIP).
//!
//! A shielded token type binds its *spend rule descriptor* as the last
//! operand of its derivation preimage (see
//! [`ContractAddress::custom_shielded_token_type`]):
//!
//! ```text
//! RawTokenType = SHA256("midnight:derive_token" padded to 32 bytes ‖ domain_sep ‖ contract_address ‖ descriptor)
//! ```
//!
//! An *unguarded* type, mode 0, has no descriptor, so it keeps today's
//! derivation byte for byte. A *guarded* type appends a fixed-width
//! [`SpendRuleDescriptor`]. The rule is stored neither in the coin nor in any
//! registry: a shielded spend re-derives the coin's type from its
//! [`ShieldedTokenTypePreimage`].

use crate::coin::ShieldedTokenType;
use crate::contract::ContractAddress;
use fake::Dummy;
#[cfg(feature = "proptest")]
use proptest_derive::Arbitrary;
use serialize::{Deserializable, Serializable, Tagged, tag_enforcement_test};
use storage::db::DB;
use storage::{Storable, arena::ArenaKey, storable::Loader};
use transient_crypto::curve::Fr;
use transient_crypto::hash::HashOutput;

/// A spend rule descriptor: the fixed-width record a guarded token type
/// appends to its derivation preimage, `serialize<Descriptor, 34>`.
///
/// ```text
/// mode      1 byte     1, a guard; 2, a contract call (reserved)
/// version   1 byte     1
/// payload   32 bytes   mode 1, the guard's verifying-key hash
/// ```
///
/// Any byte values parse; the ledger refuses to mint, and the spend circuits
/// to spend, any descriptor but [`SpendRuleDescriptor::is_defined`] ones.
#[derive(
    Debug, Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord, Dummy, Serializable, Storable,
)]
#[storable(base)]
#[tag = "spend-rule-descriptor[v1]"]
#[cfg_attr(feature = "proptest", derive(Arbitrary))]
pub struct SpendRuleDescriptor {
    pub mode: u8,
    pub version: u8,
    pub payload: HashOutput,
}
tag_enforcement_test!(SpendRuleDescriptor);

impl SpendRuleDescriptor {
    /// The width of a descriptor in the derivation preimage.
    pub const LEN: usize = 34;
    /// Mode 1: a guard, verified recursively.
    pub const MODE_GUARD: u8 = 1;
    /// Mode 2: a contract call bound to the spend (reserved).
    pub const MODE_CONTRACT_CALL: u8 = 2;
    /// The only version of mode 1 defined.
    pub const VERSION_1: u8 = 1;

    /// The mode 1, version 1 descriptor of the guard whose verifying key
    /// hashes to `vk_hash`.
    pub fn guard(vk_hash: HashOutput) -> Self {
        SpendRuleDescriptor {
            mode: Self::MODE_GUARD,
            version: Self::VERSION_1,
            payload: vk_hash,
        }
    }

    /// Whether the ledger and the spend circuits accept this descriptor:
    /// mode 1 version 1, with a payload the guarded circuit can read as a key
    /// hash, a canonical little-endian field element. The circuit could
    /// never spend a coin under any other payload.
    pub fn is_defined(&self) -> bool {
        self.mode == Self::MODE_GUARD
            && self.version == Self::VERSION_1
            && Fr::from_le_bytes(&self.payload.0).is_some()
    }

    /// The descriptor as appended to the derivation preimage.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = self.mode;
        out[1] = self.version;
        out[2..].copy_from_slice(&self.payload.0);
        out
    }
}

impl rand::distributions::Distribution<SpendRuleDescriptor> for rand::distributions::Standard {
    fn sample<R: rand::Rng + ?Sized>(&self, rng: &mut R) -> SpendRuleDescriptor {
        SpendRuleDescriptor::guard(rng.r#gen())
    }
}

/// The preimage of a shielded token type: what the spend circuits and the
/// public balance check re-derive the type from.
///
/// A spender supplies it on every shielded spend, and a contract call for
/// every shielded type it moves into or out of a public balance. Genesis
/// mints under the all-zero contract address (see
/// [`ContractAddress::GENESIS`]).
#[derive(
    Debug, Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord, Dummy, Serializable, Storable,
)]
#[storable(base)]
#[tag = "shielded-token-type-preimage[v1]"]
#[cfg_attr(feature = "proptest", derive(Arbitrary))]
pub struct ShieldedTokenTypePreimage {
    /// The minting contract.
    pub contract_address: ContractAddress,
    /// The domain separator the minting contract chose.
    pub domain_sep: HashOutput,
    /// The type's spend rule descriptor, if it is guarded.
    pub descriptor: Option<SpendRuleDescriptor>,
}
tag_enforcement_test!(ShieldedTokenTypePreimage);

impl ShieldedTokenTypePreimage {
    /// The token type this preimage derives.
    pub fn token_type(&self) -> ShieldedTokenType {
        self.contract_address
            .custom_shielded_token_type(self.domain_sep, self.descriptor.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::ContractAddress;
    use base_crypto::hash::{persistent_commit, persistent_hash};

    const INNER: [u8; 32] = *b"midnight:derive_token\0\0\0\0\0\0\0\0\0\0\0";

    fn descriptor(mode: u8, version: u8, payload: [u8; 32]) -> SpendRuleDescriptor {
        SpendRuleDescriptor {
            mode,
            version,
            payload: HashOutput(payload),
        }
    }

    #[test]
    fn no_descriptor_preserves_legacy_derivation() {
        let addr = ContractAddress(HashOutput([1u8; 32]));
        let domain_sep = HashOutput([2u8; 32]);
        // The derivation before descriptors, spelled out independently of the
        // implementation in `contract.rs`.
        let legacy = persistent_commit(&(domain_sep, addr.0), HashOutput(INNER));
        assert_eq!(
            legacy,
            persistent_hash(&[&INNER[..], &domain_sep.0, &addr.0.0].concat())
        );
        assert_eq!(addr.custom_shielded_token_type(domain_sep, None).0, legacy);
        assert_eq!(addr.custom_unshielded_token_type(domain_sep).0, legacy);
        let preimage = ShieldedTokenTypePreimage {
            contract_address: addr,
            domain_sep,
            descriptor: None,
        };
        assert_eq!(preimage.token_type().0, legacy);
    }

    #[test]
    fn guarded_derivation_appends_the_serialized_descriptor() {
        let addr = ContractAddress(HashOutput([1u8; 32]));
        let domain_sep = HashOutput([2u8; 32]);
        let guard = SpendRuleDescriptor::guard(HashOutput([3u8; 32]));
        assert_eq!((guard.mode, guard.version), (1, 1));
        // `serialize<Descriptor, 34>`: mode, version, then the payload.
        let mut bytes = vec![1u8, 1u8];
        bytes.extend([3u8; 32]);
        assert_eq!(guard.to_bytes().to_vec(), bytes);
        let expected = persistent_hash(&[&INNER[..], &domain_sep.0, &addr.0.0, &bytes].concat());
        assert_eq!(
            addr.custom_shielded_token_type(domain_sep, Some(&guard)).0,
            expected
        );
        let preimage = ShieldedTokenTypePreimage {
            contract_address: addr,
            domain_sep,
            descriptor: Some(guard),
        };
        assert_eq!(preimage.token_type().0, expected);
    }

    #[test]
    fn descriptors_produce_distinct_token_types() {
        let addr = ContractAddress(HashOutput([1u8; 32]));
        let domain_sep = HashOutput([2u8; 32]);
        let types = [
            None,
            Some(descriptor(1, 1, [3u8; 32])),
            Some(descriptor(1, 1, [4u8; 32])),
            Some(descriptor(1, 2, [3u8; 32])),
            Some(descriptor(2, 1, [3u8; 32])),
        ]
        .iter()
        .map(|d| addr.custom_shielded_token_type(domain_sep, d.as_ref()))
        .collect::<std::collections::HashSet<_>>();
        assert_eq!(types.len(), 5);
    }

    #[test]
    fn only_mode_1_version_1_with_a_canonical_payload_is_defined() {
        assert!(descriptor(1, 1, [0u8; 32]).is_defined());
        assert!(SpendRuleDescriptor::guard(HashOutput([7u8; 32])).is_defined());
        for (mode, version) in [(0u8, 0u8), (0, 1), (1, 0), (1, 2), (2, 1), (3, 1)] {
            assert!(
                !descriptor(mode, version, [0u8; 32]).is_defined(),
                "mode {mode} version {version}"
            );
        }
        // A payload above the field modulus is no key hash.
        assert!(!descriptor(1, 1, [0xff; 32]).is_defined());
    }

    #[test]
    fn preimages_serialize() {
        let preimage = ShieldedTokenTypePreimage {
            contract_address: ContractAddress(HashOutput([1u8; 32])),
            domain_sep: HashOutput([2u8; 32]),
            descriptor: Some(SpendRuleDescriptor::guard(HashOutput([3u8; 32]))),
        };
        let mut bytes = Vec::new();
        serialize::tagged_serialize(&preimage, &mut bytes).unwrap();
        let back: ShieldedTokenTypePreimage =
            serialize::tagged_deserialize(&mut &bytes[..]).unwrap();
        assert_eq!(back, preimage);
    }
}
