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

use crate::coin::{ShieldedTokenType, UnshieldedTokenType};
use crate::custom_spend::SpendRuleDescriptor;
use crate::hash_serde;
use base_crypto::hash::{HashOutput, persistent_commit, persistent_hash};
use base_crypto::repr::{BinaryHashRepr, MemWrite};
use fake::Dummy;
#[cfg(feature = "proptest")]
use proptest_derive::Arbitrary;
use serialize::{self, Deserializable, Serializable, Tagged, tag_enforcement_test};
use storage::Storable;
use storage::arena::ArenaKey;
use storage::db::DB;
use storage::storable::Loader;
use transient_crypto::curve::Fr;
use transient_crypto::repr::{FieldRepr, FromFieldRepr};

#[derive(
    Debug,
    Default,
    Copy,
    Clone,
    Hash,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    FieldRepr,
    FromFieldRepr,
    BinaryHashRepr,
    Serializable,
    Storable,
    Dummy,
)]
#[storable(base)]
#[tag = "contract-address[v2]"]
#[cfg_attr(feature = "proptest", derive(Arbitrary))]
pub struct ContractAddress(pub HashOutput);
serialize::encoding_shape_as!(ContractAddress, [u8; 32]);
tag_enforcement_test!(ContractAddress);

impl rand::distributions::Distribution<ContractAddress> for rand::distributions::Standard {
    fn sample<R: rand::Rng + ?Sized>(&self, rng: &mut R) -> ContractAddress {
        ContractAddress(rng.r#gen())
    }
}

impl ContractAddress {
    /// The address genesis mints shielded types under. No contract can have
    /// it, since an address is the hash of its deploy.
    pub const GENESIS: ContractAddress = ContractAddress(HashOutput([0u8; 32]));

    fn custom_token_type(
        &self,
        domain_sep: HashOutput,
        descriptor: Option<&SpendRuleDescriptor>,
    ) -> HashOutput {
        let inner_domain_sep = HashOutput(*b"midnight:derive_token\0\0\0\0\0\0\0\0\0\0\0");
        match descriptor {
            // NOTE: The no-descriptor preimage must remain byte-identical to
            // the pre-descriptor derivation for existing token types to be
            // preserved.
            None => persistent_commit(&(domain_sep, self.0), inner_domain_sep),
            // The descriptor is appended as its fixed-width bytes, unhashed.
            Some(descriptor) => persistent_hash(
                &[
                    &inner_domain_sep.0[..],
                    &domain_sep.0,
                    &self.0.0,
                    &descriptor.to_bytes(),
                ]
                .concat(),
            ),
        }
    }

    pub fn custom_shielded_token_type(
        &self,
        domain_sep: HashOutput,
        descriptor: Option<&SpendRuleDescriptor>,
    ) -> ShieldedTokenType {
        ShieldedTokenType(self.custom_token_type(domain_sep, descriptor))
    }

    pub fn custom_unshielded_token_type(&self, domain_sep: HashOutput) -> UnshieldedTokenType {
        UnshieldedTokenType(self.custom_token_type(domain_sep, None))
    }
}

#[cfg(feature = "proptest")]
serialize::randomised_serialization_test!(ContractAddress);
hash_serde!(ContractAddress);
