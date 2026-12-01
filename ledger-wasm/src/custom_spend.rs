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

//! The JS forms of a shielded spend's type preimage and guard proof (the
//! custom spend logic MIP).

use crate::conversions::from_hex_ser;
use base_crypto::hash::HashOutput;
use coin_structure::contract::ContractAddress;
use coin_structure::custom_spend::{ShieldedTokenTypePreimage, SpendRuleDescriptor};
use hex::{FromHex, ToHex};
use serde::Deserialize;
use serde_wasm_bindgen::from_value;
use wasm_bindgen::prelude::*;
use zswap::{GUARD_RESERVED_LEN, GuardProof, GuardedSpend};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreShieldedTokenTypePreimage {
    #[serde(with = "serde_bytes")]
    domain_sep: Vec<u8>,
    contract: String,
    descriptor: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreGuardedSpend {
    #[serde(with = "serde_bytes")]
    verifier_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    proof: Vec<u8>,
    nullifier: String,
}

fn descriptor_from_hex(descriptor_hex: &str) -> Result<SpendRuleDescriptor, JsError> {
    let bytes: Vec<u8> = FromHex::from_hex(descriptor_hex)
        .map_err(|_| JsError::new("Expected a hex-encoded spend rule descriptor"))?;
    serialize::tagged_deserialize(&mut &bytes[..])
        .map_err(|e| JsError::new(&format!("Invalid spend rule descriptor: {e}")))
}

/// Reads a `ShieldedTokenTypePreimage`: `{ domainSep, contract, descriptor? }`.
pub fn value_to_shielded_token_type_preimage(
    value: JsValue,
) -> Result<ShieldedTokenTypePreimage, JsError> {
    let pre: PreShieldedTokenTypePreimage = from_value(value)?;
    let domain_sep = <[u8; 32]>::try_from(pre.domain_sep)
        .map_err(|_| JsError::new("Expected a 32-byte domain separator"))?;
    Ok(ShieldedTokenTypePreimage {
        contract_address: from_hex_ser(&pre.contract)?,
        domain_sep: HashOutput(domain_sep),
        descriptor: pre
            .descriptor
            .as_deref()
            .map(descriptor_from_hex)
            .transpose()?,
    })
}

/// Reads an optional `GuardedSpend`: `{ verifierKey, proof, nullifier }`,
/// the guard's proof and the nullifier it proves. Its reserved arguments are
/// zero.
pub fn value_to_guarded_spend(value: Option<JsValue>) -> Result<Option<GuardedSpend>, JsError> {
    let Some(value) = value.filter(|v| !v.is_undefined() && !v.is_null()) else {
        return Ok(None);
    };
    let pre: PreGuardedSpend = from_value(value)?;
    Ok(Some(GuardedSpend {
        proof: GuardProof {
            verifier_key: pre.verifier_key,
            proof: pre.proof,
        },
        nullifier: from_hex_ser(&pre.nullifier)?,
        reserved: vec![Default::default(); GUARD_RESERVED_LEN],
    }))
}

/// The payload a mode 1 descriptor holds to name a guard: the `vk_id` of its
/// verifying key (tagged serialisation), hex-encoded.
#[wasm_bindgen(js_name = "guardVerifierKeyHash")]
pub fn guard_verifier_key_hash(verifier_key: &[u8]) -> Result<String, JsError> {
    let vk: transient_crypto::proofs::VerifierKey =
        serialize::tagged_deserialize(&mut &verifier_key[..])?;
    let payload = zswap::spend_ir::guard_payload(&vk)
        .map_err(|e| JsError::new(&format!("Not a guard verifying key: {e}")))?;
    Ok(payload.0.encode_hex())
}

/// The hex-encoded tagged mode 1, version 1 descriptor of the guard whose
/// verifying key hashes to `vkHash`, as `rawTokenType` takes it.
#[wasm_bindgen(js_name = "guardDescriptor")]
pub fn guard_descriptor(vk_hash: &str) -> Result<String, JsError> {
    let hash = <[u8; 32]>::from_hex(vk_hash)
        .map_err(|_| JsError::new("Expected a hex-encoded 32-byte key hash"))?;
    let mut bytes = Vec::new();
    serialize::tagged_serialize(&SpendRuleDescriptor::guard(HashOutput(hash)), &mut bytes)?;
    Ok(bytes.encode_hex())
}

/// The all-zero contract address genesis mints shielded types under.
#[wasm_bindgen(js_name = "genesisContractAddress")]
pub fn genesis_contract_address() -> Result<String, JsError> {
    crate::conversions::to_hex_ser(&ContractAddress::GENESIS)
}
