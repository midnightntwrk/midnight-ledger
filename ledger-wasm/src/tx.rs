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

use crate::conversions::*;
use crate::events::Event;
use crate::intent::{Intent, IntentTypes};
use crate::state::LedgerState;
use crate::transcript::{PreTranscript, expected_tx_shape_from_value};
use crate::zswap_state::whitelist_from_value;
use crate::zswap_wasm::{
    LedgerParameters, ZswapInput, ZswapInputTypes, ZswapOffer, ZswapOfferTypes, ZswapOutput,
    ZswapOutputTypes, ZswapTransient, ZswapTransientTypes,
};
use base_crypto::time::Timestamp;
use coin_structure::coin::Nonce;
use hex::ToHex;
use js_sys::{Array, BigInt, Date, Function, JsString, Map, Promise, Uint8Array};
use ledger::construct::{SegmentSpecifier, TransactionShape};
use ledger::structure::{
    BindingKind, PedersenDowngradeable, ProofKind, ProofMarker, ProofPreimageMarker,
    ProofVersioned, Signature, SignatureKind, SignatureVerifyingKey,
};
use onchain_runtime::state::EntryPointBuf;
use onchain_runtime_wasm::context::CostModel;
use onchain_runtime_wasm::conversions::{PreSignature, token_type_to_value};
use onchain_runtime_wasm::from_value_ser;
use onchain_runtime_wasm::state::{ContractOperation, from_maybe_string};
use rand::Rng;
use rand::rngs::OsRng;
use serialize::{Tagged, tagged_deserialize, tagged_serialize};
use std::ops::Deref;
use storage::Storable;
use storage::arena::Sp;
use storage::db::InMemoryDB;
use storage::storage::HashMap;
use transient_crypto::commitment::{Pedersen, PedersenRandomness, PureGeneratorPedersen};
use transient_crypto::curve::Fr;
use transient_crypto::proofs::{
    InnerProofWitness, KeyLocation, ProofPreimage, ProvingKeyMaterial, ProvingProvider, Resolver,
};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use zswap::Offer;

type PreBinding = PedersenRandomness;
type Binding = PureGeneratorPedersen;
type NoBinding = Pedersen;

// S: Signature or SignatureErased
// P: Unproven (ProofPreimage) or Proven (Proof) or ProofErased ( () )
// B: PreBinding (PedersenRandomness) or Binding (PureGeneratorPedersen) or NoBinding (Pedersen)
#[derive(Clone)]
pub enum TransactionTypes {
    UnprovenWithSignaturePreBinding(
        ledger::structure::Transaction<Signature, ProofPreimageMarker, PreBinding, InMemoryDB>,
    ),
    UnprovenWithSignatureBinding(
        ledger::structure::Transaction<Signature, ProofPreimageMarker, Binding, InMemoryDB>,
    ),
    UnprovenWithSignatureErasedPreBinding(
        ledger::structure::Transaction<(), ProofPreimageMarker, PreBinding, InMemoryDB>,
    ),
    UnprovenWithSignatureErasedBinding(
        ledger::structure::Transaction<(), ProofPreimageMarker, Binding, InMemoryDB>,
    ),
    //
    ProvenWithSignaturePreBinding(
        ledger::structure::Transaction<Signature, ProofMarker, PreBinding, InMemoryDB>,
    ),
    ProvenWithSignatureBinding(
        ledger::structure::Transaction<Signature, ProofMarker, Binding, InMemoryDB>,
    ),
    ProvenWithSignatureErasedPreBinding(
        ledger::structure::Transaction<(), ProofMarker, PreBinding, InMemoryDB>,
    ),
    ProvenWithSignatureErasedBinding(
        ledger::structure::Transaction<(), ProofMarker, Binding, InMemoryDB>,
    ),
    //
    ProofErasedWithSignatureNoBinding(
        ledger::structure::Transaction<Signature, (), NoBinding, InMemoryDB>,
    ),
    ProofErasedWithSignatureErasedNoBinding(
        ledger::structure::Transaction<(), (), NoBinding, InMemoryDB>,
    ),
}

#[wasm_bindgen]
pub struct PrePartitionContractCall(ledger::construct::PrePartitionContractCall<InMemoryDB>);

try_ref_for_exported!(PrePartitionContractCall);

#[wasm_bindgen]
impl PrePartitionContractCall {
    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(constructor)]
    pub fn new(
        address: &str,
        entry_point: JsValue,
        op: &ContractOperation,
        pre_transcript: &PreTranscript,
        private_transcript_outputs: Vec<JsValue>,
        input: JsValue,
        output: JsValue,
        communication_commitment_rand: &str,
        key_location: &str,
        inner_proofs: Option<Vec<Uint8Array>>,
    ) -> Result<PrePartitionContractCall, JsError> {
        Ok(PrePartitionContractCall(
            ledger::construct::PrePartitionContractCall {
                address: from_hex_ser(address)?,
                entry_point: EntryPointBuf(from_maybe_string(entry_point)?),
                op: op.clone().into(),
                pre_transcript: pre_transcript.0.clone(),
                private_transcript_outputs: private_transcript_outputs
                    .into_iter()
                    .map(from_value)
                    .collect::<Result<Vec<_>, _>>()?,
                input: from_value(input)?,
                output: from_value(output)?,
                communication_commitment_rand: from_hex_ser(communication_commitment_rand)?,
                key_location: KeyLocation(std::borrow::Cow::Owned(key_location.to_owned())),
                shielded_token_type_preimages: vec![],
                inner_proofs: inner_proofs
                    .unwrap_or_default()
                    .into_iter()
                    .map(|b| InnerProofWitness::Direct(b.to_vec()))
                    .collect(),
            },
        ))
    }

    #[wasm_bindgen(js_name = "toString")]
    pub fn to_string(&self, compact: Option<bool>) -> String {
        if compact.unwrap_or(false) {
            format!("{:?}", self.0)
        } else {
            format!("{:#?}", self.0)
        }
    }
}

#[derive(Clone)]
#[wasm_bindgen]
#[repr(transparent)]
pub struct VerifiedTransaction(pub(crate) ledger::structure::VerifiedTransaction<InMemoryDB>);

#[wasm_bindgen]
impl VerifiedTransaction {
    #[wasm_bindgen(getter = "transaction")]
    pub fn transaction(&self) -> Transaction {
        Transaction(TransactionTypes::ProofErasedWithSignatureErasedNoBinding(
            (*self.0).clone(),
        ))
    }
}

#[derive(Clone)]
#[wasm_bindgen]
#[repr(transparent)]
pub struct Transaction(pub(crate) TransactionTypes);

#[wasm_bindgen]
impl Transaction {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<Transaction, JsError> {
        Err(JsError::new(
            "Transaction cannot be constructed directly through the WASM API.",
        ))
    }

    #[wasm_bindgen(js_name = "fromParts")]
    pub fn from_parts(
        network_id: String,
        guaranteed: JsValue,
        fallible: JsValue,
        intent: JsValue,
    ) -> Result<Transaction, JsError> {
        let guaranteed = if guaranteed.is_null() || guaranteed.is_undefined() {
            None
        } else {
            ZswapOffer::try_ref(&guaranteed)?
        };
        if let Some(ref guaranteed) = guaranteed
            && !matches!(guaranteed.0, ZswapOfferTypes::UnprovenOffer(_))
        {
            return Err(JsError::new("Guaranteed offer must be unproven."));
        }

        let fallible = if fallible.is_null() || fallible.is_undefined() {
            None
        } else {
            ZswapOffer::try_ref(&fallible)?
        };
        if let Some(ref fallible) = fallible
            && !matches!(fallible.0, ZswapOfferTypes::UnprovenOffer(_))
        {
            return Err(JsError::new("Fallible offer must be unproven."));
        }

        let intent = if intent.is_null() || intent.is_undefined() {
            None
        } else {
            Intent::try_ref(&intent)?
        };
        if let Some(ref intent) = intent
            && !matches!(
                intent.0,
                IntentTypes::UnprovenWithSignaturePreBinding(_)
                    | IntentTypes::UnprovenWithSignatureErasedPreBinding(_)
            )
        {
            return Err(JsError::new("Intent offer must be unproven."));
        }

        let mut intents = vec![];
        if let Some(intent) = intent {
            intents.push((1, intent.clone().try_into()?));
        }

        let fallible_items = if let Some(fallible) = fallible {
            let offer: zswap::Offer<ProofPreimage, InMemoryDB> = fallible.clone().try_into()?;
            [(1u16, offer)].into_iter().collect()
        } else {
            HashMap::new()
        };

        Ok(Transaction(
            TransactionTypes::UnprovenWithSignaturePreBinding(ledger::structure::Transaction::new(
                network_id,
                intents.into_iter().collect(),
                guaranteed.map(|f| f.clone().try_into()).transpose()?,
                fallible_items,
            )),
        ))
    }

    #[wasm_bindgen(js_name = "fromPartsRandomized")]
    pub fn from_parts_randomized(
        network_id: String,
        guaranteed: JsValue,
        fallible: JsValue,
        intent: JsValue,
    ) -> Result<Transaction, JsError> {
        let guaranteed = if guaranteed.is_null() || guaranteed.is_undefined() {
            None
        } else {
            ZswapOffer::try_ref(&guaranteed)?
        };
        if let Some(ref guaranteed) = guaranteed
            && !matches!(guaranteed.0, ZswapOfferTypes::UnprovenOffer(_))
        {
            return Err(JsError::new("Guaranteed offer must be unproven."));
        }

        let fallible = if fallible.is_null() || fallible.is_undefined() {
            None
        } else {
            ZswapOffer::try_ref(&fallible)?
        };
        if let Some(ref fallible) = fallible
            && !matches!(fallible.0, ZswapOfferTypes::UnprovenOffer(_))
        {
            return Err(JsError::new("Fallible offer must be unproven."));
        }

        let intent = if intent.is_null() || intent.is_undefined() {
            None
        } else {
            Intent::try_ref(&intent)?
        };
        if let Some(ref intent) = intent
            && !matches!(
                intent.0,
                IntentTypes::UnprovenWithSignaturePreBinding(_)
                    | IntentTypes::UnprovenWithSignatureErasedPreBinding(_)
            )
        {
            return Err(JsError::new("Intent offer must be unproven."));
        }

        let segment_id = OsRng.gen_range(2..u16::MAX);
        let mut intents = vec![];
        if let Some(intent) = intent {
            intents.push((segment_id, intent.clone().try_into()?));
        }

        let fallible_items = if let Some(fallible) = fallible {
            let offer: zswap::Offer<ProofPreimage, InMemoryDB> = fallible.clone().try_into()?;
            [(segment_id, offer)].into_iter().collect()
        } else {
            HashMap::new()
        };

        Ok(Transaction(
            TransactionTypes::UnprovenWithSignaturePreBinding(ledger::structure::Transaction::new(
                network_id,
                intents.into_iter().collect(),
                guaranteed.map(|f| f.clone().try_into()).transpose()?,
                fallible_items,
            )),
        ))
    }

    #[wasm_bindgen(js_name = "fromRewards")]
    pub fn from_rewards(rewards: &ClaimRewardsTransaction) -> Transaction {
        use ClaimRewardsTransactionTypes::*;
        use TransactionTypes::*;
        use ledger::structure::Transaction::ClaimRewards;
        match &rewards.0 {
            SignatureClaimRewards(val) => {
                Transaction(UnprovenWithSignatureBinding(ClaimRewards(val.clone())))
            }
            SignatureErasedClaimRewards(val) => Transaction(UnprovenWithSignatureErasedBinding(
                ClaimRewards(val.clone()),
            )),
        }
    }

    #[wasm_bindgen(js_name = "mockProve")]
    pub fn mock_prove(&self) -> Result<Transaction, JsError> {
        use TransactionTypes::*;
        match &self.0 {
            UnprovenWithSignaturePreBinding(tx) => {
                Ok(Transaction(ProvenWithSignatureBinding(tx.mock_prove()?)))
            }
            UnprovenWithSignatureErasedPreBinding(tx) => Ok(Transaction(
                ProvenWithSignatureErasedBinding(tx.mock_prove()?),
            )),
            ProvenWithSignaturePreBinding(_)
            | ProvenWithSignatureErasedPreBinding(_)
            | ProvenWithSignatureBinding(_)
            | ProvenWithSignatureErasedBinding(_) => {
                Err(JsError::new("cannot prove already proven transaction"))
            }
            ProofErasedWithSignatureNoBinding(_) | ProofErasedWithSignatureErasedNoBinding(_) => {
                Err(JsError::new("cannot prove proof-erased transaction"))
            }
            UnprovenWithSignatureBinding(_) | UnprovenWithSignatureErasedBinding(_) => {
                Err(JsError::new("cannot prove bound transaction"))
            }
        }
    }

    pub async fn prove(
        &self,
        provider: JsValue,
        cost_model: &CostModel,
    ) -> Result<Transaction, JsError> {
        let check = js_sys::Reflect::get(&provider, &"check".into())
            .map_err(|_| JsError::new("failed to get property 'check' on ProvingProvider"))?
            .dyn_into::<Function>()
            .map_err(|_| {
                JsError::new("expected proof provider property 'check' to be a function")
            })?;
        let prove = js_sys::Reflect::get(&provider, &"prove".into())
            .map_err(|_| JsError::new("failed to get property 'prove' on ProvingProvider"))?
            .dyn_into::<Function>()
            .map_err(|_| {
                JsError::new("expected proving provider property 'prove' to be a function")
            })?;
        let lookup_key = js_sys::Reflect::get(&provider, &"lookupKey".into())
            .map_err(|_| JsError::new("failed to get property 'lookupKey' on ProvingProvider"))?
            .dyn_into::<Function>()
            .map_err(|_| {
                JsError::new("expected proving provider property 'lookupKey' to be a function")
            })?;
        #[derive(Clone)]
        struct JsProvingProvider {
            this: JsValue,
            check: Function,
            prove: Function,
            lookup_key: Function,
        }
        impl Resolver for JsProvingProvider {
            async fn resolve_key(
                &self,
                key: KeyLocation,
            ) -> std::io::Result<Option<ProvingKeyMaterial>> {
                let arg_key_location = JsValue::from(JsString::from(key.0.as_ref()));
                let promise = self
                    .lookup_key
                    .call1(&self.this, &arg_key_location)
                    .map_err(|e| {
                        std::io::Error::other(format!(
                            "failed to call 'lookupKey': {}",
                            try_to_string(e)
                        ))
                    })?
                    .dyn_into::<Promise>()
                    .map_err(|_| {
                        std::io::Error::other("result of 'lookupKey' was not a promise")
                    })?;
                let result = JsFuture::from(promise).await.map_err(|e| {
                    std::io::Error::other(format!(
                        "'lookupKey' returned an error: {}",
                        try_to_string(e)
                    ))
                })?;
                if result.is_undefined() || result.is_null() {
                    return Ok(None);
                }
                let getprop = |prop: &str| {
                    Ok::<_, std::io::Error>(
                        js_sys::Reflect::get(&result, &prop.into())
                            .map_err(|_| {
                                std::io::Error::other(format!(
                                    "could not get property '{prop}' on ProvingKeyMaterial"
                                ))
                            })?
                            .dyn_into::<Uint8Array>()
                            .map_err(|_| {
                                std::io::Error::other(format!(
                                    "property '{prop}' on ProvingKeyMaterial is not a Uint8Array"
                                ))
                            })?
                            .to_vec(),
                    )
                };
                Ok(Some(ProvingKeyMaterial {
                    prover_key: getprop("proverKey")?,
                    verifier_key: getprop("verifierKey")?,
                    ir_source: getprop("ir")?,
                }))
            }
        }
        impl ProvingProvider for JsProvingProvider {
            async fn check(
                &self,
                preimage: &transient_crypto::proofs::ProofPreimage,
            ) -> Result<Vec<Option<usize>>, anyhow::Error> {
                let mut ser = Vec::new();
                tagged_serialize(preimage, &mut ser)?;
                let arg_encoded_preimage = JsValue::from(Uint8Array::from(&ser[..]));
                let arg_key_location =
                    JsValue::from(JsString::from(preimage.key_location.0.as_ref()));
                let promise = self
                    .check
                    .call2(&self.this, &arg_encoded_preimage, &arg_key_location)
                    .map_err(|e| anyhow::anyhow!("failed to call 'check': {}", try_to_string(e)))?
                    .dyn_into::<Promise>()
                    .map_err(|_| anyhow::anyhow!("result of 'check' was not a promise"))?;
                let result = JsFuture::from(promise)
                    .await
                    .map_err(|e| {
                        anyhow::anyhow!("'check' returned an error: {}", try_to_string(e))
                    })?
                    .dyn_into::<Array>()
                    .map_err(|_| anyhow::anyhow!("'check' did not return an array"))?;
                let mut res = Vec::new();
                for value in result {
                    if value.is_undefined() || value.is_null() {
                        res.push(None);
                        continue;
                    }
                    let value_bigint = value
                        .dyn_into::<BigInt>()
                        .map_err(|_| anyhow::anyhow!("'check' returned invalid type"))?;
                    let value_usize = u64::try_from(value_bigint)
                        .ok()
                        .and_then(|v| usize::try_from(v).ok())
                        .ok_or_else(|| anyhow::anyhow!("'check' returned bigint out of range"))?;
                    res.push(Some(value_usize))
                }
                Ok(res)
            }
            async fn prove(
                self,
                preimage: &transient_crypto::proofs::ProofPreimage,
                overwrite_binding_input: Option<Fr>,
            ) -> Result<transient_crypto::proofs::Proof, anyhow::Error> {
                let mut ser = Vec::new();
                tagged_serialize(preimage, &mut ser)?;
                let arg_encoded_preimage = JsValue::from(Uint8Array::from(&ser[..]));
                let arg_key_location =
                    JsValue::from(JsString::from(preimage.key_location.0.as_ref()));
                let arg_overwrite_binding_input = match overwrite_binding_input {
                    Some(input) => JsValue::from(fr_to_bigint(input)),
                    None => JsValue::UNDEFINED,
                };
                let promise = self
                    .prove
                    .call3(
                        &self.this,
                        &arg_encoded_preimage,
                        &arg_key_location,
                        &arg_overwrite_binding_input,
                    )
                    .map_err(|e| anyhow::anyhow!("failed to call 'prove': {}", try_to_string(e)))?
                    .dyn_into::<Promise>()
                    .map_err(|_| anyhow::anyhow!("result of 'check' was not a promise"))?;
                let result = JsFuture::from(promise)
                    .await
                    .map_err(|e| {
                        anyhow::anyhow!("'prove' returned an error: {}", try_to_string(e))
                    })?
                    .dyn_into::<Uint8Array>()
                    .map_err(|_| anyhow::anyhow!("'prove' did not return Uint8Array"))?
                    .to_vec();
                Ok(tagged_deserialize(&mut &result[..])
                    .or_else(|_| {
                        // A prover running the v1 pipeline, as zkir-wasm does for a
                        // `verifier-key[v6]` key, still answers with a bare `proof[v5]`.
                        tagged_deserialize::<transient_crypto_2::proofs::Proof>(&mut &result[..])
                            .map(|proof| transient_crypto::proofs::Proof::from_bytes(proof.0))
                    })
                    .or_else(|_| {
                        let ppiv = tagged_deserialize::<ProofVersioned>(&mut &result[..])?;
                        match ppiv {
                            ProofVersioned::V2(proof) => Ok::<_, std::io::Error>(
                                transient_crypto::proofs::Proof::from_bytes(proof.0),
                            ),
                            ProofVersioned::V3(proof) => {
                                Ok(transient_crypto::proofs::Proof::from_bytes(proof.0))
                            }
                            ProofVersioned::V4(proof) => Ok(proof),
                            _ => Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "unknown proof version",
                            )),
                        }
                    })?)
            }
            fn split(&mut self) -> Self {
                self.clone()
            }
            fn resolver(&self) -> &impl Resolver {
                self
            }
        }
        let provider = JsProvingProvider {
            this: provider,
            check,
            prove,
            lookup_key,
        };
        use TransactionTypes::*;
        match &self.0 {
            UnprovenWithSignaturePreBinding(tx) => Ok(Transaction(ProvenWithSignaturePreBinding(
                tx.prove(provider, &cost_model.clone().into()).await?,
            ))),
            UnprovenWithSignatureErasedPreBinding(tx) => {
                Ok(Transaction(ProvenWithSignatureErasedPreBinding(
                    tx.prove(provider, &cost_model.clone().into()).await?,
                )))
            }
            ProvenWithSignaturePreBinding(_)
            | ProvenWithSignatureErasedPreBinding(_)
            | ProvenWithSignatureBinding(_)
            | ProvenWithSignatureErasedBinding(_) => {
                Err(JsError::new("cannot prove already proven transaction"))
            }
            ProofErasedWithSignatureNoBinding(_) | ProofErasedWithSignatureErasedNoBinding(_) => {
                Err(JsError::new("cannot prove proof-erased transaction"))
            }
            UnprovenWithSignatureBinding(_) | UnprovenWithSignatureErasedBinding(_) => {
                Err(JsError::new("cannot prove bound transaction"))
            }
        }
    }

    #[wasm_bindgen(js_name = "eraseProofs")]
    pub fn erase_proofs(&self) -> Transaction {
        use TransactionTypes::*;
        match &self.0 {
            UnprovenWithSignaturePreBinding(val) => {
                Transaction(ProofErasedWithSignatureNoBinding(val.erase_proofs()))
            }
            UnprovenWithSignatureBinding(val) => {
                Transaction(ProofErasedWithSignatureNoBinding(val.erase_proofs()))
            }
            UnprovenWithSignatureErasedPreBinding(val) => {
                Transaction(ProofErasedWithSignatureErasedNoBinding(val.erase_proofs()))
            }
            UnprovenWithSignatureErasedBinding(val) => {
                Transaction(ProofErasedWithSignatureErasedNoBinding(val.erase_proofs()))
            }
            ProvenWithSignaturePreBinding(val) => {
                Transaction(ProofErasedWithSignatureNoBinding(val.erase_proofs()))
            }
            ProvenWithSignatureBinding(val) => {
                Transaction(ProofErasedWithSignatureNoBinding(val.erase_proofs()))
            }
            ProvenWithSignatureErasedPreBinding(val) => {
                Transaction(ProofErasedWithSignatureErasedNoBinding(val.erase_proofs()))
            }
            ProvenWithSignatureErasedBinding(val) => {
                Transaction(ProofErasedWithSignatureErasedNoBinding(val.erase_proofs()))
            }
            ProofErasedWithSignatureNoBinding(val) => {
                Transaction(ProofErasedWithSignatureNoBinding(val.erase_proofs()))
            }
            ProofErasedWithSignatureErasedNoBinding(val) => {
                Transaction(ProofErasedWithSignatureErasedNoBinding(val.erase_proofs()))
            }
        }
    }

    #[wasm_bindgen(js_name = "eraseSignatures")]
    pub fn erase_signatures(&self) -> Result<Transaction, JsError> {
        use TransactionTypes::*;
        Ok(match &self.0 {
            UnprovenWithSignatureErasedBinding(_)
            | UnprovenWithSignatureErasedPreBinding(_)
            | ProvenWithSignatureErasedBinding(_)
            | ProvenWithSignatureErasedPreBinding(_)
            | ProofErasedWithSignatureErasedNoBinding(_) => self.clone(),
            UnprovenWithSignatureBinding(val) => {
                Transaction(UnprovenWithSignatureErasedBinding(val.erase_signatures()))
            }
            ProvenWithSignatureBinding(val) => {
                Transaction(ProvenWithSignatureErasedBinding(val.erase_signatures()))
            }
            UnprovenWithSignaturePreBinding(val) => Transaction(
                UnprovenWithSignatureErasedPreBinding(val.erase_signatures()),
            ),
            ProvenWithSignaturePreBinding(val) => {
                Transaction(ProvenWithSignatureErasedPreBinding(val.erase_signatures()))
            }
            ProofErasedWithSignatureNoBinding(val) => Transaction(
                ProofErasedWithSignatureErasedNoBinding(val.erase_signatures()),
            ),
        })
    }

    pub fn bind(&self) -> Result<Transaction, JsError> {
        use TransactionTypes::*;
        Ok(match &self.0 {
            UnprovenWithSignatureBinding(_)
            | UnprovenWithSignatureErasedBinding(_)
            | ProvenWithSignatureErasedBinding(_)
            | ProofErasedWithSignatureNoBinding(_)
            | ProofErasedWithSignatureErasedNoBinding(_)
            | ProvenWithSignatureBinding(_) => self.clone(),
            UnprovenWithSignaturePreBinding(val) => {
                Transaction(UnprovenWithSignatureBinding(val.seal(OsRng)))
            }
            UnprovenWithSignatureErasedPreBinding(val) => {
                Transaction(UnprovenWithSignatureErasedBinding(val.seal(OsRng)))
            }
            ProvenWithSignaturePreBinding(val) => {
                Transaction(ProvenWithSignatureBinding(val.seal(OsRng)))
            }
            ProvenWithSignatureErasedPreBinding(val) => {
                Transaction(ProvenWithSignatureErasedBinding(val.seal(OsRng)))
            }
        })
    }

    #[wasm_bindgen(js_name = "wellFormed")]
    pub fn well_formed(
        &self,
        ref_state: &LedgerState,
        strictness: &WellFormedStrictness,
        tblock: &Date,
    ) -> Result<VerifiedTransaction, JsError> {
        get_dyn_transaction(self.0.clone()).well_formed(ref_state, strictness, tblock)
    }

    #[wasm_bindgen(js_name = "transactionHash")]
    pub fn transaction_hash(&self) -> Result<String, JsError> {
        use TransactionTypes::*;
        match &self.0 {
            UnprovenWithSignaturePreBinding(_)
            | UnprovenWithSignatureBinding(_)
            | UnprovenWithSignatureErasedPreBinding(_)
            | UnprovenWithSignatureErasedBinding(_)
            | ProofErasedWithSignatureNoBinding(_)
            | ProvenWithSignaturePreBinding(_)
            | ProvenWithSignatureErasedPreBinding(_)
            | ProvenWithSignatureErasedBinding(_)
            | ProofErasedWithSignatureErasedNoBinding(_) => Err(JsError::new(
                "Transaction hash is available for proven, signed and bound transactions only.",
            )),
            ProvenWithSignatureBinding(val) => to_hex_ser(&val.transaction_hash()),
        }
    }

    pub fn identifiers(&self) -> Result<Vec<JsString>, JsError> {
        get_dyn_transaction(self.0.clone()).identifiers()
    }

    pub fn merge(&self, other: &Transaction) -> Result<Transaction, JsError> {
        use TransactionTypes::*;
        Ok(Transaction(match (&self.0, &other.0) {
            (UnprovenWithSignaturePreBinding(val), UnprovenWithSignaturePreBinding(other_val)) => {
                UnprovenWithSignaturePreBinding(val.merge(other_val)?)
            }
            (UnprovenWithSignatureBinding(val), UnprovenWithSignatureBinding(other_val)) => {
                UnprovenWithSignatureBinding(val.merge(other_val)?)
            }
            (
                UnprovenWithSignatureErasedPreBinding(val),
                UnprovenWithSignatureErasedPreBinding(other_val),
            ) => UnprovenWithSignatureErasedPreBinding(val.merge(other_val)?),
            (
                UnprovenWithSignatureErasedBinding(val),
                UnprovenWithSignatureErasedBinding(other_val),
            ) => UnprovenWithSignatureErasedBinding(val.merge(other_val)?),
            (ProvenWithSignaturePreBinding(val), ProvenWithSignaturePreBinding(other_val)) => {
                ProvenWithSignaturePreBinding(val.merge(other_val)?)
            }
            (ProvenWithSignatureBinding(val), ProvenWithSignatureBinding(other_val)) => {
                ProvenWithSignatureBinding(val.merge(other_val)?)
            }
            (
                ProvenWithSignatureErasedPreBinding(val),
                ProvenWithSignatureErasedPreBinding(other_val),
            ) => ProvenWithSignatureErasedPreBinding(val.merge(other_val)?),
            (
                ProvenWithSignatureErasedBinding(val),
                ProvenWithSignatureErasedBinding(other_val),
            ) => ProvenWithSignatureErasedBinding(val.merge(other_val)?),
            (
                ProofErasedWithSignatureNoBinding(val),
                ProofErasedWithSignatureNoBinding(other_val),
            ) => ProofErasedWithSignatureNoBinding(val.merge(other_val)?),
            (
                ProofErasedWithSignatureErasedNoBinding(val),
                ProofErasedWithSignatureErasedNoBinding(other_val),
            ) => ProofErasedWithSignatureErasedNoBinding(val.merge(other_val)?),
            _ => Err(JsError::new(
                "Both transactions need to be of the same type.",
            ))?,
        }))
    }

    pub fn serialize(&self) -> Result<Uint8Array, JsError> {
        get_dyn_transaction(self.0.clone()).serialize()
    }

    pub fn deserialize(
        signature_marker: &str,
        proof_marker: &str,
        binding_marker: &str,
        raw: Uint8Array,
    ) -> Result<Transaction, JsError> {
        let signature_type: Signaturish = text_to_signaturish(signature_marker)?;
        let proof_type: Proofish = text_to_proofish(proof_marker)?;
        let binding_type: Bindingish = text_to_bindingish(binding_marker)?;

        use Bindingish::*;
        use Proofish::*;
        use Signaturish::*;
        use TransactionTypes::*;
        Ok(Transaction(
            match (signature_type, proof_type, binding_type) {
                (Signature, PreProof, PreBinding) => {
                    UnprovenWithSignaturePreBinding(from_value_ser(raw, "Transaction")?)
                }
                (Signature, PreProof, Binding) => {
                    UnprovenWithSignatureBinding(from_value_ser(raw, "Transaction")?)
                }
                (SignatureErased, PreProof, PreBinding) => {
                    UnprovenWithSignatureErasedPreBinding(from_value_ser(raw, "Transaction")?)
                }
                (SignatureErased, PreProof, Binding) => {
                    UnprovenWithSignatureErasedBinding(from_value_ser(raw, "Transaction")?)
                }
                (Signature, Proof, PreBinding) => {
                    ProvenWithSignaturePreBinding(from_value_ser(raw, "Transaction")?)
                }
                (Signature, Proof, Binding) => {
                    ProvenWithSignatureBinding(from_value_ser(raw, "Transaction")?)
                }
                (SignatureErased, Proof, PreBinding) => {
                    ProvenWithSignatureErasedPreBinding(from_value_ser(raw, "Transaction")?)
                }
                (SignatureErased, Proof, Binding) => {
                    ProvenWithSignatureErasedBinding(from_value_ser(raw, "Transaction")?)
                }
                (Signature, NoProof, NoBinding) => {
                    ProofErasedWithSignatureNoBinding(from_value_ser(raw, "Transaction")?)
                }
                (SignatureErased, NoProof, NoBinding) => {
                    ProofErasedWithSignatureErasedNoBinding(from_value_ser(raw, "Transaction")?)
                }
                _ => Err(JsError::new("Unsupported transaction type provided."))?,
            },
        ))
    }

    pub fn imbalances(&self, segment: u16, fees: Option<BigInt>) -> Result<Map, JsError> {
        get_dyn_transaction(self.0.clone()).imbalances(segment, fees)
    }

    pub fn cost(
        &self,
        params: &LedgerParameters,
        enforce_time_to_dismiss: Option<bool>,
    ) -> Result<JsValue, JsError> {
        get_dyn_transaction(self.0.clone()).cost(params, enforce_time_to_dismiss.unwrap_or(false))
    }

    pub fn fees(
        &self,
        params: &LedgerParameters,
        enforce_time_to_dismiss: Option<bool>,
    ) -> Result<BigInt, JsError> {
        get_dyn_transaction(self.0.clone()).fees(params, enforce_time_to_dismiss.unwrap_or(false))
    }

    #[wasm_bindgen(js_name = "feesWithMargin")]
    pub fn fees_with_margin(&self, params: &LedgerParameters, n: usize) -> Result<BigInt, JsError> {
        get_dyn_transaction(self.0.clone()).fees_with_margin(params, n)
    }

    #[wasm_bindgen(js_name = "toString")]
    pub fn to_string(&self, compact: Option<bool>) -> String {
        get_dyn_transaction(self.0.clone()).to_string(compact)
    }

    #[wasm_bindgen(getter)]
    pub fn rewards(&self) -> Option<ClaimRewardsTransaction> {
        get_dyn_transaction(self.0.clone()).rewards()
    }

    #[wasm_bindgen(getter, js_name = "bindingRandomness")]
    pub fn binding_randomness(&self) -> Result<BigInt, JsError> {
        get_dyn_transaction(self.0.clone()).binding_randomness()
    }

    #[wasm_bindgen(getter, js_name = "guaranteedOffer")]
    pub fn guaranteed_offer(&self) -> Option<ZswapOffer> {
        get_dyn_transaction(self.0.clone()).guaranteed_offer()
    }

    #[wasm_bindgen(setter, js_name = "guaranteedOffer")]
    pub fn set_guaranteed_offer(&mut self, offer: JsValue) -> Result<(), JsError> {
        use TransactionTypes::*;
        use ledger::structure::Transaction::Standard;

        let offer = if offer.is_null() || offer.is_undefined() {
            None
        } else {
            ZswapOffer::try_ref(&offer)?
        };

        match &mut self.0 {
            UnprovenWithSignatureBinding(_)
            | UnprovenWithSignatureErasedBinding(_)
            | ProvenWithSignatureBinding(_)
            | ProvenWithSignatureErasedBinding(_) => {
                Err(JsError::new("Transaction is already bound."))?
            }
            UnprovenWithSignaturePreBinding(val) => match val {
                Standard(tx) => {
                    tx.guaranteed_coins = offer
                        .map(|o| o.clone().try_into())
                        .transpose()?
                        .map(Sp::new);
                    tx.recompute_binding_randomness();
                }
                _ => Err(JsError::new("Not a standard transaction."))?,
            },
            UnprovenWithSignatureErasedPreBinding(val) => match val {
                Standard(tx) => {
                    tx.guaranteed_coins = offer
                        .map(|o| o.clone().try_into())
                        .transpose()?
                        .map(Sp::new);
                    tx.recompute_binding_randomness();
                }
                _ => Err(JsError::new("Not a standard transaction."))?,
            },
            ProvenWithSignaturePreBinding(val) => match val {
                Standard(tx) => {
                    tx.guaranteed_coins = offer
                        .map(|o| o.clone().try_into())
                        .transpose()?
                        .map(Sp::new);
                }
                _ => Err(JsError::new("Not a standard transaction."))?,
            },
            ProvenWithSignatureErasedPreBinding(val) => match val {
                Standard(tx) => {
                    tx.guaranteed_coins = offer
                        .map(|o| o.clone().try_into())
                        .transpose()?
                        .map(Sp::new);
                }
                _ => Err(JsError::new("Not a standard transaction."))?,
            },
            ProofErasedWithSignatureNoBinding(val) => match val {
                Standard(tx) => {
                    tx.guaranteed_coins = offer
                        .map(|o| o.clone().try_into())
                        .transpose()?
                        .map(Sp::new);
                }
                _ => Err(JsError::new("Not a standard transaction."))?,
            },
            ProofErasedWithSignatureErasedNoBinding(val) => match val {
                Standard(tx) => {
                    tx.guaranteed_coins = offer
                        .map(|o| o.clone().try_into())
                        .transpose()?
                        .map(Sp::new);
                }
                _ => Err(JsError::new("Not a standard transaction."))?,
            },
        }
        Ok(())
    }

    #[wasm_bindgen(js_name = "addZswapOffer")]
    pub fn add_zswap_offer(
        &mut self,
        segment: JsValue,
        raw_offer: JsValue,
    ) -> Result<Transaction, JsError> {
        let mut tx = self.clone();
        let segment: SegmentSpecifier = from_value(segment)?;
        let zswap_offer = if raw_offer.is_null() || raw_offer.is_undefined() {
            None
        } else {
            ZswapOffer::try_ref(&raw_offer)?
        };

        if matches!(
            segment,
            SegmentSpecifier::GuaranteedOnly | SegmentSpecifier::Specific(0)
        ) {
            tx.set_guaranteed_offer(raw_offer)?;
            return Ok(tx);
        }

        let current_fallible_offers = get_dyn_transaction(self.0.clone()).fallible_offer();
        if current_fallible_offers.is_none() && zswap_offer.is_none() {
            return Ok(tx);
        }
        let segment = match segment {
            SegmentSpecifier::First => 1,
            SegmentSpecifier::Random => OsRng.gen_range(2..u16::MAX),
            SegmentSpecifier::GuaranteedOnly | SegmentSpecifier::Specific(0) => unreachable!(),
            SegmentSpecifier::Specific(seg) => seg,
        };

        let offers = current_fallible_offers.unwrap_or_default();

        if zswap_offer.is_some() {
            offers.set(&JsValue::from(segment), &raw_offer);
        } else if offers.has(&JsValue::from(segment)) {
            offers.delete(&JsValue::from(segment));
        }

        tx.set_fallible_offer(Some(offers))?;
        Ok(tx)
    }

    #[wasm_bindgen(getter, js_name = "fallibleOffer")]
    pub fn fallible_offer(&self) -> Option<Map> {
        get_dyn_transaction(self.0.clone()).fallible_offer()
    }

    #[wasm_bindgen(setter, js_name = "fallibleOffer")]
    pub fn set_fallible_offer(&mut self, offers_map: Option<Map>) -> Result<(), JsError> {
        use TransactionTypes::*;
        use ledger::structure::Transaction::Standard;

        let mut offers: Vec<(u16, ZswapOffer)> = vec![];
        if let Some(offers_map) = offers_map {
            for key in offers_map.keys() {
                let key = key.unwrap();
                let value = offers_map.get(&key);
                let zswap_offer = ZswapOffer::try_ref(&value)?
                    .ok_or(JsError::new("Unable to decode ZswapOffer."))?;
                offers.push((from_value(key)?, zswap_offer.clone()));
            }
        }

        match &mut self.0 {
            UnprovenWithSignatureBinding(_)
            | UnprovenWithSignatureErasedBinding(_)
            | ProvenWithSignatureBinding(_)
            | ProvenWithSignatureErasedBinding(_) => {
                Err(JsError::new("Transaction is already bound."))?
            }
            UnprovenWithSignaturePreBinding(Standard(tx)) => {
                tx.fallible_coins = zswap_offers_to_fallible_coins::<ProofPreimageMarker>(offers)?;
                tx.recompute_binding_randomness();
            }
            UnprovenWithSignatureErasedPreBinding(Standard(tx)) => {
                tx.fallible_coins = zswap_offers_to_fallible_coins::<ProofPreimageMarker>(offers)?;
                tx.recompute_binding_randomness();
            }
            ProvenWithSignaturePreBinding(Standard(tx)) => {
                tx.fallible_coins = zswap_offers_to_fallible_coins::<ProofMarker>(offers)?;
            }
            ProvenWithSignatureErasedPreBinding(Standard(tx)) => {
                tx.fallible_coins = zswap_offers_to_fallible_coins::<ProofMarker>(offers)?;
            }
            ProofErasedWithSignatureNoBinding(Standard(tx)) => {
                tx.fallible_coins = zswap_offers_to_fallible_coins::<()>(offers)?;
            }
            ProofErasedWithSignatureErasedNoBinding(Standard(tx)) => {
                tx.fallible_coins = zswap_offers_to_fallible_coins::<()>(offers)?;
            }
            _ => Err(JsError::new("Not a standard transaction."))?,
        };
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(js_name = "addCalls")]
    pub fn add_calls(
        &self,
        segment: JsValue,
        calls: Array,
        params: &LedgerParameters,
        ttl: &Date,
        zswap_inputs: Option<Array>,
        zswap_outputs: Option<Array>,
        zswap_transient: Option<Array>,
        expected_tx_shape: JsValue,
    ) -> Result<Transaction, JsError> {
        use TransactionTypes::*;
        use ledger::structure::Transaction::Standard;

        let segment: SegmentSpecifier = from_value(segment)?;
        let ttl = Timestamp::from_secs(js_date_to_seconds(ttl));
        fn array_mapper<T: TryRef, U>(
            inp: Array,
            conv: fn(T::Anchor) -> Result<U, JsError>,
        ) -> Result<Vec<U>, JsError> {
            inp.iter()
                .map(|x| T::try_ref(&x)?.map(conv).transpose())
                .collect::<Result<Option<_>, _>>()?
                .ok_or_else(|| JsError::new(&format!("expected {}", std::any::type_name::<T>())))
        }
        let calls = array_mapper::<PrePartitionContractCall, _>(calls, |x| Ok(x.0.clone()))?;
        let expected_tx_shape = expected_tx_shape_from_value(&expected_tx_shape)?;
        let zswap_inputs = zswap_inputs
            .map(|i| {
                array_mapper::<ZswapInput, _>(i, |x| match &x.0 {
                    ZswapInputTypes::UnprovenInput(i) => Ok(i.clone()),
                    _ => Err(JsError::new("expected unproven Zswap inputs")),
                })
            })
            .transpose()?
            .unwrap_or_default();
        let zswap_outputs = zswap_outputs
            .map(|o| {
                array_mapper::<ZswapOutput, _>(o, |x| match &x.0 {
                    ZswapOutputTypes::UnprovenOutput(o) => Ok(o.clone()),
                    _ => Err(JsError::new("expected unproven Zswap outputs")),
                })
            })
            .transpose()?
            .unwrap_or_default();
        let zswap_transient = zswap_transient
            .map(|t| {
                array_mapper::<ZswapTransient, _>(t, |x| match &x.0 {
                    ZswapTransientTypes::UnprovenTransient(t) => Ok(t.deref().clone()),
                    _ => Err(JsError::new("expected unproven Zswap transients")),
                })
            })
            .transpose()?
            .unwrap_or_default();
        match &self.0 {
            UnprovenWithSignaturePreBinding(Standard(tx)) => {
                let tx = add_calls_with_optional_tx_shape(
                    tx,
                    segment,
                    &calls,
                    params,
                    ttl,
                    &zswap_inputs,
                    &zswap_outputs,
                    &zswap_transient,
                    expected_tx_shape.as_ref(),
                )?;
                Ok(Transaction(UnprovenWithSignaturePreBinding(Standard(tx))))
            }
            UnprovenWithSignatureErasedPreBinding(Standard(tx)) => {
                let tx = add_calls_with_optional_tx_shape(
                    tx,
                    segment,
                    &calls,
                    params,
                    ttl,
                    &zswap_inputs,
                    &zswap_outputs,
                    &zswap_transient,
                    expected_tx_shape.as_ref(),
                )?;
                Ok(Transaction(UnprovenWithSignatureErasedPreBinding(
                    Standard(tx),
                )))
            }
            UnprovenWithSignatureBinding(_)
            | UnprovenWithSignatureErasedBinding(_)
            | ProvenWithSignatureBinding(_)
            | ProvenWithSignatureErasedBinding(_) => {
                Err(JsError::new("Cannot add calls to bound transaction."))?
            }
            ProvenWithSignaturePreBinding(_) | ProvenWithSignatureErasedPreBinding(_) => {
                Err(JsError::new("Cannot add calls to proven transaction."))?
            }
            ProofErasedWithSignatureNoBinding(_) | ProofErasedWithSignatureErasedNoBinding(_) => {
                Err(JsError::new(
                    "Cannot add calls to proof-erased transaction.",
                ))?
            }
            _ => Err(JsError::new("Not a standard transaction."))?,
        }
    }

    #[wasm_bindgen(js_name = "addIntent")]
    pub fn add_intent(
        &mut self,
        segment: JsValue,
        raw_intent: JsValue,
    ) -> Result<Transaction, JsError> {
        let mut tx = self.clone();
        let segment: SegmentSpecifier = from_value(segment)?;
        let intent = if raw_intent.is_null() || raw_intent.is_undefined() {
            None
        } else {
            Intent::try_ref(&raw_intent)?
        };

        let current_intents = get_dyn_transaction(self.0.clone()).intents();
        if current_intents.is_none() && intent.is_none() {
            return Ok(tx);
        }
        let segment = match segment {
            SegmentSpecifier::First => 1,
            SegmentSpecifier::Random => OsRng.gen_range(2..u16::MAX),
            SegmentSpecifier::GuaranteedOnly => {
                // verify there are no fallible transcripts, fallible offers, or contract deployments present
                if let Some(ref intent) = intent
                    && (intent.has_contract_deployments()
                        || intent.has_fallible_transcripts()
                        || intent.has_fallible_offers())
                {
                    return Err(JsError::new(
                        "cannot use guaranteed segment with fallible transactions, offers, or contract deployments",
                    ));
                }
                OsRng.gen_range(2..u16::MAX)
            }
            SegmentSpecifier::Specific(0) => {
                return Err(JsError::new("illegal manual specification of segment 0"));
            }
            SegmentSpecifier::Specific(seg) => seg,
        };

        let intents = current_intents.unwrap_or_default();

        if intent.is_some() {
            intents.set(&JsValue::from(segment), &raw_intent);
        } else if intents.has(&JsValue::from(segment)) {
            intents.delete(&JsValue::from(segment));
        }

        tx.set_intents(Some(intents))?;
        Ok(tx)
    }

    #[wasm_bindgen(getter, js_name = "intents")]
    pub fn intents(&self) -> Option<Map> {
        get_dyn_transaction(self.0.clone()).intents()
    }

    #[wasm_bindgen(setter, js_name = "intents")]
    pub fn set_intents(&mut self, intents_map: Option<Map>) -> Result<(), JsError> {
        use TransactionTypes::*;
        use ledger::structure::Transaction::Standard;

        let intents = intents_map
            .map(value_map_to_intent_vec)
            .transpose()?
            .unwrap_or_default();

        match &mut self.0 {
            UnprovenWithSignatureBinding(_)
            | UnprovenWithSignatureErasedBinding(_)
            | ProvenWithSignatureBinding(_)
            | ProvenWithSignatureErasedBinding(_) => {
                Err(JsError::new("Transaction is already bound."))?
            }
            UnprovenWithSignaturePreBinding(Standard(tx)) => {
                let mut tx_intents = vec![];
                for (segment_id, intent) in intents {
                    tx_intents.push((segment_id, intent.try_into()?));
                }
                tx.intents = tx_intents.into_iter().collect();
                tx.recompute_binding_randomness();
            }
            UnprovenWithSignatureErasedPreBinding(Standard(tx)) => {
                let mut tx_intents = vec![];
                for (segment_id, intent) in intents {
                    tx_intents.push((segment_id, intent.try_into()?));
                }
                tx.intents = tx_intents.into_iter().collect();
                tx.recompute_binding_randomness();
            }
            ProvenWithSignaturePreBinding(Standard(tx)) => {
                let mut tx_intents = vec![];
                for (segment_id, intent) in intents {
                    tx_intents.push((segment_id, intent.try_into()?));
                }
                tx.intents = tx_intents.into_iter().collect();
            }
            ProvenWithSignatureErasedPreBinding(Standard(tx)) => {
                let mut tx_intents = vec![];
                for (segment_id, intent) in intents {
                    tx_intents.push((segment_id, intent.try_into()?));
                }
                tx.intents = tx_intents.into_iter().collect();
            }
            ProofErasedWithSignatureNoBinding(Standard(tx)) => {
                let mut tx_intents = vec![];
                for (segment_id, intent) in intents {
                    tx_intents.push((segment_id, intent.try_into()?));
                }
                tx.intents = tx_intents.into_iter().collect();
            }
            ProofErasedWithSignatureErasedNoBinding(Standard(tx)) => {
                let mut tx_intents = vec![];
                for (segment_id, intent) in intents {
                    tx_intents.push((segment_id, intent.try_into()?));
                }
                tx.intents = tx_intents.into_iter().collect();
            }
            _ => Err(JsError::new("Not a standard transaction."))?,
        }

        Ok(())
    }
}

/// `add_calls`, or `add_calls_with_tx_shape` when given a shape.
#[allow(clippy::too_many_arguments)]
fn add_calls_with_optional_tx_shape<S: SignatureKind<InMemoryDB>>(
    tx: &ledger::structure::StandardTransaction<S, ProofPreimageMarker, PreBinding, InMemoryDB>,
    segment: SegmentSpecifier,
    calls: &[ledger::construct::PrePartitionContractCall<InMemoryDB>],
    params: &ledger::structure::LedgerParameters,
    ttl: Timestamp,
    zswap_inputs: &[zswap::Input<ProofPreimage, InMemoryDB>],
    zswap_outputs: &[zswap::Output<ProofPreimage, InMemoryDB>],
    zswap_transients: &[zswap::Transient<ProofPreimage, InMemoryDB>],
    expected_tx_shape: Option<&TransactionShape>,
) -> Result<
    ledger::structure::StandardTransaction<S, ProofPreimageMarker, PreBinding, InMemoryDB>,
    JsError,
> {
    Ok(match expected_tx_shape {
        Some(expected_tx_shape) => tx.add_calls_with_tx_shape::<ProofPreimage>(
            &mut OsRng,
            segment,
            calls,
            params,
            ttl,
            zswap_inputs,
            zswap_outputs,
            zswap_transients,
            expected_tx_shape,
        )?,
        None => tx.add_calls::<ProofPreimage>(
            &mut OsRng,
            segment,
            calls,
            params,
            ttl,
            zswap_inputs,
            zswap_outputs,
            zswap_transients,
        )?,
    })
}

trait ClaimRewardable {
    fn to_wasm(&self) -> ClaimRewardsTransaction;
}

impl ClaimRewardable for ledger::structure::ClaimRewardsTransaction<Signature, InMemoryDB> {
    fn to_wasm(&self) -> ClaimRewardsTransaction {
        ClaimRewardsTransaction(ClaimRewardsTransactionTypes::SignatureClaimRewards(
            self.clone(),
        ))
    }
}

impl ClaimRewardable for ledger::structure::ClaimRewardsTransaction<(), InMemoryDB> {
    fn to_wasm(&self) -> ClaimRewardsTransaction {
        ClaimRewardsTransaction(ClaimRewardsTransactionTypes::SignatureErasedClaimRewards(
            self.clone(),
        ))
    }
}

pub(crate) trait Transactionable {
    fn imbalances(&self, segment: u16, fees: Option<BigInt>) -> Result<Map, JsError>;
    fn cost(
        &self,
        params: &LedgerParameters,
        enforce_time_to_dismiss: bool,
    ) -> Result<JsValue, JsError>;
    fn fees(
        &self,
        params: &LedgerParameters,
        enforce_time_to_dismiss: bool,
    ) -> Result<BigInt, JsError>;
    fn fees_with_margin(&self, params: &LedgerParameters, n: usize) -> Result<BigInt, JsError>;
    fn to_string(&self, compact: Option<bool>) -> String;
    fn rewards(&self) -> Option<ClaimRewardsTransaction>;
    fn binding_randomness(&self) -> Result<BigInt, JsError>;
    fn guaranteed_offer(&self) -> Option<ZswapOffer>;
    fn fallible_offer(&self) -> Option<Map>;
    fn intents(&self) -> Option<Map>;
    fn serialize(&self) -> Result<Uint8Array, JsError>;
    fn identifiers(&self) -> Result<Vec<JsString>, JsError>;
    fn well_formed(
        &self,
        ref_state: &LedgerState,
        strictness: &WellFormedStrictness,
        tblock: &Date,
    ) -> Result<VerifiedTransaction, JsError>;
    fn as_erased(&self) -> ledger::structure::Transaction<(), (), NoBinding, InMemoryDB>;
}

impl<
    S: SignatureKind<InMemoryDB>,
    P: ProofKind<InMemoryDB> + std::fmt::Debug + Storable<InMemoryDB>,
    B: BindingKind<S, P, InMemoryDB>
        + Storable<InMemoryDB>
        + serialize::Serializable
        + std::fmt::Debug
        + PedersenDowngradeable<InMemoryDB>
        + Tagged,
> Transactionable for ledger::structure::Transaction<S, P, B, InMemoryDB>
where
    Self: Tagged,
    ledger::structure::ClaimRewardsTransaction<S, InMemoryDB>: ClaimRewardable,
    ZswapOffer: From<Offer<<P as ProofKind<InMemoryDB>>::LatestProof, InMemoryDB>>,
    Intent: From<ledger::structure::Intent<S, P, B, InMemoryDB>>,
{
    fn imbalances(&self, segment: u16, fees: Option<BigInt>) -> Result<Map, JsError> {
        let fees = fees
            .map(u128::try_from)
            .transpose()
            .map_err(|_| JsError::new("fees out of range"))?;

        let res = Map::new();

        let segments = self.segments();
        if !segments.contains(&segment) {
            Err(JsError::new("segment doesn't exist: {segment:?}"))?
        }

        let imbalances = self
            .balance(fees)
            .map_err(|err| JsError::new(&err.to_string()))?;

        for ((token, imbalanced_segment), imbalance) in imbalances {
            if imbalanced_segment == segment {
                res.set(&token_type_to_value(&token)?, &to_value(&imbalance)?);
            }
        }

        Ok(res)
    }

    fn cost(
        &self,
        params: &LedgerParameters,
        enforce_time_to_dismiss: bool,
    ) -> Result<JsValue, JsError> {
        Ok(to_value(&self.cost(params, enforce_time_to_dismiss)?)?)
    }

    fn fees(
        &self,
        params: &LedgerParameters,
        enforce_time_to_dismiss: bool,
    ) -> Result<BigInt, JsError> {
        Ok(BigInt::from(ledger::structure::Transaction::fees(
            self,
            params,
            enforce_time_to_dismiss,
        )?))
    }

    fn fees_with_margin(&self, params: &LedgerParameters, n: usize) -> Result<BigInt, JsError> {
        Ok(BigInt::from(
            ledger::structure::Transaction::fees_with_margin(self, params, n)?,
        ))
    }

    fn to_string(&self, compact: Option<bool>) -> String {
        if compact.unwrap_or(false) {
            format!("{:?}", self)
        } else {
            format!("{:#?}", self)
        }
    }

    fn rewards(&self) -> Option<ClaimRewardsTransaction> {
        match &self {
            ledger::structure::Transaction::ClaimRewards(tx) => Some(tx.clone().to_wasm()),
            ledger::structure::Transaction::Standard(_) => None,
        }
    }

    fn binding_randomness(&self) -> Result<BigInt, JsError> {
        let binding_randomness: Option<PedersenRandomness> = match &self {
            ledger::structure::Transaction::Standard(stx) => Some(stx.binding_randomness),
            ledger::structure::Transaction::ClaimRewards(_) => None,
        };
        match binding_randomness {
            Some(binding_randomness) => {
                let bytes = binding_randomness.as_le_bytes();
                let result_as_hex = format!("0x{}", bytes.encode_hex::<String>());
                BigInt::new(&result_as_hex.into())
                    .map_err(|err| JsError::new(&String::from(err.to_string())))
            }
            None => Err(JsError::new(
                "Unable to get the binding randomness from non-standard transaction.",
            )),
        }
    }

    fn guaranteed_offer(&self) -> Option<ZswapOffer> {
        match &self {
            ledger::structure::Transaction::Standard(stx) => stx
                .guaranteed_coins
                .clone()
                .map(|sp| ZswapOffer::from(sp.deref().clone())),
            _ => None,
        }
    }

    fn fallible_offer(&self) -> Option<Map> {
        use ledger::structure::Transaction::Standard;

        match &self {
            Standard(tx) => fallible_coins_to_value_map::<P>(tx.fallible_coins.clone()),
            _ => None,
        }
    }

    fn intents(&self) -> Option<Map> {
        use ledger::structure::Transaction::Standard;
        let map = match &self {
            Standard(tx) => intents_to_value_map(tx.intents.clone()),
            _ => Map::new(),
        };

        if map.size() == 0 { None } else { Some(map) }
    }

    fn serialize(&self) -> Result<Uint8Array, JsError> {
        let mut res = Vec::new();
        tagged_serialize(&self, &mut res)?;
        Ok(Uint8Array::from(&res[..]))
    }

    fn identifiers(&self) -> Result<Vec<JsString>, JsError> {
        self.identifiers()
            .map(|id| to_hex_ser(&id).map(JsString::from))
            .collect::<Result<Vec<_>, _>>()
    }

    fn well_formed(
        &self,
        ref_state: &LedgerState,
        strictness: &WellFormedStrictness,
        tblock: &Date,
    ) -> Result<VerifiedTransaction, JsError> {
        let tblock = Timestamp::from_secs(js_date_to_seconds(tblock));
        Ok(VerifiedTransaction(self.well_formed(
            &ref_state.0,
            strictness.0,
            tblock,
        )?))
    }
    fn as_erased(&self) -> ledger::structure::Transaction<(), (), NoBinding, InMemoryDB> {
        self.erase_proofs().erase_signatures()
    }
}

pub(crate) fn get_dyn_transaction(tx: TransactionTypes) -> Box<dyn Transactionable> {
    match tx {
        TransactionTypes::UnprovenWithSignaturePreBinding(val) => Box::new(val),
        TransactionTypes::UnprovenWithSignatureBinding(val) => Box::new(val),
        TransactionTypes::UnprovenWithSignatureErasedPreBinding(val) => Box::new(val),
        TransactionTypes::UnprovenWithSignatureErasedBinding(val) => Box::new(val),
        TransactionTypes::ProvenWithSignaturePreBinding(val) => Box::new(val),
        TransactionTypes::ProvenWithSignatureBinding(val) => Box::new(val),
        TransactionTypes::ProvenWithSignatureErasedPreBinding(val) => Box::new(val),
        TransactionTypes::ProvenWithSignatureErasedBinding(val) => Box::new(val),
        TransactionTypes::ProofErasedWithSignatureNoBinding(val) => Box::new(val),
        TransactionTypes::ProofErasedWithSignatureErasedNoBinding(val) => Box::new(val),
    }
}

#[wasm_bindgen]
#[derive(Default)]
pub struct WellFormedStrictness(pub(crate) ledger::verify::WellFormedStrictness);

#[wasm_bindgen]
impl WellFormedStrictness {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    #[wasm_bindgen(getter = enforceBalancing)]
    pub fn enforce_balancing(&self) -> bool {
        self.0.enforce_balancing
    }

    #[wasm_bindgen(getter = verifyNativeProofs)]
    pub fn verify_native_proofs(&self) -> bool {
        self.0.verify_native_proofs
    }

    #[wasm_bindgen(getter = verifyContractProofs)]
    pub fn verify_contract_proofs(&self) -> bool {
        self.0.verify_contract_proofs
    }

    #[wasm_bindgen(getter = enforceLimits)]
    pub fn enforce_limits(&self) -> bool {
        self.0.enforce_limits
    }

    #[wasm_bindgen(getter = verifySignatures)]
    pub fn verify_signatures(&self) -> bool {
        self.0.verify_signatures
    }

    #[wasm_bindgen(setter = enforceBalancing)]
    pub fn set_enforce_balancing(&mut self, value: bool) {
        self.0.enforce_balancing = value;
    }

    #[wasm_bindgen(setter = verifyNativeProofs)]
    pub fn set_verify_native_proofs(&mut self, value: bool) {
        self.0.verify_native_proofs = value;
    }

    #[wasm_bindgen(setter = verifyContractProofs)]
    pub fn set_verify_contract_proofs(&mut self, value: bool) {
        self.0.verify_contract_proofs = value;
    }

    #[wasm_bindgen(setter = enforceLimits)]
    pub fn set_enforce_limits(&mut self, value: bool) {
        self.0.enforce_limits = value;
    }

    #[wasm_bindgen(setter = verifySignatures)]
    pub fn set_verify_signatures(&mut self, value: bool) {
        self.0.verify_signatures = value;
    }
}

#[derive(Clone)]
pub enum ClaimRewardsTransactionTypes {
    SignatureClaimRewards(ledger::structure::ClaimRewardsTransaction<Signature, InMemoryDB>),
    SignatureErasedClaimRewards(ledger::structure::ClaimRewardsTransaction<(), InMemoryDB>),
}

#[wasm_bindgen]
#[derive(Clone)]
pub struct ClaimRewardsTransaction(pub(crate) ClaimRewardsTransactionTypes);

impl From<ledger::structure::ClaimRewardsTransaction<Signature, InMemoryDB>>
    for ClaimRewardsTransaction
{
    fn from(
        inner: ledger::structure::ClaimRewardsTransaction<Signature, InMemoryDB>,
    ) -> ClaimRewardsTransaction {
        ClaimRewardsTransaction(ClaimRewardsTransactionTypes::SignatureClaimRewards(inner))
    }
}

impl From<ledger::structure::ClaimRewardsTransaction<(), InMemoryDB>> for ClaimRewardsTransaction {
    fn from(
        inner: ledger::structure::ClaimRewardsTransaction<(), InMemoryDB>,
    ) -> ClaimRewardsTransaction {
        ClaimRewardsTransaction(ClaimRewardsTransactionTypes::SignatureErasedClaimRewards(
            inner,
        ))
    }
}

#[wasm_bindgen]
impl ClaimRewardsTransaction {
    #[wasm_bindgen(constructor)]
    pub fn construct(
        signature_marker: &str,
        network_id: String,
        value: BigInt,
        owner: JsValue,
        nonce: &str,
        signature: JsValue,
        kind: JsValue,
    ) -> Result<ClaimRewardsTransaction, JsError> {
        let owner = match from_value::<PreSignature>(owner)? {
            PreSignature::Schnorr(raw) => {
                ledger::structure::SignatureVerifyingKey::Schnorr(from_hex_ser(&raw)?)
            }
            PreSignature::ECDSA(raw) => {
                ledger::structure::SignatureVerifyingKey::ECDSA(from_hex_ser(&raw)?)
            }
        };
        let value = u128::try_from(value).map_err(|_| JsError::new("value is out of range"))?;
        let nonce = Nonce(from_hex_ser(nonce)?);
        let kind = if kind.is_null() || kind.is_undefined() {
            ledger::structure::ClaimKind::Reward
        } else {
            text_to_claim_kind(&String::from(JsString::from(kind)))?
        };

        use ClaimRewardsTransactionTypes::*;
        use Signaturish::*;
        let signature_type: Signaturish = text_to_signaturish(signature_marker)?;

        Ok(ClaimRewardsTransaction(match signature_type {
            Signature => {
                let signature = crate::crypto::SignatureEnabled::try_ref(&signature)?.ok_or(
                    JsError::new("Unable to decode Signature as SignatureEnabled."),
                )?;
                SignatureClaimRewards(ledger::structure::ClaimRewardsTransaction {
                    network_id,
                    value,
                    owner,
                    nonce,
                    signature: signature.deref().0.clone(),
                    kind,
                })
            }
            SignatureErased => {
                let _ = crate::crypto::SignatureErased::try_ref(&signature)?.ok_or(
                    JsError::new("Unable to decode Signature as SignatureErased."),
                )?;
                SignatureErasedClaimRewards(ledger::structure::ClaimRewardsTransaction {
                    network_id,
                    value,
                    owner,
                    nonce,
                    signature: (),
                    kind,
                })
            }
        }))
    }

    pub fn new(
        network_id: String,
        value: BigInt,
        owner: JsValue,
        nonce: &str,
        kind: &str,
    ) -> Result<ClaimRewardsTransaction, JsError> {
        let owner = match from_value::<PreSignature>(owner)? {
            PreSignature::Schnorr(raw) => {
                ledger::structure::SignatureVerifyingKey::Schnorr(from_hex_ser(&raw)?)
            }
            PreSignature::ECDSA(raw) => {
                ledger::structure::SignatureVerifyingKey::ECDSA(from_hex_ser(&raw)?)
            }
        };
        let value = u128::try_from(value).map_err(|_| JsError::new("value is out of range"))?;
        let nonce = Nonce(from_hex_ser(nonce)?);
        let kind = text_to_claim_kind(kind)?;
        use ClaimRewardsTransactionTypes::*;
        Ok(ClaimRewardsTransaction(SignatureErasedClaimRewards(
            ledger::structure::ClaimRewardsTransaction {
                network_id,
                value,
                owner,
                nonce,
                signature: (),
                kind,
            },
        )))
    }

    #[wasm_bindgen(js_name = "addSignature")]
    pub fn add_signature(&self, signature: JsValue) -> Result<ClaimRewardsTransaction, JsError> {
        let signature = match from_value::<PreSignature>(signature)? {
            PreSignature::Schnorr(raw) => Signature::Schnorr(from_hex_ser(&raw)?),
            PreSignature::ECDSA(raw) => Signature::ECDSA(from_hex_ser(&raw)?),
        };
        use ClaimRewardsTransactionTypes::*;
        Ok(ClaimRewardsTransaction(SignatureClaimRewards(
            match &self.0 {
                SignatureClaimRewards(val) => val.add_signature(signature),
                SignatureErasedClaimRewards(val) => val.add_signature(signature),
            },
        )))
    }

    pub fn serialize(&self) -> Result<Uint8Array, JsError> {
        use ClaimRewardsTransactionTypes::*;
        let mut res = vec![];
        match &self.0 {
            SignatureClaimRewards(val) => tagged_serialize(&val, &mut res)?,
            SignatureErasedClaimRewards(val) => tagged_serialize(&val, &mut res)?,
        };
        Ok(Uint8Array::from(&res[..]))
    }

    pub fn deserialize(
        signature_marker: &str,
        raw: Uint8Array,
    ) -> Result<ClaimRewardsTransaction, JsError> {
        use ClaimRewardsTransactionTypes::*;
        use Signaturish::*;
        let signature_type: Signaturish = text_to_signaturish(signature_marker)?;
        Ok(match signature_type {
            Signature => ClaimRewardsTransaction(SignatureClaimRewards(from_value_ser(
                raw,
                "ClaimRewardsTransaction",
            )?)),
            SignatureErased => ClaimRewardsTransaction(SignatureErasedClaimRewards(
                from_value_ser(raw, "ClaimRewardsTransaction")?,
            )),
        })
    }

    #[wasm_bindgen(js_name = "eraseSignatures")]
    pub fn erase_signatures(&self) -> Result<ClaimRewardsTransaction, JsError> {
        use ClaimRewardsTransactionTypes::*;
        Ok(match &self.0 {
            SignatureClaimRewards(val) => {
                ClaimRewardsTransaction(SignatureErasedClaimRewards(val.erase_signatures()))
            }
            SignatureErasedClaimRewards(val) => {
                ClaimRewardsTransaction(SignatureErasedClaimRewards(val.erase_signatures()))
            }
        })
    }

    #[wasm_bindgen(js_name = "toString")]
    pub fn to_string(&self, compact: Option<bool>) -> String {
        use ClaimRewardsTransactionTypes::*;
        match &self.0 {
            SignatureClaimRewards(val) => {
                if compact.unwrap_or(false) {
                    format!("{:?}", val)
                } else {
                    format!("{:#?}", val)
                }
            }
            SignatureErasedClaimRewards(val) => {
                if compact.unwrap_or(false) {
                    format!("{:?}", val)
                } else {
                    format!("{:#?}", val)
                }
            }
        }
    }

    #[wasm_bindgen(getter, js_name = "dataToSign")]
    pub fn data_to_sign(&self) -> Uint8Array {
        use ClaimRewardsTransactionTypes::*;
        match &self.0 {
            SignatureClaimRewards(val) => val.erase_signatures().data_to_sign().as_slice().into(),
            SignatureErasedClaimRewards(val) => val.data_to_sign().as_slice().into(),
        }
    }

    #[wasm_bindgen(getter)]
    pub fn value(&self) -> BigInt {
        use ClaimRewardsTransactionTypes::*;
        match &self.0 {
            SignatureClaimRewards(val) => BigInt::from(val.value),
            SignatureErasedClaimRewards(val) => BigInt::from(val.value),
        }
    }

    #[wasm_bindgen(getter)]
    pub fn owner(&self) -> Result<JsValue, JsError> {
        use ClaimRewardsTransactionTypes::*;
        let owner = match &self.0 {
            SignatureClaimRewards(val) => &val.owner,
            SignatureErasedClaimRewards(val) => &val.owner,
        };
        Ok(to_value(&match owner {
            SignatureVerifyingKey::Schnorr(vk) => PreSignature::Schnorr(to_hex_ser(vk)?),
            SignatureVerifyingKey::ECDSA(vk) => PreSignature::ECDSA(to_hex_ser(vk)?),
        })?)
    }

    #[wasm_bindgen(getter)]
    pub fn nonce(&self) -> Result<String, JsError> {
        use ClaimRewardsTransactionTypes::*;
        match &self.0 {
            SignatureClaimRewards(val) => to_hex_ser(&val.nonce.0),
            SignatureErasedClaimRewards(val) => to_hex_ser(&val.nonce.0),
        }
    }

    #[wasm_bindgen(getter)]
    pub fn kind(&self) -> String {
        use ClaimRewardsTransactionTypes::*;
        match &self.0 {
            SignatureClaimRewards(val) => claim_kind_to_text(&val.kind),
            SignatureErasedClaimRewards(val) => claim_kind_to_text(&val.kind),
        }
    }

    #[wasm_bindgen(getter)]
    pub fn signature(&self) -> Result<JsValue, JsError> {
        use crate::crypto::{SignatureEnabled, SignatureErased};
        use ClaimRewardsTransactionTypes::*;
        Ok(match &self.0 {
            SignatureClaimRewards(val) => JsValue::from(SignatureEnabled(val.signature.clone())),
            SignatureErasedClaimRewards(_) => JsValue::from(SignatureErased()),
        })
    }
}

#[wasm_bindgen]
pub struct SystemTransaction(pub(crate) ledger::structure::SystemTransaction);

impl AsRef<ledger::structure::SystemTransaction> for SystemTransaction {
    fn as_ref(&self) -> &ledger::structure::SystemTransaction {
        &self.0
    }
}

impl From<ledger::structure::SystemTransaction> for SystemTransaction {
    fn from(inner: ledger::structure::SystemTransaction) -> Self {
        SystemTransaction(inner)
    }
}

#[wasm_bindgen]
impl SystemTransaction {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<SystemTransaction, JsError> {
        Err(JsError::new(
            "SystemTransaction cannot be constructed directly through the WASM API.",
        ))
    }

    pub fn serialize(&self) -> Result<Uint8Array, JsError> {
        let mut res = Vec::new();
        tagged_serialize(&self.0, &mut res)?;
        Ok(Uint8Array::from(&res[..]))
    }

    pub fn deserialize(raw: Uint8Array) -> Result<SystemTransaction, JsError> {
        Ok(SystemTransaction(from_value_ser(raw, "SystemTransaction")?))
    }

    #[wasm_bindgen(js_name = "toString")]
    pub fn to_string(&self, compact: Option<bool>) -> String {
        if compact.unwrap_or(false) {
            format!("{:?}", self.0)
        } else {
            format!("{:#?}", self.0)
        }
    }
}

#[wasm_bindgen]
pub struct TransactionContext(pub(crate) ledger::semantics::TransactionContext<InMemoryDB>);

#[wasm_bindgen]
impl TransactionContext {
    #[wasm_bindgen(constructor)]
    pub fn new(
        ref_state: &LedgerState,
        block_context: JsValue,
        whitelist: JsValue,
    ) -> Result<TransactionContext, JsError> {
        let block_context = from_value(block_context)?;
        let whitelist = whitelist_from_value(whitelist)?;
        Ok(TransactionContext(ledger::semantics::TransactionContext {
            ref_state: ref_state.0.clone(),
            block_context,
            whitelist,
        }))
    }

    #[wasm_bindgen(js_name = "toString")]
    pub fn to_string(&self, compact: Option<bool>) -> String {
        if compact.unwrap_or(false) {
            format!("{:?}", self.0)
        } else {
            format!("{:#?}", self.0)
        }
    }
}

#[wasm_bindgen]
pub struct TransactionResult(pub(crate) ledger::semantics::TransactionResult<InMemoryDB>);

#[wasm_bindgen]
impl TransactionResult {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<TransactionResult, JsError> {
        Err(JsError::new(
            "TransactionResult cannot be constructed directly through the WASM API.",
        ))
    }

    #[wasm_bindgen(getter = type)]
    pub fn type_(&self) -> String {
        use ledger::semantics::TransactionResult::*;
        match &self.0 {
            Success(..) => "success",
            PartialSuccess(..) => "partialSuccess",
            Failure(..) => "failure",
        }
        .to_owned()
    }

    #[wasm_bindgen(getter = error)]
    pub fn error(&self) -> Option<String> {
        use ledger::semantics::TransactionResult::*;
        match &self.0 {
            Success(..) => None,
            PartialSuccess(e, ..) => e
                .values()
                .find_map(|item| item.as_ref().err())
                .map(|e| format!("{e}")),
            Failure(e) => Some(format!("{e}")),
        }
    }

    #[wasm_bindgen(getter)]
    pub fn events(&self) -> Vec<Event> {
        self.0
            .events()
            .iter()
            .map(|event| Event::from(event.clone()))
            .collect()
    }

    #[wasm_bindgen(js_name = "toString")]
    pub fn to_string(&self, compact: Option<bool>) -> String {
        if compact.unwrap_or(false) {
            format!("{:?}", self.0)
        } else {
            format!("{:#?}", self.0)
        }
    }

    #[wasm_bindgen(getter, js_name = "successfulSegments")]
    pub fn successful_segments(&self) -> Option<Map> {
        use ledger::semantics::TransactionResult::*;
        match &self.0 {
            Success(..) => None,
            PartialSuccess(e, ..) => {
                let res = Map::new();
                for (k, v) in e {
                    res.set(&JsValue::from(*k), &JsValue::from(v.is_err()));
                }
                Some(res)
            }
            Failure(_) => None,
        }
    }
}
