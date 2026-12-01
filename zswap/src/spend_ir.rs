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

//! The zswap spend circuits of the custom spend logic MIP, in ZKIR v4.
//!
//! Every `Input` carries a proof from one of two spend circuits:
//!
//! - the *plain circuit*, today's spend (`spend.v4.zkir`), which also
//!   re-derives the coin's type from its preimage with no descriptor; and
//! - the *guarded shell circuit*, for a coin whose type has a mode 1,
//!   version 1 descriptor. It keeps only the checks that protect other token
//!   types: it re-derives the type with the descriptor, binds the guard's
//!   key to the descriptor's payload, commits to the coin's value under that
//!   type, and publishes the guard's nullifier in the type's namespace. The
//!   guard it verifies does everything else a spend needs: the coin's
//!   membership, its commitment, its ownership and its nullifier. It exposes
//!   the guard's accumulator, randomised.
//!
//! Both circuits have today's spend's statement.
//!
//! A guard is a ZKIR inner circuit of size `2^GUARD_K`. Its public inputs are
//! its binding input, which is zero, then the [`GUARD_ARGS_LEN`] arguments
//! [`guard_args`](crate::guard_args) computes. A descriptor's payload is the
//! guard's `vk_id`, little-endian. [`crate::guards`] holds two example
//! guards.

use crate::construct::{GUARD_ARGS_LEN, GUARD_RESERVED_LEN};
use crate::structure::{GUARDED_SPEND_KEY_LOCATION, GuardProof, PLAIN_SPEND_KEY_LOCATION};
use base_crypto::hash::HashOutput;
use coin_structure::custom_spend::SpendRuleDescriptor;
use rand::{CryptoRng, Rng};
use serde_json::{Value, json};
use std::sync::OnceLock;
use transient_crypto::curve::Fr;
use transient_crypto::proofs::{
    KeyLocation, PARAMS_VERIFIER, ParamsProverProvider, Proof, ProofPreimage, ProverKey,
    ProvingError, ProvingKeyMaterial, VerifierKey, Zkir,
};
use transient_crypto::repr::FieldRepr;
use zkir_v4::IrSource;

/// The log2 size of every guard: version 1 fixes it.
pub const GUARD_K: u8 = 14;

/// The number of public inputs of a guard: its binding input, then its
/// arguments.
pub const GUARD_PIS: usize = 1 + GUARD_ARGS_LEN;

/// The inner domain separator of shielded token type derivation.
const DERIVE_TOKEN_DOMAIN_SEP: &[u8; 32] = b"midnight:derive_token\0\0\0\0\0\0\0\0\0\0\0";
/// The domain separator of a guarded spend's published nullifier.
const GUARDED_NULLIFIER_DOMAIN_SEP: &[u8; 21] = b"midnight:zswap-gn[v1]";

const SPEND_V4: &str = include_str!("../spend.v4.zkir");
const PLAIN_SPEND_VK_RAW: &[u8] = include_bytes!("../static/plain-spend.v4.verifier");
const GUARDED_SPEND_VK_RAW: &[u8] = include_bytes!("../static/guarded-spend.v4.verifier");

/// The guard's arguments, as both the shell and the guards name them.
pub(crate) fn guard_arg_names() -> Vec<String> {
    let mut names: Vec<String> = [
        "%color_hi",
        "%color_lo",
        "%value",
        "%root",
        "%gn_hi",
        "%gn_lo",
        "%sk_is_left",
        "%contract_hi",
        "%contract_lo",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    names.extend((0..GUARD_RESERVED_LEN).map(|i| format!("%reserved_{i}")));
    debug_assert_eq!(names.len(), GUARD_ARGS_LEN);
    names
}

/// `2^n`.
pub(crate) fn two_pow(n: u32) -> Fr {
    (0..n).fold(Fr::from(1u64), |acc, _| acc + acc)
}

/// An immediate operand: the little-endian hex of `x`.
pub(crate) fn imm(x: Fr) -> String {
    let mut repr = x.as_le_bytes();
    while repr.len() > 1 && repr.last() == Some(&0) {
        repr.pop();
    }
    format!("0x{}", hex::encode(&repr))
}

/// The two operands of a 32-byte value, as `FieldRepr` splits it.
fn imm32(bytes: &[u8; 32]) -> [String; 2] {
    let mut fields = Vec::new();
    HashOutput(*bytes).field_repr(&mut fields);
    [imm(fields[0]), imm(fields[1])]
}

fn bytes_alignment(lengths: &[u32]) -> Value {
    Value::Array(
        lengths
            .iter()
            .map(|n| json!({"tag": "atom", "value": {"tag": "bytes", "length": n}}))
            .collect(),
    )
}

/// The instructions a circuit section adds, and its new inputs.
#[derive(Default)]
pub(crate) struct Section {
    pub(crate) inputs: Vec<String>,
    pub(crate) instructions: Vec<Value>,
}

impl Section {
    pub(crate) fn input(&mut self, name: &str) {
        self.inputs.push(name.into());
    }

    pub(crate) fn op(&mut self, op: Value) {
        self.instructions.push(op);
    }

    pub(crate) fn bits(&mut self, val: &str, bits: u32) {
        self.op(json!({"op": "constrain_bits", "val": val, "bits": bits}));
    }

    /// A 32-byte value input pair, range checked.
    pub(crate) fn input32(&mut self, name: &str) {
        let (hi, lo) = (format!("{name}_hi"), format!("{name}_lo"));
        self.input(&hi);
        self.input(&lo);
        self.bits(&hi, 8);
        self.bits(&lo, 248);
    }

    pub(crate) fn mul(&mut self, a: &str, b: &str, output: &str) {
        self.op(json!({"op": "mul", "a": a, "b": b, "output": output}));
    }

    pub(crate) fn add(&mut self, a: &str, b: &str, output: &str) {
        self.op(json!({"op": "add", "a": a, "b": b, "output": output}));
    }

    pub(crate) fn eq(&mut self, a: &str, b: &str) {
        self.op(json!({"op": "constrain_eq", "a": a, "b": b}));
    }

    /// `SHA256` over byte atoms of `lengths`, split into `{output}_hi` and
    /// `{output}_lo`.
    pub(crate) fn persistent_hash(&mut self, lengths: &[u32], inputs: &[String], output: &str) {
        self.op(json!({
            "op": "persistent_hash",
            "alignment": bytes_alignment(lengths),
            "inputs": inputs,
            "output": output,
        }));
        self.op(json!({
            "op": "bytes_into_natives",
            "bytes": output,
            "outputs": [format!("{output}_lo"), format!("{output}_hi")],
        }));
    }

    /// A field element as the 32 bytes of its little-endian encoding, split
    /// into `{output}_hi` and `{output}_lo`.
    pub(crate) fn field_bytes(&mut self, input: &str, output: &str) {
        self.op(json!({"op": "to_bytes", "input": input, "output": output}));
        self.op(json!({
            "op": "bytes_into_natives",
            "bytes": output,
            "outputs": [format!("{output}_lo"), format!("{output}_hi")],
        }));
    }

    pub(crate) fn impact(&mut self, inputs: Vec<String>) {
        self.op(json!({"op": "impact", "guard": "0x01", "inputs": inputs}));
    }

    /// The circuit with these inputs and instructions: an inner circuit of
    /// size `2^k` if `inner_k` is given.
    pub(crate) fn into_ir(self, inner_k: Option<u8>) -> IrSource {
        let inputs: Vec<Value> = self
            .inputs
            .iter()
            .map(|name| json!({"name": name, "type": "Scalar<BLS12-381>"}))
            .collect();
        let mut ir = json!({
            "version": {"major": 4, "minor": 0},
            "inputs": inputs,
            "outputs": [],
            "do_communications_commitment": false,
            "instructions": self.instructions,
        });
        if let Some(k) = inner_k {
            ir["inner"] = json!({"k": k});
        }
        IrSource::load(serde_json::to_vec(&ir).expect("JSON").as_slice())
            .expect("the circuit parses")
    }
}

/// Today's spend, as JSON.
fn spend_v4() -> Value {
    serde_json::from_str(SPEND_V4).expect("spend.v4.zkir is JSON")
}

/// Whether an instruction of today's spend proves the coin's membership,
/// its ownership or its nullifier, rather than writing its transcript or
/// committing to its value. The guarded shell drops exactly these, and a
/// guard may take them up.
fn proves_ownership(op: &Value) -> bool {
    let field = |k: &str| op.get(k).and_then(Value::as_str).unwrap_or("");
    match op["op"].as_str().unwrap_or("") {
        "constrain_bits" => matches!(
            field("val"),
            "%sk_left_hi" | "%sk_left_lo" | "%leaf_hi" | "%leaf_lo" | "%nonce_hi" | "%nonce_lo"
        ),
        "constrain_to_boolean" => field("val").starts_with("%goes_left_"),
        "constrain_eq" => field("a").starts_with("%commitment_"),
        "persistent_hash" | "bytes_into_natives" => true,
        "cond_select" | "transient_hash" => {
            let out = field("output");
            out.starts_with("%mt_") || out.starts_with("%owner_") || out.starts_with("%secret_")
        }
        _ => false,
    }
}

/// Today's spend's proof of the coin's membership under `%mt_31`, its
/// commitment as `%leaf_{hi,lo}`, its ownership and its nullifier as
/// `%nullifier_{hi,lo}`, with the contract's address as
/// `%contract_{hi,lo}`. Its inputs are `%sk_is_left`, `%sk_left_{hi,lo}`,
/// the path, `%nonce_{hi,lo}`, `%color_{hi,lo}` and `%value`.
pub(crate) fn ownership_ops() -> Vec<Value> {
    let rename = |s: &str| match s {
        "%sk_right_hi" => "%contract_hi".to_string(),
        "%sk_right_lo" => "%contract_lo".to_string(),
        other => other.to_string(),
    };
    spend_v4()["instructions"]
        .as_array()
        .expect("instructions")
        .iter()
        .filter(|op| proves_ownership(op))
        .map(|op| rename_operands(op, &rename))
        .collect()
}

/// Today's spend's proof of the coin's membership only: the path's
/// constraints and hashes, ending in `%mt_31`.
pub(crate) fn membership_ops() -> Vec<Value> {
    ownership_ops()
        .into_iter()
        .filter(|op| {
            let field = |k: &str| op.get(k).and_then(Value::as_str).unwrap_or("");
            field("val").starts_with("%goes_left_")
                || matches!(
                    field("val"),
                    "%leaf_hi" | "%leaf_lo" | "%nonce_hi" | "%nonce_lo"
                )
                || field("output").starts_with("%mt_")
        })
        .collect()
}

/// The path's inputs, as `MerklePath::field_repr` orders them.
pub(crate) fn path_input_names() -> Vec<String> {
    let mut names = vec!["%leaf_hi".to_string(), "%leaf_lo".to_string()];
    for i in 0..crate::ZSWAP_TREE_HEIGHT as usize {
        names.push(format!("%sibling_{i}"));
        names.push(format!("%goes_left_{i}"));
    }
    names
}

/// `op` with every string operand renamed by `f`.
fn rename_operands(op: &Value, f: &impl Fn(&str) -> String) -> Value {
    match op {
        Value::String(s) => Value::String(f(s)),
        Value::Array(a) => Value::Array(a.iter().map(|v| rename_operands(v, f)).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, v)| {
                    let v = if k == "op" {
                        v.clone()
                    } else {
                        rename_operands(v, f)
                    };
                    (k.clone(), v)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The type's preimage inputs, `%ds` and `%ca`, which both circuits take.
fn type_preimage_inputs(s: &mut Section) {
    s.input32("%ds");
    s.input32("%ca");
}

/// The derivation of `%color_{hi,lo}` from the type's preimage, with the
/// descriptor's byte atoms appended: each its length, and its inputs.
fn derive_type(s: &mut Section, descriptor: &[(u32, &[String])]) {
    let [in_hi, in_lo] = imm32(DERIVE_TOKEN_DOMAIN_SEP);
    let mut lengths = vec![32, 32, 32];
    let mut inputs = vec![
        in_hi,
        in_lo,
        "%ds_hi".into(),
        "%ds_lo".into(),
        "%ca_hi".into(),
        "%ca_lo".into(),
    ];
    for (len, atom) in descriptor {
        lengths.push(*len);
        inputs.extend(atom.iter().cloned());
    }
    s.persistent_hash(&lengths, &inputs, "%type");
    for half in ["hi", "lo"] {
        s.eq(&format!("%type_{half}"), &format!("%color_{half}"));
    }
}

/// The plain circuit's section: the coin's type has no descriptor.
fn plain_section() -> Section {
    let mut s = Section::default();
    type_preimage_inputs(&mut s);
    derive_type(&mut s, &[]);
    s
}

/// The guard's `vk_id` the payload `%payload_{hi,lo}` encodes, as
/// `%payload_vk_id`. The payload must be its canonical encoding, below the
/// field modulus, as the ledger requires of a defined descriptor: otherwise
/// two payloads, `v` and `v + r`, would name one guard under two types.
fn payload_vk_id(s: &mut Section) {
    s.mul("%payload_hi", &imm(two_pow(248)), "%payload_hi_shifted");
    s.add("%payload_hi_shifted", "%payload_lo", "%payload_vk_id");
    s.field_bytes("%payload_vk_id", "%payload_canonical");
    for half in ["hi", "lo"] {
        s.eq(
            &format!("%payload_{half}"),
            &format!("%payload_canonical_{half}"),
        );
    }
}

/// The guarded shell's own section: its inputs after the sender's, the
/// type's descriptor, the published nullifier and the guard's verification.
fn shell_section() -> Section {
    let mut s = Section::default();
    s.input("%root");
    s.input32("%gn");
    type_preimage_inputs(&mut s);
    s.input32("%payload");
    s.input("%factor");
    for i in 0..GUARD_RESERVED_LEN {
        s.input(&format!("%reserved_{i}"));
    }
    derive_type(
        &mut s,
        &[
            (1, &[imm(Fr::from(SpendRuleDescriptor::MODE_GUARD as u64))]),
            (1, &[imm(Fr::from(SpendRuleDescriptor::VERSION_1 as u64))]),
            (32, &["%payload_hi".into(), "%payload_lo".into()]),
        ],
    );
    payload_vk_id(&mut s);

    // The guard's nullifier, in the type's namespace.
    s.persistent_hash(
        &[21, 32, 32],
        &[
            format!("0x{}", hex::encode(GUARDED_NULLIFIER_DOMAIN_SEP)),
            "%color_hi".into(),
            "%color_lo".into(),
            "%gn_hi".into(),
            "%gn_lo".into(),
        ],
        "%nullifier",
    );

    // The guard, verified under a private key bound to the payload, on the
    // spend's arguments; a user's coin names no contract.
    s.mul("%sk_is_right", "%sk_right_hi", "%contract_hi");
    s.mul("%sk_is_right", "%sk_right_lo", "%contract_lo");
    let mut instance = vec![imm(Fr::from(0u64))];
    instance.extend(guard_arg_names());
    s.op(json!({"op": "inner_proof", "guard": "0x01", "output": "%guard_proof"}));
    s.op(json!({"op": "assign_unbound_vk", "guard": "0x01", "k": GUARD_K, "nb_public_inputs": GUARD_PIS, "output": "%guard_vk"}));
    s.op(json!({"op": "bind_vk", "guard": "0x01", "vk": "%guard_vk", "hash": "%payload_vk_id", "output": "%guard_key"}));
    s.op(json!({"op": "prepare_verification", "guard": "0x01", "vk": "%guard_key", "instance": instance, "proof": "%guard_proof", "output": "%guard_acc"}));
    s.op(json!({"op": "randomize_accumulator", "input": "%guard_acc", "factor": "%factor", "output": "%spend_acc"}));
    s.op(json!({"op": "verify_accumulator", "input": "%spend_acc"}));
    s
}

/// The guarded shell circuit: today's spend without the instructions that
/// prove the coin's membership, ownership and nullifier, the root it checks
/// being an input, with [`shell_section`] after the sender's inputs and
/// before the nullifier's insertion.
fn shell_ir() -> IrSource {
    let mut ir = spend_v4();
    let section = shell_section();
    let mut inputs = vec![
        json!({"name": "%sk_is_left", "type": "Scalar<BLS12-381>"}),
        json!({"name": "%sk_right_hi", "type": "Scalar<BLS12-381>"}),
        json!({"name": "%sk_right_lo", "type": "Scalar<BLS12-381>"}),
    ];
    inputs.extend(
        section
            .inputs
            .iter()
            .map(|name| json!({"name": name, "type": "Scalar<BLS12-381>"})),
    );
    for name in ["%color_hi", "%color_lo", "%value", "%rc"] {
        inputs.push(json!({"name": name, "type": "Scalar<BLS12-381>"}));
    }
    ir["inputs"] = Value::Array(inputs);

    let root = |s: &str| {
        if s == "%mt_31" {
            "%root".to_string()
        } else {
            s.to_string()
        }
    };
    let mut instructions = Vec::new();
    let mut spliced = false;
    for op in ir["instructions"].as_array().expect("instructions") {
        if proves_ownership(op) {
            continue;
        }
        let is_not = op["op"] == "not";
        instructions.push(rename_operands(op, &root));
        // The section uses `%sk_is_right`, and defines the nullifier the
        // spend inserts next.
        if is_not {
            instructions.extend(section.instructions.iter().cloned());
            spliced = true;
        }
    }
    assert!(spliced, "today's spend computes %sk_is_right");
    ir["instructions"] = Value::Array(instructions);
    IrSource::load(serde_json::to_vec(&ir).expect("JSON").as_slice())
        .expect("the guarded shell circuit parses")
}

/// Today's spend, with `section` spliced in: its inputs before the coin, and
/// its instructions before the segment read, after the contract address
/// write.
fn spliced(section: Section) -> IrSource {
    let mut ir = spend_v4();
    let inputs = ir["inputs"].as_array_mut().expect("inputs");
    let at = inputs
        .iter()
        .position(|i| i["name"] == "%nonce_hi")
        .expect("the coin follows the path");
    for (k, name) in section.inputs.iter().enumerate() {
        inputs.insert(at + k, json!({"name": name, "type": "Scalar<BLS12-381>"}));
    }
    let instructions = ir["instructions"].as_array_mut().expect("instructions");
    let segment_idx = instructions
        .iter()
        .position(|i| i["op"] == "impact" && i["inputs"] == json!(["0x50", "0x01", "0x01", "0x05"]))
        .expect("the spend reads the segment");
    // The segment read starts with the `dup` before its `idx`.
    let at = segment_idx - 1;
    for (k, op) in section.instructions.into_iter().enumerate() {
        instructions.insert(at + k, op);
    }
    IrSource::load(serde_json::to_vec(&ir).expect("JSON").as_slice())
        .expect("the spliced spend circuit parses")
}

/// Keys a guard, and proves it on `args` with the extra `witnesses` its
/// inputs take after them. Fails if the guard does not accept them.
pub async fn prove_guard(
    rng: impl Rng + CryptoRng,
    params: &impl ParamsProverProvider,
    guard: &IrSource,
    args: &[Fr],
    witnesses: &[Fr],
) -> anyhow::Result<(GuardProof, VerifierKey)> {
    let (pk, vk) = guard.keygen(params).await?;
    let inputs = args.iter().chain(witnesses).copied().collect();
    let (proof, _, _) = guard
        .prove(rng, params, pk, &guard_preimage(args, inputs, vec![]))
        .await?;
    Ok((
        GuardProof {
            verifier_key: vk.original_bytes(),
            proof: proof.bytes,
        },
        vk,
    ))
}

/// The proof preimage of a guard on `args`, for a guard that exposes its
/// arguments as its first impact, with `inputs` its inputs (its arguments,
/// then its witnesses) and `private` its private transcript.
pub fn guard_preimage(args: &[Fr], inputs: Vec<Fr>, private: Vec<Fr>) -> ProofPreimage {
    ProofPreimage {
        inputs,
        private_transcript: private,
        public_transcript_inputs: args.to_vec(),
        public_transcript_outputs: vec![],
        inner_proofs: vec![],
        inner_vks: vec![],
        binding_input: Fr::from(0u64),
        communications_commitment: None,
        key_location: KeyLocation(std::borrow::Cow::Borrowed("guard")),
    }
}

/// A guard's `vk_id`, which a mode 1 descriptor's payload holds.
pub fn guard_vk_id(vk: &VerifierKey) -> anyhow::Result<Fr> {
    zkir_v4::inner_circuit_vk_id(vk)
}

/// The mode 1, version 1 payload naming a guard: its `vk_id`, little-endian.
pub fn guard_payload(vk: &VerifierKey) -> anyhow::Result<HashOutput> {
    let bytes = guard_vk_id(vk)?.as_le_bytes();
    let mut payload = [0u8; 32];
    payload.copy_from_slice(&bytes[..32]);
    Ok(HashOutput(payload))
}

/// A spend circuit: the plain circuit, or the guarded circuit.
pub fn spend_ir(guarded: bool) -> &'static IrSource {
    static PLAIN: OnceLock<IrSource> = OnceLock::new();
    static GUARDED: OnceLock<IrSource> = OnceLock::new();
    if guarded {
        GUARDED.get_or_init(shell_ir)
    } else {
        PLAIN.get_or_init(|| spliced(plain_section()))
    }
}

/// A spend circuit's shipped verifying key.
///
/// Regenerate `zswap/static/{plain,guarded}-spend.v4.verifier` with
/// `cargo test -p midnight-zswap --release -- --ignored generate_spend_keys`
/// whenever a circuit changes.
pub fn spend_vk(guarded: bool) -> &'static VerifierKey {
    static PLAIN: OnceLock<VerifierKey> = OnceLock::new();
    static GUARDED: OnceLock<VerifierKey> = OnceLock::new();
    let (cell, raw) = if guarded {
        (&GUARDED, GUARDED_SPEND_VK_RAW)
    } else {
        (&PLAIN, PLAIN_SPEND_VK_RAW)
    };
    cell.get_or_init(|| {
        serialize::tagged_deserialize(&mut &raw[..])
            .expect("the shipped spend verifying key parses; regenerate it")
    })
}

/// Whether `location` names a spend circuit, and which.
pub fn spend_location(location: &KeyLocation) -> Option<bool> {
    match &*location.0 {
        PLAIN_SPEND_KEY_LOCATION => Some(false),
        GUARDED_SPEND_KEY_LOCATION => Some(true),
        _ => None,
    }
}

/// A spend circuit's key material, for resolvers: its IR and verifying key.
/// The prover key is derived in-process (see [`prove_spend`]), so it is
/// empty.
pub fn spend_key_material(guarded: bool) -> std::io::Result<ProvingKeyMaterial> {
    let mut ir_source = Vec::new();
    serialize::tagged_serialize(spend_ir(guarded), &mut ir_source)?;
    let mut verifier_key = Vec::new();
    serialize::tagged_serialize(spend_vk(guarded), &mut verifier_key)?;
    Ok(ProvingKeyMaterial {
        prover_key: Vec::new(),
        verifier_key,
        ir_source,
    })
}

/// A spend circuit's prover key, generated once per process. Fails if the
/// circuit's verifying key differs from the shipped one.
async fn spend_pk(
    guarded: bool,
    params: &impl ParamsProverProvider,
) -> anyhow::Result<ProverKey<IrSource>> {
    static PLAIN: tokio::sync::OnceCell<ProverKey<IrSource>> = tokio::sync::OnceCell::const_new();
    static GUARDED: tokio::sync::OnceCell<ProverKey<IrSource>> = tokio::sync::OnceCell::const_new();
    let cell = if guarded { &GUARDED } else { &PLAIN };
    cell.get_or_try_init(|| async {
        let (pk, vk) = spend_ir(guarded).keygen(params).await?;
        anyhow::ensure!(
            &vk == spend_vk(guarded),
            "the spend circuit does not match its shipped verifying key; regenerate it"
        );
        Ok(pk)
    })
    .await
    .cloned()
}

/// Proves a spend, with its circuit's key generated in-process.
pub async fn prove_spend(
    rng: impl Rng + CryptoRng,
    params: &impl ParamsProverProvider,
    preimage: &ProofPreimage,
) -> Result<(Proof, Vec<Option<usize>>), ProvingError> {
    let guarded = spend_location(&preimage.key_location)
        .ok_or_else(|| anyhow::anyhow!("not a spend preimage"))?;
    let pk = spend_pk(guarded, params).await?;
    let (proof, pis, skips) = spend_ir(guarded).prove(rng, params, pk, preimage).await?;
    spend_vk(guarded).verify(&PARAMS_VERIFIER, &proof, pis.into_iter())?;
    Ok((proof, skips))
}

/// As [`prove_spend`], without checking the proof: a prover that skips the
/// check. Only for testing that verifiers refuse what it makes.
#[doc(hidden)]
pub async fn prove_spend_unchecked(
    rng: impl Rng + CryptoRng,
    params: &impl ParamsProverProvider,
    preimage: &ProofPreimage,
) -> Result<Proof, ProvingError> {
    let guarded = spend_location(&preimage.key_location)
        .ok_or_else(|| anyhow::anyhow!("not a spend preimage"))?;
    let pk = spend_pk(guarded, params).await?;
    Ok(spend_ir(guarded).prove(rng, params, pk, preimage).await?.0)
}

/// Checks a spend preimage against its circuit.
pub fn check_spend(preimage: &ProofPreimage) -> Result<Vec<Option<usize>>, ProvingError> {
    let guarded = spend_location(&preimage.key_location)
        .ok_or_else(|| anyhow::anyhow!("not a spend preimage"))?;
    spend_ir(guarded).check(preimage)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::prove::ZswapResolver;
    use crate::structure::ZSWAP_EXPECTED_FILES;
    use base_crypto::data_provider::{FetchMode, MidnightDataProvider, OutputMode};
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    fn params() -> ZswapResolver {
        ZswapResolver(
            MidnightDataProvider::new(
                FetchMode::Synchronous,
                OutputMode::Log,
                ZSWAP_EXPECTED_FILES.to_owned(),
            )
            .expect("zswap data provider"),
        )
    }

    fn write_static(name: &str, bytes: &[u8]) {
        let path = format!("{}/static/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::write(path, bytes).expect("write a static key file");
    }

    /// The guarded circuit's payload check accepts the canonical encoding of
    /// a `vk_id`, and refuses `vk_id + r`, which reduces to the same `vk_id`.
    #[test]
    fn payload_must_be_canonical() {
        let mut s = Section::default();
        s.input32("%payload");
        payload_vk_id(&mut s);
        s.impact(vec!["%payload_vk_id".into()]);
        let inputs: Vec<Value> = s
            .inputs
            .iter()
            .map(|name| json!({"name": name, "type": "Scalar<BLS12-381>"}))
            .collect();
        let ir = IrSource::load(
            serde_json::to_vec(&json!({
                "version": {"major": 4, "minor": 0},
                "inputs": inputs,
                "outputs": [],
                "do_communications_commitment": false,
                "instructions": s.instructions,
            }))
            .unwrap()
            .as_slice(),
        )
        .expect("the payload check parses");

        // `bytes` as the circuit inputs `%payload_{hi,lo}`, and the vk_id.
        let check = |bytes: [u8; 32], vk_id: Fr| {
            let mut fields = Vec::new();
            HashOutput(bytes).field_repr(&mut fields);
            ir.check(&guard_preimage(&[vk_id], fields, vec![]))
        };
        let vk_id = Fr::from(5u64);
        let mut canonical = [0u8; 32];
        canonical.copy_from_slice(&vk_id.as_le_bytes()[..32]);
        check(canonical, vk_id).expect("the canonical payload is accepted");

        // `5 + r`, as a 256-bit little-endian integer: `(r - 1) + 6`.
        let mut aliased = [0u8; 32];
        aliased.copy_from_slice(&(-Fr::from(1u64)).as_le_bytes()[..32]);
        let mut carry = 6u16;
        for byte in aliased.iter_mut() {
            let sum = *byte as u16 + carry;
            *byte = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0, "5 + r fits in 256 bits");
        assert!(
            Fr::from_le_bytes(&aliased).is_none(),
            "5 + r is not a canonical field element"
        );
        assert!(
            check(aliased, vk_id).is_err(),
            "a payload aliasing a vk_id modulo r must be refused"
        );
    }

    #[test]
    fn spend_circuits_parse() {
        for guarded in [false, true] {
            let ir = spend_ir(guarded);
            assert_eq!(ir.inner_vk_slots(), guarded as usize);
            assert_eq!(ir.accumulator_count(), guarded as usize);
        }
    }

    /// Writes `zswap/static/{plain,guarded}-spend.v4.verifier`, and prints
    /// the circuits' sizes.
    #[tokio::test]
    #[ignore = "regenerates the shipped spend verifying keys"]
    async fn generate_spend_keys() {
        let params = params();
        for guarded in [false, true] {
            let ir = spend_ir(guarded);
            let m = ir.model();
            println!(
                "{} spend circuit: k = {}, rows = {}",
                if guarded { "guarded" } else { "plain" },
                m.k(),
                m.rows()
            );
            let vk = ir.keygen_vk(&params).await.expect("spend keygen");
            let mut bytes = Vec::new();
            serialize::tagged_serialize(&vk, &mut bytes).unwrap();
            let name = if guarded { "guarded" } else { "plain" };
            write_static(&format!("{name}-spend.v4.verifier"), &bytes);
        }
    }
}
