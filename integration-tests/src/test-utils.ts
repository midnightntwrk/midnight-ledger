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

import path, { dirname } from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';

import {
  type Bindingish,
  type ContractCallPrototype,
  type ContractDeploy,
  createShieldedCoinInfo,
  Intent,
  type MaintenanceUpdate,
  type PreBinding,
  type PreProof,
  type Proofish,
  type RawTokenType,
  type ShieldedTokenTypePreimage,
  genesisContractAddress,
  rawTokenType,
  type SignatureEnabled,
  type Signaturish,
  type Signature,
  type ZswapInput,
  ZswapLocalState,
  ZswapOffer,
  ZswapOutput,
  ZswapSecretKeys
} from '@midnightntwrk/ledger';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

export const delay = (ms: number) => {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
};

export const loadBinaryFile = (pathToFile: string) => {
  const filePath = path.join(__dirname, pathToFile);
  logger.info(`Loading binary file from: ${filePath}`);
  const fileBuffer = fs.readFileSync(filePath);
  return new Uint8Array(fileBuffer);
};

interface Serializable {
  serialize: () => Uint8Array;
}

export function assertSerializationSuccess<
  T extends Serializable,
  S extends Signaturish,
  P extends Proofish,
  B extends Bindingish
>(serializable: T, markerS?: S['instance'], markerP?: P['instance'], markerB?: B['instance']) {
  const serialized = serializable.serialize();
  let deserialized;
  if (markerS && markerP && markerB) {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    deserialized = (serializable.constructor as any).deserialize(markerS, markerP, markerB, serialized);
  } else if (markerS && markerP) {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    deserialized = (serializable.constructor as any).deserialize(markerS, markerP, serialized);
  } else if (markerP) {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    deserialized = (serializable.constructor as any).deserialize(markerP, serialized);
  } else if (markerS) {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    deserialized = (serializable.constructor as any).deserialize(markerS, serialized);
  } else {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    deserialized = (serializable.constructor as any).deserialize(serialized);
  }
  expect(deserialized.toString()).toEqual(serializable.toString());
}

export function mapFindByKey<K, V>(map: Map<K, V>, key: K): V | undefined {
  const foundKey = [...map.keys()].find((k: K) => JSON.stringify(k) === JSON.stringify(key));
  if (foundKey !== undefined) {
    return map.get(foundKey);
  }
  return undefined;
}

export const compareBigIntArrays = (arr1: bigint[], arr2: bigint[]): boolean => {
  if (arr1.length !== arr2.length) return false;

  for (let i = 0; i < arr1.length; i++) {
    if (arr1[i] !== arr2[i]) return false;
  }
  return true;
};

export const sortBigIntArray = (arr: bigint[]): bigint[] => {
  return arr.sort((a, b) => Number(a - b));
};

export const corruptSignature = (signature: Signature): Signature => {
  const bytes = Buffer.from(signature.value, 'hex');
  const randomIndex = Math.floor(Math.random() * (bytes.length - 4));
  const randomBit = Math.floor(Math.random() * 8);

  const bitMask = 2 ** randomBit;
  // eslint-disable-next-line no-bitwise
  bytes[4 + randomIndex] ^= bitMask;
  return { tag: signature.tag, value: bytes.toString('hex') };
};

/**
 * The preimage of the shielded token type of every `Static.shieldedCoinInfo` coin: a spend must show the
 * preimage the coin's type derives from, and the native shielded token has none.
 */
export const STATIC_TOKEN_PREIMAGE: ShieldedTokenTypePreimage = {
  domainSep: new Uint8Array(32).fill(0x5a),
  contract: genesisContractAddress()
};
export const STATIC_TOKEN_TYPE = rawTokenType(STATIC_TOKEN_PREIMAGE.domainSep, STATIC_TOKEN_PREIMAGE.contract);

/**
 * A preimage whose domain separator is filled with `seedByte`, with the token type it derives; distinct seeds
 * give distinct types.
 */
export const preimageWithType = (seedByte: number): { preimage: ShieldedTokenTypePreimage; type: RawTokenType } => {
  const preimage: ShieldedTokenTypePreimage = {
    domainSep: new Uint8Array(32).fill(seedByte),
    contract: genesisContractAddress()
  };
  return { preimage, type: rawTokenType(preimage.domainSep, preimage.contract) };
};

export const generateHex = (len: number) =>
  [...Array(len)].map(() => Math.floor(Math.random() * 16).toString(16)).join('');

/**
 * Creates a valid ZSwapInput using wallet spend method
 */
export const createValidZSwapInput = (
  value: bigint,
  tokenType: RawTokenType = STATIC_TOKEN_TYPE,
  segment: number = 0,
  localState: ZswapLocalState = new ZswapLocalState()
): {
  outputLocalState: ZswapLocalState;
  zswapInput: ZswapInput<PreProof>;
} => {
  const seed = new Uint8Array(32).fill(42);
  const secretKeys = ZswapSecretKeys.fromSeed(seed);

  // Create and add coin to local state
  const coinInfo = createShieldedCoinInfo(tokenType, value);

  // Create output and apply to both states
  const output = ZswapOutput.new(coinInfo, segment, secretKeys.coinPublicKey, secretKeys.encryptionPublicKey);
  const offer = ZswapOffer.fromOutput(output, tokenType, value);

  // Apply to local state (simulates receiving the coin)
  const updatedLocalState = localState.apply(secretKeys, offer);

  // Get the coin from local state
  const coins = Array.from(updatedLocalState.coins);
  if (coins.length === 0) {
    throw new Error('No coins available to spend');
  }

  const coin = coins[0];

  // Use wallet's spend method to create ZSwapInput
  const [outputLocalState, zswapInput] = updatedLocalState.spend(secretKeys, coin, segment, STATIC_TOKEN_PREIMAGE);

  return { outputLocalState, zswapInput };
};

export const testIntents = (
  calls: ContractCallPrototype[],
  updates: MaintenanceUpdate[],
  deploys: ContractDeploy[],
  tblock: Date
): Intent<SignatureEnabled, PreProof, PreBinding> => {
  const ttl = plus1Hour(tblock);
  let intent = Intent.new(ttl);
  calls.forEach((call) => {
    intent = intent.addCall(call);
  });
  updates.forEach((update) => {
    intent = intent.addMaintenanceUpdate(update);
  });
  deploys.forEach((deploy) => {
    intent = intent.addDeploy(deploy);
  });
  return intent;
};

export const plus1Hour = (d: Date): Date => {
  return new Date(d.getTime() + 3600 * 1000);
};
