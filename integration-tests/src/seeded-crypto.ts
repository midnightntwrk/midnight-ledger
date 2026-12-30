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

import { createCipheriv, createHash, randomInt, webcrypto } from 'node:crypto';

export const TEST_SEED = process.env.MN_TEST_SEED ?? String(randomInt(2 ** 32));

const key = createHash('sha256').update(TEST_SEED).digest();
const keystream = createCipheriv('aes-256-ctr', key, Buffer.alloc(16));

const getRandomValues = <T extends ArrayBufferView>(array: T): T => {
  const bytes = new Uint8Array(array.buffer, array.byteOffset, array.byteLength);
  bytes.set(keystream.update(new Uint8Array(bytes.length)));
  return array;
};

export const seededCrypto = new Proxy(webcrypto, {
  get: (target, property) => {
    if (property === 'getRandomValues') {
      return getRandomValues;
    }
    const value = Reflect.get(target, property, target);
    return typeof value === 'function' ? value.bind(target) : value;
  }
});
