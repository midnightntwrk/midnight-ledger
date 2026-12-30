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

import { provingProvider } from '@midnightntwrk/zkir-v4';
import { parentPort, workerData } from 'worker_threads';
import { keyMaterialProvider } from './test-objects.js';

export const wasmProver = provingProvider(keyMaterialProvider);

const [op, args]: ['check' | 'prove', [Uint8Array, string, bigint?]] = workerData;
if (op === 'check') {
  const [preimage, keyLocation] = args;
  const result = await wasmProver.check(preimage, keyLocation);
  parentPort!.postMessage(result);
} else {
  const result = await wasmProver.prove(...args);
  parentPort!.postMessage(result);
}
