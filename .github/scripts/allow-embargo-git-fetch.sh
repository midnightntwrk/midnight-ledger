#!/usr/bin/env bash

# This file is part of midnight-ledger.
# Copyright (C) Midnight Foundation
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (the "License");
# You may not use this file except in compliance with the License.
# You may obtain a copy of the License at
# http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Lets later steps of this job fetch the private embargo repository, which the
# `midnight-transient-crypto-v2` git dependency points at. Both Cargo (with
# `git-fetch-with-cli`) and Nix's `fetchGit` (via `importCargoLock`) run the
# `git` command line, which reads `GIT_CONFIG_*` from the environment.
#
# The rewrite is scoped to the embargo repository, and lives only in this
# job's environment (`$GITHUB_ENV`), never in a git config file, so nothing is
# left behind on self-hosted runners.
#
# Temporary: remove once transient-crypto 2.2.1 is on crates.io and the
# dependency points there.

set -euo pipefail

: "${EMBARGO_GIT_TOKEN:?set EMBARGO_GIT_TOKEN to github.token}"

repo="github.com/shieldedtech/embargo-2026-12-midnight-ledger"
echo "::add-mask::${EMBARGO_GIT_TOKEN}"
{
    echo "GIT_CONFIG_COUNT=1"
    echo "GIT_CONFIG_KEY_0=url.https://x-access-token:${EMBARGO_GIT_TOKEN}@${repo}.insteadOf"
    echo "GIT_CONFIG_VALUE_0=https://${repo}"
} >> "$GITHUB_ENV"
