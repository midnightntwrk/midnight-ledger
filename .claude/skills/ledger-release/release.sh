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

# Checks for the ledger-release skill. Works on refs as last fetched, so run
# `git fetch origin --tags` first. Never writes to this checkout or its remotes:
# `rehearse` works in a temporary clone that pushes to a temporary repository.
#
#   release.sh versions <N>          crate versions and the last release of ledger-<N>
#   release.sh changes <N>           commits since each package's own last tag
#   release.sh crates <ref>          compare each publishable crate with crates.io
#   release.sh check <release/...>   is the release branch safe to publish?
#   release.sh names <ref>           tag, npm and image versions a ref publishes
#   release.sh rehearse <release tag> <pkg>-<version>...   try out isolated crate tags
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }
usage() { sed -n '/^#   release.sh/s/^#   //p' "$0" >&2; exit 2; }

# Version of a crate on a ref. ledger-8 crates may inherit the workspace version.
ver() {
  local v
  v=$(git show "$2:$1/Cargo.toml" | sed -n 's/^version = "\(.*\)"/\1/p' | sed -n 1p)
  [ -n "$v" ] || v=$(git show "$2:Cargo.toml" | sed -n 's/^package\.version = "\(.*\)"/\1/p')
  [ -n "$v" ] || die "no version for $1 on $2"
  echo "$v"
}

# Newest release tag for a prefix and major version. Skips prototypes and other one-offs.
last_tag() {
  git tag --list "$1-$2.*" --sort=-creatordate |
    grep -E -- "-$2(\.[0-9]+)+(-(alpha|beta|rc)\.[0-9]+)?\$" | sed -n 1p || true
}

display() {
  local v epoch
  v=$(ver ledger-wasm "$1"); epoch=$2
  case "$v" in "$epoch".*) echo "$v" ;; *) echo "$epoch.$v" ;; esac   # ledger-8 has the epoch in v
}

epoch_of() {
  local e
  e=$(echo "$1" | sed -n 's/.*ledger-\([0-9][0-9]*\).*/\1/p')
  [ -n "$e" ] || die "cannot tell the ledger line from '$1'"
  echo "$e"
}

cmd_versions() {
  local b="origin/ledger-$1" last c
  for c in ledger-wasm onchain-runtime-wasm proof-server ledger zswap onchain-runtime \
           coin-structure storage storage-core transient-crypto; do
    printf '%-22s %s\n' "$c" "$(ver "$c" "$b")"
  done
  last=$(last_tag ledger "$1"); [ -n "$last" ] || die "no release tag found for ledger-$1"
  echo "last release: $last"
  if git merge-base --is-ancestor "$last" "$b"; then echo "merged back: yes"; else
    echo "merged back: NO, missing from $b:"
    git log --oneline "$b..$last"
  fi
}

cmd_changes() {
  local b="origin/ledger-$1" pkg tag major
  for pkg in ledger-wasm onchain-runtime-wasm proof-server; do
    major=$(ver "$pkg" "$b"); major=${major%%.*}
    case "$pkg" in
      ledger-wasm) tag=$(last_tag ledger "$1") ;;
      *) tag=$(last_tag "${pkg%-wasm}" "$major") ;;
    esac
    [ -n "$tag" ] || { echo "== $pkg: no earlier tag for major version $major"; continue; }
    echo "== $pkg since $tag"
    git log --oneline --no-merges "$tag..$b" -- "$pkg" \
      ledger zswap onchain-runtime onchain-state onchain-vm coin-structure static \
      storage storage-core storage-macros transient-crypto base-crypto \
      base-crypto-derive serialize serialize-macros zkir zkir-v3 zkir-precompiles \
      Cargo.toml Cargo.lock flake.nix flake.lock ':!*/tests/*' ':!*/benches/*'
  done
}

# A crate's manifest without what isolating it for publishing removes, or metadata.
manifest() {
  git show "$1:$2/Cargo.toml" | awk '/^\[/ { dev = /^\[dev-dependencies/ } !dev' |
    sed -E -e 's/path *= *"[^"]*" *, *//' -e 's/, *path *= *"[^"]*"//' \
      -e '/^(repository|license)/d' -e '/^ *(#.*)?$/d'
}

# Files of a crate that differ between two commits, ignoring tests and licence headers.
changed_files() {
  local a=$1 b=$2 dir=$3
  [ "$(manifest "$a" "$dir")" = "$(manifest "$b" "$dir")" ] || echo "$dir/Cargo.toml"
  git diff --no-ext-diff --no-renames -I'^(//|#) ' "$a" "$b" -- "$dir" ":!$dir/Cargo.toml" \
    ":!$dir/tests" ":!$dir/benches" | sed -n 's|^diff --git a/.* b/||p'
}

# One line for one crate. A published .crate records the commit it was built from.
crate_status() {
  local ref=$1 dir=$2 name v tmp code sha files
  name=$(git show "$ref:$dir/Cargo.toml" | sed -n 's/^name = "\(.*\)"/\1/p' | sed -n 1p)
  v=$(ver "$dir" "$ref")
  tmp=$(mktemp "${TMPDIR:-/tmp}/crate.XXXXXX")
  # crates.io rejects curl's default User-Agent.
  code=$(curl -sL --retry 2 -A midnight-ledger-release -o "$tmp" -w '%{http_code}' \
    "https://static.crates.io/crates/$name/$name-$v.crate") || code=failed
  case "$code" in
    200)
      sha=$(tar xzOf "$tmp" "$name-$v/.cargo_vcs_info.json" 2>/dev/null |
        sed -n 's/.*"sha1": *"\([0-9a-f]*\)".*/\1/p') || sha=
      if [ -z "$sha" ] || ! git cat-file -e "$sha^{commit}" 2>/dev/null; then
        files="published, source commit ${sha:-unknown} not in this clone: compare by hand"
      elif files=$(changed_files "$sha" "$ref" "$dir") && [ -z "$files" ]; then
        files="published, unchanged"
      else
        files="CHANGED since it was published: $(echo "$files" | tr '\n' ' ')"
      fi ;;
    403|404) files="not published" ;;
    *) files="ERROR: crates.io lookup failed ($code)" ;;
  esac
  rm -f "$tmp"
  printf '%-32s %-14s %s\n' "$name" "$v" "$files"
}

cmd_crates() {
  local ref=$1 dir manifest out
  git rev-parse -q --verify "$ref^{commit}" >/dev/null || die "no such ref: $ref"
  out=$(mktemp -d "${TMPDIR:-/tmp}/crates.XXXXXX")   # macOS mktemp ignores TMPDIR without a template
  for dir in $(git ls-tree -d --name-only "$ref"); do
    manifest=$(git show "$ref:$dir/Cargo.toml" 2>/dev/null) || continue
    echo "$manifest" | grep -q '^\[package\]' || continue
    echo "$manifest" | grep -qE '^publish *= *false' && continue
    crate_status "$ref" "$dir" > "$out/$dir" &
  done
  wait
  cat "$out"/*
  if grep -q ERROR "$out"/*; then rm -rf "$out"; exit 1; fi
  rm -rf "$out"
}

cmd_check() {
  local r=${1#origin/} n base tip bad=0
  n=$(epoch_of "$r"); base="origin/ledger-$n"
  tip=$(git ls-remote --heads origin "refs/heads/$r" | cut -f1)
  [ -n "$tip" ] || die "$r is not on the remote: restore the branch"
  [ "$tip" = "$(git rev-parse -q --verify "refs/remotes/origin/$r" || true)" ] ||
    die "origin/$r is stale here: fetch it, then check again"
  echo "publishing $tip"
  git log -3 --format='  %h %an, %ad: %s' --date=short "$tip"
  if git merge-base --is-ancestor "$tip" "$base"; then
    echo "ok: everything on it was merged into ledger-$n"
  else
    echo "STOP: commits that are not on ledger-$n:"; bad=1
    git log --format='  %h %an, %ad: %s' --date=short "$base..$tip"
  fi
  echo "on ledger-$n but not in this release:"
  git log --no-merges --format='  %h %s' "$tip..$base"
  return "$bad"
}

cmd_names() {
  local v
  v=$(ver ledger-wasm "$1")
  echo "tag:             ledger-$(display "$1" "$(epoch_of "$1")")"
  echo "ledger npm:      $v"
  echo "onchain npm:     $(ver onchain-runtime-wasm "$1")"
  echo "proof server:    $(ver proof-server "$1")"
}

cmd_rehearse() {
  local tag=$1 root d t; shift
  root=$(git rev-parse --show-toplevel)
  git rev-parse -q --verify "refs/tags/$tag^{commit}" >/dev/null || die "no such release tag: $tag"
  d=$(mktemp -d "${TMPDIR:-/tmp}/rehearsal.XXXXXX")
  git clone -q --bare "$root" "$d/remote.git"
  git clone -q "$d/remote.git" "$d/work"
  cd "$d/work" || die "cannot enter $d/work"
  git config commit.gpgsign false; git config tag.gpgsign false
  git switch -q --detach "$tag"
  for t in "$@"; do
    # ledger-8's script has no --remote; there it pushes to this clone's origin, $d/remote.git.
    if grep -q -- '"--remote"' scripts/isolate.py; then
      scripts/isolate.py --remote "$d/remote.git" "$t"
    else
      scripts/isolate.py "$t"
    fi
  done
  echo "rehearsal tags are in file://$d/remote.git"
}

if [ "${1:-}" = rehearse ]; then
  [ $# -ge 3 ] || usage
  shift; cmd_rehearse "$@"; exit
fi
[ $# -eq 2 ] || usage
case "$1" in
  versions|changes) echo "$2" | grep -qE '^[0-9]+$' || die "expected a ledger line such as 10"; "cmd_$1" "$2" ;;
  crates|check|names) "cmd_$1" "$2" ;;
  *) usage ;;
esac
