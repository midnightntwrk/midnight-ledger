---
name: ledger-release
description: Cut a midnight-ledger release or pre-release (alpha, beta, rc) from a ledger-N branch, or diagnose one that went wrong. Use when someone asks to release, publish, tag or bump ledger, ledger-wasm, onchain-runtime or proof-server, asks what to put in the "versions" input, asks whether to merge a release PR before publishing, or shares a failed or surprising run of "Prepare Ledger Release", "Publish Ledger Release" or "Publish npm packages".
---

# Ledger release

`RELEASING.md` is the reference for the process. Read it first. This skill adds
the order of work, the checks to make between steps, and the failures seen in
practice. Where the two disagree, read the workflow files, which win:

- `.github/workflows/prepare-release.yml`: "Prepare Ledger Release"
- `.github/workflows/prerelease.yml`: "Publish Ledger Release"
- `.github/workflows/publish.yml`: "Publish npm packages", dispatched by the one above
- `.github/workflows/docker-push.yml`: the proof server image

## Each ledger line has its own copy

This skill, `RELEASING.md`, the workflows and `scripts/isolate.py` live on every
`ledger-N` branch and can differ between them. The copy you are reading comes from the
branch that is checked out. Before releasing line `N`, read that line's versions:

```bash
N=9
git fetch origin "ledger-$N"
git show "origin/ledger-$N:.claude/skills/ledger-release/SKILL.md"
git show "origin/ledger-$N:RELEASING.md"
```

If the branch has no copy of the skill, use this one, and check each step against that
branch's workflow files.

To release several lines, such as an rc of 9 and 10, read each line's copy and finish
one release before publishing the next. All npm runs share one queue, so a run waiting
for approval holds up the other line's. Keep the versions, tags and approvals for each
line separate.

## Approval

Reading is free. Get the user's explicit go-ahead, naming the action and target,
before each of these: dispatching a workflow (dry runs too), merging or closing a
PR, deleting a branch, pushing a branch or tag. Approval for one step does not
cover the next. Leave the `release` and `npm-publish-stable` environment
approvals to a human reviewer.

npm and crates.io versions are immutable. If a check below fails, stop and say so.

## Versions

| Thing | Example | Comes from |
| --- | --- | --- |
| `versions` input | `ledger-wasm=1.0.0-rc.2` | you |
| Release tag, branch and PR name | `ledger-10.1.0.0-rc.2` | epoch in `flake.nix` + `ledger-wasm` version |
| npm packages | `@midnightntwrk/ledger-v10@1.0.0-rc.2` | the wasm crates |
| Proof server image | `10.0.0-rc.1` | `proof-server` version |

- On ledger-9 and later, never put the epoch in the input. `10.1.0.0-rc.2` is a
  tag, not semver, and cargo rejects it.
- `ledger-wasm` names the release. Bumping only `ledger` leaves the old name in
  place, so the workflow opens a PR for the wrong version.
- Which crates carry a pre-release suffix depends on the line. See "Pre-releases are
  not pushed to crates.io" in `RELEASING.md`.

## 1. Preflight

Set `N` to the ledger line. Fetch first, and use the remote branch: local ones go
stale. Later steps reuse these variables and functions, so run them in one shell.

```bash
N=10
B="origin/ledger-$N"
git fetch origin --tags "ledger-$N"

# Version of a crate on a ref. ledger-8 crates may inherit the workspace version.
ver() {
  v=$(git show "${2:-$B}:$1/Cargo.toml" | sed -n 's/^version = "\(.*\)"/\1/p' | head -1)
  [ -n "$v" ] || v=$(git show "${2:-$B}:Cargo.toml" | sed -n 's/^package\.version = "\(.*\)"/\1/p')
  echo "$v"
}
# Newest release tag for a prefix and major version. Skips prototypes and other one-offs.
last_tag() {
  git tag --list "$1-$2.*" --sort=-creatordate |
    grep -E -- "-$2(\.[0-9]+)+(-(alpha|beta|rc)\.[0-9]+)?\$" | head -1
}

for c in ledger-wasm onchain-runtime-wasm proof-server ledger zswap onchain-runtime \
         coin-structure storage storage-core transient-crypto; do
  printf '%-22s %s\n' "$c" "$(ver "$c")"
done
LAST=$(last_tag ledger "$N"); echo "last release: $LAST"
gh pr list --base "ledger-$N" --state open --json number,title,headRefName \
  --jq '.[] | select(.headRefName | startswith("release/"))'
npm view "@midnightntwrk/ledger-v$N" versions dist-tags --registry=https://registry.npmjs.org/
```

Use the undashed `@midnightntwrk` scope. `@midnight-ntwrk` is retired, and checking
it makes published versions look missing.

**Is the previous release merged back?** Compare the branch with the last tag:

```bash
git merge-base --is-ancestor "$LAST" "$B" && echo merged || echo "NOT merged"
git log --oneline "$B..$LAST"
```

If it is not merged, merge that release PR before preparing the next one.
Otherwise the new release loses its version bumps, dependency pins and changelog
sections. ledger-10 rc.2 nearly shipped with older `coin-structure`,
`storage-core`, `proof-server` and `midnight-zkir` versions than rc.0 and rc.1 for
this reason. Compare every crate, not just the wasm ones.

When that merge conflicts:

- Take the higher version. Check it is also above what crates.io has, since the
  other ledger line publishes the same crates.
- In the changelogs, drop entries that have since shipped in a lower version.
- Take the target branch's `Cargo.lock`, run `cargo metadata`, and check that its
  diff against the target branch shows only the intended bumps.
- Run `cargo check --locked` on the bumped crates.
- Use a merge commit, not a squash, so released tags stay reachable.

**What needs a bump?** Compare each package with its own last tag, since they are not
always released together:

```bash
changes() {  # tag, then the package's own directories
  echo "== since $1"; t=$1; shift
  git log --oneline --no-merges "$t..$B" -- "$@" \
    ledger zswap onchain-runtime onchain-state onchain-vm coin-structure static \
    storage storage-core storage-macros transient-crypto base-crypto \
    base-crypto-derive serialize serialize-macros zkir zkir-v3 zkir-precompiles \
    Cargo.toml Cargo.lock flake.nix flake.lock ':!*/tests/*' ':!*/benches/*'
}
major() { v=$(ver "$1"); echo "${v%%.*}"; }
changes "$LAST" ledger-wasm
changes "$(last_tag onchain-runtime "$(major onchain-runtime-wasm)")" onchain-runtime-wasm
changes "$(last_tag proof-server "$(major proof-server)")" proof-server
```

The lists err on the side of too much: a commit there may not affect the package.
Read the ones that could.

- `onchain-runtime-wasm`: bump it when its dependencies changed, not only its own
  source. A security fix in `transient-crypto` reaches users only in a rebuilt package.
- `*.d.ts`, `package.json` and the readme ship in the npm packages, so a change to one
  is a reason to bump.
- `proof-server`: the image build is skipped if its version is already published.
  If the server's code or dependencies changed, it needs its own bump or the old
  image stays current. ledger-10.1.0.0-rc.2 shipped without a new image this way.

Propose the exact `versions` string and say why each crate is in or out.

## 2. Prepare

Check that `release/ledger-<version>` does not exist yet:

```bash
git ls-remote --heads origin "release/ledger-$N.*"
```

Once approved, dispatch on the ledger branch:

```bash
gh workflow run prepare-release.yml --ref "ledger-$N" \
  -f versions="ledger-wasm=1.0.0-rc.2, onchain-runtime-wasm=5.0.0-rc.2"
```

It takes 3 to 20 minutes, depending on the Nix cache, and opens `Prepare ledger-<version>`.

To redo it with other versions, close the PR, delete its branch and dispatch again.
If the branch and PR are still there, the run commits onto the branch and then
fails on "a pull request … already exists". The commit does land, so read the PR
before deciding whether anything is wrong.

## 3. Review the prepare PR

- The title and branch have the version you meant.
- `Cargo.toml`, `package.json` and `Cargo.lock` have exactly the intended bumps.
- The `## Ledger <version>` section in `CHANGELOG.md` is not empty. The workflow
  only renames the "Unreleased" section, so if nobody wrote entries the new section
  is blank. Write them from the log in step 1.
- Bumped crates have a matching section in their `CHANGELOG_<crate>.md`.
- Final releases only: `.github/release-notes/ledger-<version>.md` is written.
  Pre-releases get GitHub's generated notes even if that file exists.

Merge it into `ledger-N` **before** publishing, so the bumps are not lost. Use a merge
commit, not a squash: the release tag will sit on the release branch, and a squash
leaves it outside the history of `ledger-N`.

**Keep the release branch after the merge.** The next step publishes from it, and the
repository deletes merged branches automatically. If it is gone, ask the user to press
"Restore branch" on the merged PR. It must stay until Publish finishes. Only delete the
branch of a prepare PR that was closed unmerged.

Backports are the exception: `RELEASING.md` bases those on an older tag, and they are
published before the merge. Merge that branch back straight afterwards.

## 4. Publish

Publish from the release branch, not `ledger-N`. Publish builds the head of the branch
it runs on, and other PRs can land on `ledger-N` at any time.

```bash
R="release/ledger-10.1.0.0-rc.2"
git ls-remote --exit-code --heads origin "$R" || echo "branch is gone: restore it"
git fetch origin "ledger-$N" "$R"
git log -3 --oneline "origin/$R"             # the reviewed commits, nothing newer
git merge-base --is-ancestor "origin/$R" "origin/ledger-$N" && echo merged || echo "NOT merged"
git log --oneline --no-merges "origin/$R..origin/ledger-$N"   # not in this release
```

Show the user the last list. If something there belongs in the release, merge `ledger-N`
into the release branch through a reviewed PR first, then merge the release branch back.

Dry run first, then the real run, each with its own approval. Push nothing to the branch
in between:

```bash
gh workflow run prerelease.yml --ref "$R" -f dry_run=true
gh workflow run prerelease.yml --ref "$R"
```

The real run waits for a human **twice**:

1. The `release` environment, at the start.
2. The `npm-publish-stable` environment, after the tests, on a *separate*
   "Publish npm packages" run. Until it is approved, `publish-npm` just shows as in
   progress. After five hours it fails; approve the npm run, then re-run the failed
   jobs of the main run.

```bash
gh run list --workflow publish.yml --limit 3
```

### Tags and failed runs

The git tags are pushed in the first job, before the tests and npm. If a later job
fails, the tag already exists, and a new run on a fixed commit will not move it.
Re-running failed jobs is fine for a flaky failure. If the code has to change, cut
the next pre-release number.

## 5. Verify

Read the versions from the release branch, since `ledger-N` may have moved on:

```bash
git fetch origin --tags "$R"
V=$(ver ledger-wasm "origin/$R")
case "$V" in "$N".*) TAG="ledger-$V" ;; *) TAG="ledger-$N.$V" ;; esac   # ledger-8 has the epoch in V
npm view "@midnightntwrk/ledger-v$N@$V" version dist-tags --registry=https://registry.npmjs.org/
gh release view "$TAG" --json isPrerelease,url,assets --jq '.isPrerelease, .url, .assets[].name'
git ls-remote --tags origin "$TAG"
```

A new version can take a few minutes to appear on npmjs after a successful upload, so
check again before treating a 404 as a failure.

**Check the proof server image separately.** The GitHub Release does not wait for
`docker-push`, so it can appear when the image failed or was skipped:

```bash
P=$(ver proof-server "origin/$R"); echo "$P"
docker manifest inspect "ghcr.io/midnight-ntwrk/proof-server:$P" >/dev/null && echo "image exists"
gh release view "proof-server-$P" --json publishedAt,assets --jq '.publishedAt, .assets[].name'
```

`$P` must be the version you meant to ship, and its release needs
`build-manifest.json.asc`. An older `publishedAt` means the image was not rebuilt. To
publish only the image, bump `proof-server` in a PR to `ledger-N`, then dispatch
`docker-push.yml` there once it is merged. Check what else has landed first: the image
includes it.

Check `onchain-runtime-vN` the same way if it was bumped. The `crates-io` job is
skipped for pre-releases, which is expected.

## 6. Isolated crate tags (pre-releases used from Rust)

Pre-releases are not on crates.io. Rust consumers patch to per-crate tags, which no
workflow creates. Ask whether this release needs them, and see what exists:

```bash
git ls-remote --tags origin | sed 's|.*refs/tags/||' | grep -v '\^{}' |
  grep -E '^(crate-ledger|crate-onchain-runtime|zswap|onchain-(state|vm)|static|storage|storage-core|coin-structure|transient-crypto)-[0-9]'
```

The names follow two patterns:

| Crate | Tag | Version in its `Cargo.toml` |
| --- | --- | --- |
| `ledger` | `crate-ledger-10.1.0.0-rc.0`: the release's own version, with the epoch | `1.0.0` |
| `onchain-runtime` | `crate-onchain-runtime-5.0.0-rc.0` | `5.0.0` |
| every other crate | `storage-4.0.0-rc.0`, `static-11.0.0-rc.0` | `4.0.0`, `11.0.0` |

The suffix is only in the tag, not in `Cargo.toml`. A crate needs a new tag only if its
source or dependency requirements changed since its last one. The others keep their old
tag, so suffixes differ between crates in one release. To check one:

```bash
C=storage-core; OLD=storage-core-1.3.0-rc.0
git diff --stat "$OLD" "$TAG" -- "$C/src"
git diff "$OLD" "$TAG" -- "$C/Cargo.toml"   # ignore `path` and dev-dependencies: the script strips them
```

**Rehearse first.** `scripts/isolate.py` commits, tags, **pushes** straight away, then
runs `git reset --hard`. In a clone of a local copy, the push stays on this machine:

```bash
D=$(mktemp -d)
git clone -q --bare . "$D/remote.git" && git clone -q "$D/remote.git" "$D/work"
cd "$D/work" && git switch --detach "$TAG"
scripts/isolate.py ledger-10.1.0.0-rc.2       # creates crate-ledger-10.1.0.0-rc.2
scripts/isolate.py storage-core-1.3.0-rc.1    # creates storage-core-1.3.0-rc.1
```

Then build a small project that uses the announcement block below, with the
`midnight-ledger` URLs changed to `file://$D/remote.git`. `Cargo.lock` should have one
copy of each patched version, and every tag from the block.

**Create the real tags** in the main checkout, with approval for each. Never run this
from `ledger-N`, which may have newer commits. `$TAG` is the commit that was published
from the release branch, and it cannot move. From a clean tree:

```bash
git switch --detach "$TAG"
```

Then run the same `isolate.py` commands, without pulling or switching branches in
between. Each run should print `[new tag]` and end on the release commit. Published tags
must not move, so if one is wrong, use the next number.

**Announce it.** The Slack message from Publish does not mention these tags. Rebuild the
test project from GitHub, then give the user a message to post with:

- the `[dependencies]` for each ledger line, with `features = ["proving"]`
- the full `[patch.crates-io]` block: every isolated crate, including unchanged ones
  with their old tags, plus the `midnight-zk` crates at the tag in the root `Cargo.toml`
- which crates changed since the last announcement

Start from the last announcement; the user can paste it from Slack. Two entries use a
name that is not the crate's own, so they need a `package` key:

```toml
midnight-storage-v4 = { git = "https://github.com/midnightntwrk/midnight-ledger", tag = "storage-4.0.0-rc.0", package = "midnight-storage" }
midnight-transient-crypto-v4 = { git = "https://github.com/midnightntwrk/midnight-ledger", tag = "transient-crypto-4.0.0-rc.2", package = "midnight-transient-crypto" }
```

## Failure lookup

| Symptom | Cause | Fix |
| --- | --- | --- |
| `unexpected character '.' after patch version number` | Epoch in the `versions` input | Use the crate version |
| Prepare PR has the wrong version in its name | `ledger-wasm` was not in the input | Close it, delete the branch, re-run with `ledger-wasm` |
| Prepare fails with "a pull request … already exists" | Re-run onto an open PR | The commit landed; ignore the red run |
| Versions are lower than the last release | The previous release PR was never merged back | Merge it, then prepare again |
| Publish seems stuck at `publish-npm` | Waiting for the second approval | Approve the "Publish npm packages" run |
| Release is out but the proof server image is missing or old | `docker-push` failed, or the version was not bumped | Re-run the failed job, or bump `proof-server` and dispatch `docker-push.yml` |
| `already exists`, skipping build or tag | That version was released before | Bump the version |

For a failed job, `gh run view <run-id> --log-failed` shows the error. The
`VERSIONS:` line in the "Bump crate versions" step shows the input that was used.
