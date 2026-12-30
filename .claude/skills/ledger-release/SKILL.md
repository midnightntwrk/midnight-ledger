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
git fetch origin ledger-9
git show origin/ledger-9:.claude/skills/ledger-release/SKILL.md
git show origin/ledger-9:RELEASING.md
```

If the branch has no copy of the skill, use this one, and check each step against that
branch's workflow files.

To release several lines, such as an rc of 9 and 10, read each line's copy and finish
one release before publishing the next. All npm runs share one queue, so a run waiting
for approval holds up the other line's. Keep the versions, tags and approvals for each
line separate.

## Commands

The commands use `ledger-10` and `10.1.0.0-rc.2` as examples. Write the real values into
each one: shell variables, functions and `cd` may not carry over from one command to the
next.

The checks are in `release.sh`, next to this file. It reads refs as last fetched, so it
works for any line from any checkout, and it changes nothing in the checkout or on the
remote.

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

Fetch first. The script reads the remote branch, since local ones go stale.

```bash
git fetch origin --tags ledger-10
.claude/skills/ledger-release/release.sh versions 10
gh pr list --base ledger-10 --state open --json number,title,headRefName \
  --jq '.[] | select(.headRefName | startswith("release/"))'
npm view @midnightntwrk/ledger-v10 versions dist-tags --registry=https://registry.npmjs.org/
```

Use the undashed `@midnightntwrk` scope. `@midnight-ntwrk` is retired, and checking
it makes published versions look missing.

**Is the previous release merged back?** `versions` ends with the answer.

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
.claude/skills/ledger-release/release.sh changes 10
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

**Final releases: check the Rust crates too.** The `crates-io` job skips every version
that already exists, so a changed crate without a bump is left out and nothing fails:

```bash
.claude/skills/ledger-release/release.sh crates origin/ledger-10
```

- `CHANGED since it was published` needs a bump, or a reason why not.
- `not published` will be uploaded by this release.
- A bumped crate also needs its new version in the crates that depend on it, if they
  rely on the change.

Propose the exact `versions` string and say why each crate is in or out.

## 2. Prepare

Check that `release/ledger-<version>` does not exist yet:

```bash
git ls-remote --heads origin 'release/ledger-10.*'
```

Once approved, dispatch on the ledger branch:

```bash
gh workflow run prepare-release.yml --ref ledger-10 \
  -f versions="ledger-wasm=1.0.0-rc.2, onchain-runtime-wasm=5.0.0-rc.2"
```

It takes 3 to 20 minutes, depending on the Nix cache, and opens `Prepare ledger-<version>`.

To redo it with other versions, close the PR, delete its branch and dispatch again.

**Never re-run Prepare while its branch exists.** The run fails on "a pull request …
already exists", but only after committing. That commit resets the whole branch to
`ledger-10` plus fresh bumps, so it undoes every edit made during review: changelogs,
release notes and any fixes. If it happened:

1. Find the last good commit, the one before the newest "chore: prepare" commit:
   `git fetch origin release/ledger-10.1.0.0-rc.2`, then
   `git log --oneline -5 origin/release/ledger-10.1.0.0-rc.2`.
2. See what was undone: `git diff <prepare commit> <last good commit>`.
3. With approval, restore it by reverting the prepare commit on the release branch. If the
   re-run was meant to change the versions, bring back only the edited files instead:
   `git checkout <last good commit> -- <files>`.

## 3. Review the prepare PR

- The title and branch have the version you meant.
- `Cargo.toml`, `package.json` and `Cargo.lock` have exactly the intended bumps.
- The `## Ledger <version>` section in `CHANGELOG.md` is not empty. The workflow
  only renames the "Unreleased" section, so if nobody wrote entries the new section
  is blank. Write them from the log in step 1.
- Bumped crates have a matching section in their `CHANGELOG_<crate>.md`.
- Final releases only: step 1's `crates` check, run on `origin/release/ledger-<version>`,
  shows no `CHANGED` crate you did not decide on.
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
git fetch origin ledger-10 release/ledger-10.1.0.0-rc.2
.claude/skills/ledger-release/release.sh check release/ledger-10.1.0.0-rc.2
```

`release/*` branches are not protected, so anyone with write access can push to one after
the review. The check stops if the branch has a commit that is not on `ledger-10`. If it
does, find out where the commit came from, and do not publish until it is reviewed and
merged. For a backport, which is not merged yet, compare the commit with the one that was
approved on its PR.

The check also lists what is on `ledger-10` but not in the release. Show the user that
list. If something there belongs in the release, merge `ledger-10` into the release branch
through a reviewed PR first, then merge the release branch back.

Dry run first, then the real run, each with its own approval. Repeat the check
before the real run:

```bash
gh workflow run prerelease.yml --ref release/ledger-10.1.0.0-rc.2 -f dry_run=true
```

```bash
gh workflow run prerelease.yml --ref release/ledger-10.1.0.0-rc.2
gh run list --workflow prerelease.yml --limit 1 --json headSha,headBranch,url
```

`headSha` must be the commit the check printed. Give it to the person who approves the
`release` environment.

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

Read the versions from the release branch, since `ledger-10` may have moved on:

```bash
git fetch origin --tags release/ledger-10.1.0.0-rc.2
.claude/skills/ledger-release/release.sh names origin/release/ledger-10.1.0.0-rc.2
```

Then look for each of them, with the values it printed:

```bash
npm view @midnightntwrk/ledger-v10@1.0.0-rc.2 version dist-tags --registry=https://registry.npmjs.org/
gh release view ledger-10.1.0.0-rc.2 --json isPrerelease,url,assets --jq '.isPrerelease, .url, .assets[].name'
git ls-remote --tags origin ledger-10.1.0.0-rc.2
```

A new version can take a few minutes to appear on npmjs after a successful upload, so
check again before treating a 404 as a failure.

**Check the proof server image separately.** The GitHub Release does not wait for
`docker-push`, so it can appear when the image failed or was skipped:

```bash
docker manifest inspect midnightntwrk/proof-server:10.0.0-rc.2 >/dev/null && echo "image exists"
gh release view proof-server-10.0.0-rc.2 --json publishedAt,assets --jq '.publishedAt, .assets[].name'
```

The version must be the one you meant to ship, and its release needs
`build-manifest.json.asc`. An older `publishedAt` means the image was not rebuilt. To
publish only the image, bump `proof-server` in a PR to `ledger-N`, then dispatch
`docker-push.yml` there once it is merged. Check what else has landed first: the image
includes it.

Check `onchain-runtime-vN` the same way if it was bumped.

**Final releases: check crates.io.** The `crates-io` job is skipped for pre-releases, which
is expected. For a final release it can pass while leaving crates out, so run:

```bash
.claude/skills/ledger-release/release.sh crates origin/release/ledger-10.1.0.0
```

Every crate must say `published, unchanged`. `not published` means the upload failed, and
re-running the job is safe. `CHANGED` means the crate was not bumped, so its changes did
not ship. It needs a bump and another release.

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
git diff --stat storage-core-1.3.0-rc.0 ledger-10.1.0.0-rc.2 -- storage-core/src
git diff storage-core-1.3.0-rc.0 ledger-10.1.0.0-rc.2 -- storage-core/Cargo.toml
```

In the second diff, ignore `path` and dev-dependencies: the script strips them.

**Rehearse first.** `scripts/isolate.py` commits, tags, **pushes** straight away, then
runs `git reset --hard`. Never run it by hand to try it out: from the wrong directory it
pushes real tags. This runs it in a temporary clone that pushes to a temporary repository.
Give the release tag, then every crate to isolate:

```bash
.claude/skills/ledger-release/release.sh rehearse ledger-10.1.0.0-rc.2 ledger-10.1.0.0-rc.2 storage-core-1.3.0-rc.1
```

Then build a small project that uses the announcement block below, with the
`midnight-ledger` URLs changed to the `file://` one it prints. `Cargo.lock` should have one
copy of each patched version, and every tag from the block.

**Create the real tags** in the main checkout, with approval for each. Never run this
from `ledger-N`, which may have newer commits. The release tag is the commit that was
published from the release branch. From a clean tree, one crate at a time:

```bash
git switch --detach ledger-10.1.0.0-rc.2 && scripts/isolate.py storage-core-1.3.0-rc.1
```

Each run should print `[new tag]` and end on the release commit. Published tags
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
| Prepare fails with "a pull request … already exists" | Re-run onto an open PR | Review edits were undone. Restore them, see step 2 |
| `crates-io` passed but a crate's fix is missing on crates.io | The crate was not bumped, so it was skipped | Bump it and release again |
| Versions are lower than the last release | The previous release PR was never merged back | Merge it, then prepare again |
| Publish seems stuck at `publish-npm` | Waiting for the second approval | Approve the "Publish npm packages" run |
| Release is out but the proof server image is missing or old | `docker-push` failed, or the version was not bumped | Re-run the failed job, or bump `proof-server` and dispatch `docker-push.yml` |
| `already exists`, skipping build or tag | That version was released before | Bump the version |

For a failed job, `gh run view <run-id> --log-failed` shows the error. The
`VERSIONS:` line in the "Bump crate versions" step shows the input that was used.
