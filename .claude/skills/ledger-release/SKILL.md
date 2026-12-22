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
- For a pre-release, the suffix goes on the `*-wasm` crates and `proof-server`.
  Recent ledger-9 and ledger-10 pre-releases kept `ledger` at its plain version
  (`1.0.0`). `RELEASING.md` says `ledger` and `zswap` carry the suffix, so look at
  what the previous tag on the line did and follow that.

## 1. Preflight

Set `N` to the ledger line. Fetch first, and use the remote branch: local ones go stale.

```bash
N=10
git fetch origin --tags "ledger-$N"
for c in ledger-wasm onchain-runtime-wasm proof-server ledger zswap onchain-runtime \
         coin-structure storage storage-core transient-crypto; do
  printf '%-22s %s\n' "$c" "$(git show "origin/ledger-$N:$c/Cargo.toml" | grep -m1 '^version')"
done
git tag --list "ledger-$N.*" --sort=-creatordate | head
gh pr list --base "ledger-$N" --state open --json number,title,headRefName \
  --jq '.[] | select(.headRefName | startswith("release/"))'
npm view "@midnightntwrk/ledger-v$N" versions dist-tags --registry=https://registry.npmjs.org/
```

Use the undashed `@midnightntwrk` scope. `@midnight-ntwrk` is retired, and checking
it makes published versions look missing.

**Is the previous release merged back?** Compare the branch with the last tag:

```bash
LAST=ledger-10.1.0.0-rc.0   # newest release tag from the list above
git merge-base --is-ancestor "$LAST" "origin/ledger-$N" && echo merged || echo "NOT merged"
git log --oneline "origin/ledger-$N..$LAST"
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

**What needs a bump?** See what changed since each package was last published:

```bash
git log --oneline --no-merges "$LAST..origin/ledger-$N" -- '*/src/*' '*/Cargo.toml' Cargo.lock
```

- `onchain-runtime-wasm`: bump it when its dependencies changed, not only its own
  source. A security fix in `transient-crypto` reaches users only in a rebuilt package.
- `proof-server`: the image build is skipped if its version is already published.
  If the server's code or dependencies changed, it needs its own bump or the old
  image stays current.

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

Merge it **before** publishing. Publish reads the versions from the branch it runs
on, so running it after merging some other PR releases whatever versions are there.

**Keep the release branch after the merge.** The repository deletes merged branches
automatically, so check that it survived:

```bash
git ls-remote --heads origin "release/ledger-<version>"
```

If it is gone, ask the user to press "Restore branch" on the merged PR. Publishing
from `ledger-N` works without it, but a release published from its own branch (see
backports below) needs it until Publish finishes. Only delete the branch of a
prepare PR that was closed unmerged.

Backports are the exception: `RELEASING.md` bases those on an older tag and
publishes from the release branch. Merge that branch back straight afterwards.

## 4. Publish

Check that the branch head is the merge you expect. Publish builds the head,
including anything merged since.

```bash
git fetch origin "ledger-$N" && git log -3 --oneline "origin/ledger-$N"
```

Dry run first, then the real run, each with its own approval:

```bash
gh workflow run prerelease.yml --ref "ledger-$N" -f dry_run=true
gh workflow run prerelease.yml --ref "ledger-$N"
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

### The npm run uses the default branch's workflow

`prerelease.yml` dispatches `publish.yml` without `--ref`, so GitHub runs the copy on
the default branch, not the one on `ledger-N`. If that copy's `all` lists a package
this line does not have, the run publishes the others and then fails, which blocks
the GitHub Release. This happened on ledger-10, which dropped `zkir-wasm` while the
default branch (`ledger-9`) still builds it. Compare the two before publishing:

```bash
git fetch origin "$(gh repo view --json defaultBranchRef --jq .defaultBranchRef.name)"
git show FETCH_HEAD:.github/workflows/publish.yml | grep 'ATTRS='
git show "origin/ledger-$N:.github/workflows/publish.yml" | grep 'ATTRS='
```

If it fails this way, re-running the main run's failed jobs on its own does not help:
it finds the same failed npm run. Instead:

1. Confirm that both npm packages were published (step 5).
2. Dispatch a new npm run that skips the missing package. Use the main run's ID as
   `correlation` and its full commit SHA as `ref`:

   ```bash
   gh workflow run publish.yml -f ref=<main-run-sha> -f packages=ledger -f correlation=<main-run-id>
   ```

   `packages=ledger` is enough when both packages are already out. Otherwise first
   dispatch `packages=onchain-runtime` without `correlation`, and let it succeed.
3. Have a reviewer approve it, and wait for it to succeed.
4. Re-run the main run's failed jobs. `publish-npm` picks up the newest npm run with
   that ID, and the GitHub Release follows.

   ```bash
   gh run rerun <main-run-id> --failed
   ```

Once `prerelease.yml` passes `--ref` when dispatching `publish.yml`, remove this section.

### Tags and failed runs

The git tags are pushed in the first job, before the tests and npm. If a later job
fails, the tag already exists, and a new run on a fixed commit will not move it.
Re-running failed jobs is fine for a flaky failure. If the code has to change, cut
the next pre-release number.

## 5. Verify

```bash
V=1.0.0-rc.2
npm view "@midnightntwrk/ledger-v$N@$V" version dist-tags --registry=https://registry.npmjs.org/
gh release view "ledger-$N.$V" --json isPrerelease,url,assets --jq '.isPrerelease, .url, .assets[].name'
git ls-remote --tags origin "ledger-$N.$V"
```

A new version can take a few minutes to appear on npmjs after a successful upload, so
check again before treating a 404 as a failure.

Check `onchain-runtime-vN` the same way if it was bumped. The `crates-io` job is
skipped for pre-releases, which is expected.

## 6. Isolated crate tags (pre-releases used from Rust)

Pre-releases are not on crates.io. Rust consumers patch to per-crate tags, which no
workflow creates. Ask whether this release needs them, and compare with the tags the
previous one got:

```bash
git ls-remote --tags origin | grep -E 'crate-ledger|crate-onchain|zswap|onchain-(vm|state)|storage|coin-structure|transient-crypto'
```

`scripts/isolate.py <crate>-<version>` makes one tag. It commits, tags, **pushes**,
then runs `git reset --hard`, so it needs a clean tree checked out at the release tag
and approval for each tag. It adds the `crate-` prefix for `ledger` and
`onchain-runtime` itself.

## Failure lookup

| Symptom | Cause | Fix |
| --- | --- | --- |
| `unexpected character '.' after patch version number` | Epoch in the `versions` input | Use the crate version |
| Prepare PR has the wrong version in its name | `ledger-wasm` was not in the input | Close it, delete the branch, re-run with `ledger-wasm` |
| Prepare fails with "a pull request … already exists" | Re-run onto an open PR | The commit landed; ignore the red run |
| Versions are lower than the last release | The previous release PR was never merged back | Merge it, then prepare again |
| Publish seems stuck at `publish-npm` | Waiting for the second approval | Approve the "Publish npm packages" run |
| npm run fails with "does not provide attribute … zkir-wasm" | It ran the default branch's `publish.yml` | Dispatch `publish.yml` with `packages=ledger` and the main run's ID, then re-run the failed jobs (step 4) |
| `already exists`, skipping build or tag | That version was released before | Bump the version |

For a failed job, `gh run view <run-id> --log-failed` shows the error. The
`VERSIONS:` line in the "Bump crate versions" step shows the input that was used.
