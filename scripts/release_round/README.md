# Release Round

Releases every crate `make release-status` reports as due, and the bindings,
through one PR. Run the **Release round** workflow
(`.github/workflows/release_round.yml`) from `develop`:

- `level`: the bump of every package, `minor` by default. A crate marked
  `RELEASE (minor)` gets at least a minor bump.
- `overrides`: space-separated `<package>=<level or version>`, e.g.
  `iota-sdk-move-types=major iota-python-sdk=3.0.0`. An override also adds a
  package that isn't due.
- `bindings`: the bindings released along with the crates,
  `go kotlin python swift wasm` by default, or `none`. C# is released only when
  listed here or overridden, and no binding is released when no crate is,
  unless overridden.

The workflow bumps each package the way the pre-publish workflow does
(`cargo release version` for crates, `.github/bump_binding.sh` for bindings),
writes its changelog entry, and opens a PR from `release/round/<date>`. A new
run replaces the PR of an earlier one.

On that PR, the **Release check** workflow runs `cargo package` on all the
crates whose version changed at once, which verifies each against the others'
unpublished versions through a local registry. To change a version, edit it and
the matching `CHANGELOG.md` header; for a crate,
`cargo release version <version> -p <crate> --execute` also updates its
requirement in the root `Cargo.toml`.

## After the merge

- `release.yml` creates a draft release for every package whose version the PR
  changed.
- Publishing a crate's draft publishes, in dependency order, every crate whose
  release is published, skipping versions already on crates.io. A crate waits
  until its in-workspace dependencies are on crates.io, so the drafts can be
  published in any order.
- Publishing a binding's draft runs its `*_publish.yml`, as for a single
  release.

## If something fails

- **CI red on the round PR:** fix on `develop` and run the round again; it
  replaces the PR.
- **Draft release creation fails:** re-run `release.yml`; it skips the packages
  that already have a release.
- **A publish fails, no code fix needed** (e.g. a registry timeout): re-run the
  failed workflow. For crates, that publishes the ones still missing from
  crates.io; each binding has its own `*_publish.yml`.
- **A publish fails and needs a code fix:** leave the tags, fix on `develop` and
  run a new round; the packages that didn't publish get the next version.
  `make release-status` counts a tag as released, so add the failed packages
  the fix didn't touch as overrides.

## Running the script

```bash
# Bump the due crates and the bindings in the working tree, print the PR body.
# Needs cargo-release and git-cliff.
python3 scripts/release_round/release_round.py bump --level minor --overrides "iota-sdk-crypto=patch"

# The packages whose version changed since a revision, as `<package> <version>`.
python3 scripts/release_round/release_round.py pending --base origin/develop

# The crates the publish workflow would publish from this checkout.
python3 scripts/release_round/release_round.py publishable
```

Requires Python 3.11+.
