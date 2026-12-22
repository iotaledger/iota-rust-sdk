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
  `go kotlin python swift wasm` by default, or `none`. No binding is released
  when no crate is, unless overridden.

The workflow bumps each package the way the pre-publish workflow does
(`cargo release version` for crates, `.github/bump_binding.sh` for bindings),
writes its changelog entry, and opens a PR from `release/round/<date>`. A new
run replaces the PR of an earlier one.

On that PR, the **Release check** workflow fails if a version the PR sets is
already released: it has a tag, or the crate has it on crates.io. It then runs
`cargo package` once on all the crates whose version changed, which verifies
each against the others' unpublished versions through a local registry. To
change a version, edit it and the matching `CHANGELOG.md` header; for a crate,
`cargo release version <version> -p <crate> --execute` also updates its
requirement in the root `Cargo.toml`.

## After the merge

`release.yml` releases every package whose version the round's branch changed,
or the package a single-package release PR's branch names, at its version in the
merged commit:

1. It publishes the crates with `cargo release publish`, which goes in
   dependency order and skips versions already on crates.io.
2. It creates a GitHub release and tag for every crate on crates.io, also after
   a failed publish.
3. Once every crate is published and released, it creates the binding releases
   with the GitHub App token, so that each runs its `*_publish.yml`. A failed
   crate publish holds the bindings back.
4. Once the crates are published, it pins the latest releases in iota with
   `scripts/update_rust_sdk.sh` and opens a PR there from
   `chore/update-iota-rust-sdk`, or replaces that PR's changes if it's still
   open. Nothing is opened when iota already uses them.

## If something fails

- **CI red on the round PR:** fix on `develop` and run the round again; it
  replaces the PR.
- **`release.yml` fails, no code fix needed** (e.g. a registry timeout): re-run
  it; it skips the crates already on crates.io and the packages that already
  have a release, and releases the bindings it held back.
- **A binding's publish fails, no code fix needed:** re-run its
  `*_publish.yml`.
- **The iota update fails after the crates are published:** a re-run skips it,
  as nothing is left to publish; run `scripts/update_rust_sdk.sh` in iota and
  open the PR by hand.
- **A crate publish fails and needs a code fix:** fix on `develop` and run a
  new round. A crate that didn't publish has no tag, so `make release-status`
  reports it as due and the round gives it the next version. The round also
  bumps the held-back bindings again. C#, Go and Swift bump from their latest
  tag, so they can land on the held-back version; the round then stops until
  they're overridden with a later version.
- **A binding's publish fails and needs a code fix:** fix on `develop` and run
  a new round. The binding has its tag; add it as an override if no crate is
  due.

## Running the script

```bash
# Bump the due crates and the bindings in the working tree, print the PR body.
# Needs cargo-release and git-cliff.
python3 scripts/release_round/release_round.py bump --level minor --overrides "iota-sdk-crypto=patch"

# The packages whose version changed since a revision, as `<package> <version>`.
python3 scripts/release_round/release_round.py pending --base origin/develop

# The crates among those packages that aren't on crates.io yet.
python3 scripts/release_round/release_round.py pending --base origin/develop | python3 scripts/release_round/release_round.py unpublished
```

Requires Python 3.11+.
