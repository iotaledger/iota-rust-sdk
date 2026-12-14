#!/usr/bin/env bash
set -euo pipefail

# Usage: create_release.sh <package> <version> <target>
#
# Creates and publishes the GitHub release `<package>-v<version>` at the
# <target> commit, with the changelog since the package's previous release as
# its notes. Uses the token in GH_TOKEN.

PACKAGE=$1
VERSION=$2
TARGET=$3
TAG="$PACKAGE-v$VERSION"

if [[ "$PACKAGE" == iota-sdk* ]]; then
    ROOT="crates/$PACKAGE"
else
    # iota-<language>-sdk
    ROOT="bindings/$(echo "$PACKAGE" | sed -nr 's|iota-(.*)-sdk|\1|p')"
fi
NOTES=$(./.github/gen_changelog.sh "$PACKAGE" "$ROOT" "$TARGET" "$VERSION")

FLAGS=(--title "$TAG" --target "$TARGET" --notes "$NOTES")
if [[ "$VERSION" =~ -(alpha|beta|rc)\. ]]; then
    FLAGS+=(--prerelease)
fi
gh release create "$TAG" "${FLAGS[@]}" < /dev/null
