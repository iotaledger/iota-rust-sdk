#!/usr/bin/env bash
set -euo pipefail

# Usage: bump_binding.sh <package> <level> <version> <commit-to>
#
# Bumps the version of a binding package by <level>, or sets it to <version>
# when that is not empty, and writes the changelog entry of the commits up to
# <commit-to>. Prints the new version.
#
# C#, Go and Swift are bumped from their latest release tag, the others from
# their version file.

PACKAGE=$1
LEVEL=$2
VERSION_OVERRIDE=$3
COMMIT_TO=$4

cd "$(git rev-parse --show-toplevel)"
source .github/bump_version.sh

git fetch --tags --quiet

# The version of the package's latest release tag, or 0.0.0 when it has none.
latest_tag_version() {
    # versionsort.suffix makes a pre-release sort before its final release, e.g. v1.0.0-rc.2 before v1.0.0
    local tag
    tag=$(git -c versionsort.suffix=- tag -l "$PACKAGE-v*" --sort=-v:refname | head -n 1)
    if [ -z "$tag" ]; then
        echo "0.0.0"
    else
        echo "${tag#"$PACKAGE-v"}"
    fi
}

new_version() {
    if [ -n "$VERSION_OVERRIDE" ]; then
        echo "$VERSION_OVERRIDE"
    else
        bump_semver "$1" "$LEVEL"
    fi
}

# Replaces <old> by <new> in <file>, failing when <old> isn't there, so that a
# version line that can't be read fails the bump instead of leaving the file as is.
# BSD and GNU sed take different `-i` arguments.
replace() {
    sed -i.bak "s/$2/$3/" "$1"
    if [ "${2#^}" != "$3" ] && cmp -s "$1" "$1.bak"; then
        rm "$1.bak"
        echo "No match for \`$2\` in $1" >&2
        exit 1
    fi
    rm "$1.bak"
}

case "$PACKAGE" in
    iota-csharp-sdk)
        ROOT=bindings/csharp
        CURRENT=$(latest_tag_version)
        NEW_VERSION=$(new_version "$CURRENT")
        CONFIG="$ROOT/src/IotaSdk/IotaSdk.csproj"
        IN_FILE=$(sed -nr 's|.*<PackageVersion>(.*)</PackageVersion>.*|\1|p' "$CONFIG")
        replace "$CONFIG" "<PackageVersion>$IN_FILE<\/PackageVersion>" "<PackageVersion>$NEW_VERSION<\/PackageVersion>"
        ;;
    iota-go-sdk)
        # The version lives in the changelog only
        ROOT=bindings/go
        CURRENT=$(latest_tag_version)
        NEW_VERSION=$(new_version "$CURRENT")
        ;;
    iota-kotlin-sdk)
        ROOT=bindings/kotlin
        CONFIG="$ROOT/build.gradle.kts"
        CURRENT=$(sed -nr 's|^version = "(.*)"|\1|p' "$CONFIG")
        NEW_VERSION=$(new_version "$CURRENT")
        replace "$CONFIG" "^version = \"$CURRENT\"" "version = \"$NEW_VERSION\""
        ;;
    iota-python-sdk)
        ROOT=bindings/python
        CONFIG="$ROOT/src/pyproject.toml"
        CURRENT_PEP440=$(sed -nr 's|^version = "(.*)"|\1|p' "$CONFIG")
        CURRENT=$(pep440_to_semver "$CURRENT_PEP440")
        NEW_VERSION=$(new_version "$CURRENT")
        NEW_PEP440=$(semver_to_pep440 "$NEW_VERSION")
        replace "$CONFIG" "^version = \"$CURRENT_PEP440\"" "version = \"$NEW_PEP440\""
        ;;
    iota-swift-sdk)
        # The version lives in the changelog only
        ROOT=bindings/swift
        CURRENT=$(latest_tag_version)
        NEW_VERSION=$(new_version "$CURRENT")
        ;;
    iota-wasm-sdk)
        ROOT=bindings/wasm
        # package.json is the npm source of truth
        CURRENT=$(cd "$ROOT" && npm pkg get version | tr -d '"')
        NEW_VERSION=$(new_version "$CURRENT")
        (cd "$ROOT" && npm version "$NEW_VERSION" --no-git-tag-version --allow-same-version > /dev/null)
        ;;
    *)
        echo "Unknown binding package: $PACKAGE" >&2
        exit 1
        ;;
esac

echo "Bumped $PACKAGE to $NEW_VERSION" >&2
./.github/gen_changelog.sh "$PACKAGE" "$ROOT" "$COMMIT_TO" "$NEW_VERSION" true >&2
echo "$NEW_VERSION"
