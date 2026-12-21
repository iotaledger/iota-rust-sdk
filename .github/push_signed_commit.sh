#!/usr/bin/env bash
set -euo pipefail

# Usage: push_signed_commit.sh <repository> <message> [<tag>]
#
# Commits the changes staged in the current checkout onto its branch on
# <repository> (`owner/name`) through the GitHub API, then tags the commit with
# the annotated tag <tag> if given. Uses the token in GH_TOKEN: with a GitHub
# App token, GitHub signs the commit.

REPO=$1
MESSAGE=$2
TAG=${3:-}
BRANCH=$(git symbolic-ref --short HEAD)
PARENT=$(git rev-parse HEAD)

if git diff --cached --quiet; then
    echo "Nothing staged to commit" >&2
    exit 1
fi

ENTRIES=$(mktemp)
while IFS= read -r -d '' meta && IFS= read -r -d '' path; do
    read -r old_mode mode _ sha status <<< "${meta#:}"
    if [[ "$status" == D ]]; then
        jq -n --arg path "$path" --arg mode "$old_mode" '{path: $path, mode: $mode, type: "blob", sha: null}'
    else
        git cat-file blob "$sha" | base64 -w0 | jq -Rs '{content: ., encoding: "base64"}' \
            | gh api "repos/$REPO/git/blobs" --input - --silent
        jq -n --arg path "$path" --arg mode "$mode" --arg sha "$sha" '{path: $path, mode: $mode, type: "blob", sha: $sha}'
    fi
done < <(git diff --cached --raw --no-abbrev --no-renames -z) | jq -s . > "$ENTRIES"

TREE=$(jq -n --arg base "$(git rev-parse "HEAD^{tree}")" --slurpfile tree "$ENTRIES" '{base_tree: $base, tree: $tree[0]}' \
    | gh api "repos/$REPO/git/trees" --input - --jq .sha)
if [[ "$TREE" != "$(git write-tree)" ]]; then
    echo "The tree created on $REPO ($TREE) differs from the staged one" >&2
    exit 1
fi

COMMIT=$(jq -n --arg message "$MESSAGE" --arg tree "$TREE" --arg parent "$PARENT" '{message: $message, tree: $tree, parents: [$parent]}' \
    | gh api "repos/$REPO/git/commits" --input - --jq .sha)
gh api -X PATCH "repos/$REPO/git/refs/heads/$BRANCH" -f sha="$COMMIT" --silent
echo "Pushed $COMMIT to $REPO@$BRANCH"

if [[ -n "$TAG" ]]; then
    TAG_OBJECT=$(gh api "repos/$REPO/git/tags" -f tag="$TAG" -f message="$TAG" -f object="$COMMIT" -f type=commit --jq .sha)
    gh api "repos/$REPO/git/refs" -f ref="refs/tags/$TAG" -f sha="$TAG_OBJECT" --silent
    echo "Tagged $COMMIT as $TAG"
fi
