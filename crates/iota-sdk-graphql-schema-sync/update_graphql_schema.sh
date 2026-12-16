#!/bin/bash
# Copyright (c) 2026 IOTA Stiftung
# SPDX-License-Identifier: Apache-2.0
#
# Syncs schema.graphql with the node's development branch and mainnet.graphql with its latest
# mainnet release. With --check, fails instead of rewriting a schema that is not in sync.
set -euo pipefail

ROOT="$(dirname "$(realpath "$0")")/../.."
SCHEMAS="$ROOT/crates/iota-sdk-graphql-client-build"
NODE_SCHEMAS=$(mktemp -d)
trap 'rm -rf "$NODE_SCHEMAS"' EXIT

function fetch() {
    curl --fail --location --silent --show-error --retry 3 "$@"
}

mainnet=$(fetch https://api.github.com/repos/iotaledger/iota/releases/latest \
    | sed -n 's/^ *"tag_name": *"\([^"]*\)".*/\1/p')
status=0
for target in "develop schema.graphql" "$mainnet mainnet.graphql"; do
    read -r ref schema <<< "$target"
    echo "Syncing $schema with iotaledger/iota@$ref"
    fetch "https://raw.githubusercontent.com/iotaledger/iota/$ref/crates/iota-graphql-rpc/schema.graphql" \
        --output "$NODE_SCHEMAS/$schema"
    cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p iota-sdk-graphql-schema-sync -- \
        "$NODE_SCHEMAS/$schema" "$SCHEMAS/$schema" "$@" || status=1
done
exit $status
