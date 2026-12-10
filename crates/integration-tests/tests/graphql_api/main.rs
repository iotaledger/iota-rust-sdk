// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Queries of the GraphQL client against a running network, selected by the `NETWORK` environment
//! variable: `mainnet`, `testnet`, `devnet`, `local` (the default) or a GraphQL URL.

mod balance;
mod checkpoints;
mod client;
mod coins;
mod dynamic_fields;
mod epochs;
mod events;
mod move_objects;
mod network;
mod objects;
mod package;
mod transactions;

use iota_graphql_client::GraphQLClient;

fn network() -> String {
    std::env::var("NETWORK").unwrap_or_else(|_| "local".to_string())
}

fn test_client() -> GraphQLClient {
    let network = network();
    match network.as_str() {
        "mainnet" => GraphQLClient::new_mainnet().unwrap(),
        "testnet" => GraphQLClient::new_testnet().unwrap(),
        "devnet" => GraphQLClient::new_devnet().unwrap(),
        "local" => GraphQLClient::new_localnet().unwrap(),
        _ => GraphQLClient::new(&network).expect("Invalid network URL: {network}"),
    }
}
