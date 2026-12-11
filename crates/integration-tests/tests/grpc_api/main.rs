// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Calls of the gRPC client against a running network, selected by the `NETWORK` environment
//! variable: `mainnet`, `testnet`, `devnet` or `local` (the default).
//!
//! Expected values come from the GraphQL client, the faucet, or transactions built and executed
//! through the GraphQL client, so the gRPC client is never the source of what it is checked
//! against. Tests that need the faucet only run on localnet.

mod checkpoints;
mod coins;
mod dynamic_fields;
mod epochs;
mod execution;
mod network;
mod objects;
mod package;
mod staking;
mod transaction_builder;
mod transactions;

use std::time::Duration;

use integration_tests::{
    Account, PublishedPackage, assert_success, created, graphql_client, is_localnet, network,
};
use iota_graphql_client::{Direction, PaginationFilter};
use iota_grpc_client::{GrpcClient, read_mask_fields::ServiceInfoField};
use iota_transaction_builder::WaitForTransaction;
use iota_types::{CheckpointSequenceNumber, SignedTransaction, TransactionDigest};

/// The client under test.
fn grpc_client() -> GrpcClient {
    match network().as_str() {
        "mainnet" => GrpcClient::new_mainnet(),
        "testnet" => GrpcClient::new_testnet(),
        "devnet" => GrpcClient::new_devnet(),
        "local" => GrpcClient::new_localnet(),
        other => panic!("unsupported network {other}: these tests need a named network"),
    }
    .unwrap()
}

/// Wait until the gRPC node has executed `checkpoint`, which GraphQL already reported.
///
/// The two clients may be served by different nodes, so the gRPC node can briefly trail GraphQL.
async fn wait_for_grpc_checkpoint(client: &GrpcClient, checkpoint: CheckpointSequenceNumber) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let executed = client
                .service_info()
                .read_mask(ServiceInfoField::EXECUTED_CHECKPOINT_HEIGHT)
                .await
                .unwrap()
                .into_inner()
                .checkpoint_executed()
                .unwrap();
            if executed >= checkpoint {
                return;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the gRPC node did not reach checkpoint {checkpoint}"));
}

/// The `count` most recent transactions GraphQL serves, oldest first.
///
/// Recent ones, as the node under test may have pruned old transactions and their objects.
async fn recent_transactions(count: i32) -> Vec<SignedTransaction> {
    let page = graphql_client()
        .transactions()
        .pagination(PaginationFilter {
            direction: Direction::Backward,
            cursor: None,
            limit: Some(count),
        })
        .await
        .unwrap();
    assert!(!page.is_empty(), "GraphQL has no transactions");
    page.data().to_vec()
}

/// Wait until GraphQL serves `digest` as finalized.
async fn wait_for_graphql(digest: TransactionDigest) {
    graphql_client()
        .wait_for_transaction(digest, WaitForTransaction::Finalized)
        .timeout(Duration::from_secs(60))
        .await
        .unwrap();
}
