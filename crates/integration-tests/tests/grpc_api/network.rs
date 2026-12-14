// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use crate::{graphql_client, grpc_client, wait_for_grpc_checkpoint};

#[tokio::test]
async fn service_info_matches_graphql() {
    let graphql = graphql_client();
    let chain_id = graphql.chain_id().await.unwrap();
    let epoch = graphql.epoch().await.unwrap().unwrap().epoch_id;
    let checkpoint = graphql
        .latest_checkpoint_sequence_number()
        .await
        .unwrap()
        .unwrap();

    let client = grpc_client();
    wait_for_grpc_checkpoint(&client, checkpoint).await;
    let info = client.service_info().await.unwrap().into_inner();

    // GraphQL names the chain by the first four bytes of the genesis checkpoint digest.
    let genesis = info.chain_identifier().unwrap();
    let short: String = genesis.bytes()[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(short, chain_id);

    assert!(info.epoch_id().unwrap() >= epoch);
    assert!(info.checkpoint_executed().unwrap() >= checkpoint);
    assert!(info.checkpoint_lowest().unwrap() <= checkpoint);
    assert!(info.checkpoint_objects_lowest().unwrap() <= checkpoint);
}

#[tokio::test]
async fn health_reports_the_executed_checkpoint() {
    let checkpoint = graphql_client()
        .latest_checkpoint_sequence_number()
        .await
        .unwrap()
        .unwrap();
    let client = grpc_client();
    wait_for_grpc_checkpoint(&client, checkpoint).await;

    let health = client
        .health()
        .threshold_ms(60_000)
        .await
        .unwrap()
        .into_inner();
    assert!(health.executed_checkpoint_height.unwrap() >= checkpoint);
}
