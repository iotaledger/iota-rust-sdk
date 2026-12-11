// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use iota_graphql_client::{GraphQLError, query_types::Feature};
use serde_json::json;

use crate::{forward, graphql_client};

#[tokio::test]
async fn service_config_holds_the_page_sizes() {
    let client = graphql_client();
    let config = client.service_config().await.unwrap();

    assert!(config.default_page_size > 0);
    assert!(config.default_page_size <= config.max_page_size);
    assert_eq!(client.max_page_size().await.unwrap(), config.max_page_size);
    // The tests of coins and dynamic fields rely on these.
    assert!(config.supports_feature(Feature::Coins));
    assert!(config.supports_feature(Feature::DynamicFields));
}

#[tokio::test]
async fn page_beyond_the_max_page_size_is_rejected() {
    let client = graphql_client();
    let max_page_size = client.max_page_size().await.unwrap();

    let error = client
        .checkpoints()
        .pagination(forward(max_page_size + 1, None))
        .await
        .unwrap_err();
    let GraphQLError::Query(errors) = &error else {
        panic!("unexpected error: {error}");
    };
    assert_eq!(errors.len(), 1);
    assert!(
        errors[0].message.contains("exceeds max"),
        "unexpected message: {}",
        errors[0].message
    );
}

#[tokio::test]
async fn run_query_from_json_returns_the_data() {
    let client = graphql_client();
    let chain_id = client.chain_id().await.unwrap();

    let query = json!({
        "query": "query ($n: UInt53) { chainIdentifier checkpoint(id: { sequenceNumber: $n }) { sequenceNumber } }",
        "variables": { "n": 0 },
    });
    let serde_json::Value::Object(query) = query else {
        unreachable!()
    };
    let data = client.run_query_from_json(query).await.unwrap();
    assert_eq!(
        data,
        json!({ "chainIdentifier": chain_id, "checkpoint": { "sequenceNumber": 0 } })
    );
}

#[tokio::test]
async fn run_query_from_json_returns_the_server_errors() {
    let query = json!({ "query": "{ unknownField }" });
    let serde_json::Value::Object(query) = query else {
        unreachable!()
    };
    let error = graphql_client()
        .run_query_from_json(query)
        .await
        .unwrap_err();
    let GraphQLError::Query(errors) = &error else {
        panic!("unexpected error: {error}");
    };
    assert!(
        errors[0].message.contains("unknownField"),
        "unexpected message: {}",
        errors[0].message
    );
}
