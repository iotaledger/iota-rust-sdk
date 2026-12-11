// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use crate::{network, test_client};

#[tokio::test]
async fn test_chain_id() {
    let client = test_client();
    let chain_id = client.chain_id().await.unwrap();
    assert!(!chain_id.is_empty());
}

#[tokio::test]
async fn test_reference_gas_price_query() {
    let client = test_client();
    client
        .reference_gas_price()
        .await
        .map_err(|e| {
            format!(
                "Reference gas price query failed for {} network: Error: {e}",
                network()
            )
        })
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn test_protocol_config_query() {
    let client = test_client();
    client
        .protocol_config()
        .await
        .map_err(|e| {
            format!(
                "Protocol config query failed for {} network: Error: {e}",
                network()
            )
        })
        .unwrap();

    // test specific version
    let pc = client
        .protocol_config()
        .version(50)
        .await
        .map_err(|e| {
            format!(
                "Protocol config query failed for {} network: Error: {e}",
                network()
            )
        })
        .unwrap();
    assert_eq!(
        pc.protocol_version,
        50,
        "Protocol version query mismatch for {} network. Expected: 50, received: {}",
        network(),
        pc.protocol_version
    );
}

#[tokio::test]
async fn test_active_validators() {
    let client = test_client();
    let av = client
        .active_validators()
        .await
        .map_err(|e| {
            format!(
                "Active validators query failed for {} network: Error: {e}",
                network()
            )
        })
        .unwrap();

    assert!(
        !av.is_empty(),
        "Active validators query returned no data for {} network",
        network()
    );
}
