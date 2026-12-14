// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use iota_types::ObjectId;

use crate::{network, test_client};

#[tokio::test]
async fn test_objects_query() {
    let client = test_client();
    let objects = client
        .objects()
        .await
        .map_err(|e| format!("Objects query failed for {} network: Error {e}", network()))
        .unwrap();
    assert!(
        !objects.is_empty(),
        "Objects query returned no data for {} network",
        network()
    );
}

#[tokio::test]
async fn test_object_query() {
    let client = test_client();
    client
        .object(ObjectId::SYSTEM_STATE)
        .await
        .map_err(|e| format!("Object query failed for {} network: Error {e}", network()))
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn test_object_bcs_query() {
    let client = test_client();
    client
        .object_bcs(ObjectId::SYSTEM_STATE)
        .await
        .map_err(|e| {
            format!(
                "Object bcs query failed for {} network: Error {e}",
                network()
            )
        })
        .unwrap()
        .unwrap();
}
