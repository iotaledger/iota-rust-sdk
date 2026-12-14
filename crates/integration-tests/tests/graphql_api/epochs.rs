// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use crate::{network, test_client};

#[tokio::test]
async fn test_epoch_query() {
    let client = test_client();
    client
        .epoch()
        .await
        .map_err(|e| format!("Epoch query failed for {} network: Error {e}", network()))
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn test_epoch_total_checkpoints_query() {
    let client = test_client();
    client
        .epoch_total_checkpoints()
        .await
        .map_err(|e| {
            format!(
                "Epoch total checkpoints query failed for {} network: Error {e}",
                network()
            )
        })
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn test_epoch_total_transaction_blocks_query() {
    let client = test_client();
    client
        .epoch_total_transaction_blocks()
        .await
        .map_err(|e| {
            format!(
                "Epoch total transaction blocks query failed for {} network: Error {e}",
                network()
            )
        })
        .unwrap();
}
