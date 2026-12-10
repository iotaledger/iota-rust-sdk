// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use crate::{network, test_client};

#[tokio::test]
async fn test_checkpoint_query() {
    let client = test_client();
    client
        .checkpoint()
        .await
        .map_err(|e| {
            format!(
                "Checkpoint query failed for {} network: Error: {e}",
                network()
            )
        })
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn test_checkpoints_query() {
    let client = test_client();
    let cs = client
        .checkpoints()
        .await
        .map_err(|e| {
            format!(
                "Checkpoints query failed for {} network: Error {e}",
                network()
            )
        })
        .unwrap();

    assert!(
        !cs.is_empty(),
        "Checkpoints query returned no data for {} network",
        network()
    );
}

#[tokio::test]
async fn test_latest_checkpoint_sequence_number_query() {
    let client = test_client();
    client
        .latest_checkpoint_sequence_number()
        .await
        .map_err(|e| {
            format!(
                "Latest checkpoint sequence number query failed for {} network: Error {e}",
                network()
            )
        })
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn test_total_transaction_blocks() {
    let client = test_client();
    let total_transaction_blocks = client
        .total_transaction_blocks()
        .await
        .map_err(|e| {
            format!(
                "Total transaction blocks query failed for {} network. Error: {e}",
                network()
            )
        })
        .unwrap()
        .unwrap();
    assert!(total_transaction_blocks > 0);

    let checkpoint_sequence_number = client
        .latest_checkpoint_sequence_number()
        .await
        .map_err(|e| {
            format!(
                "Latest checkpoint sequence number query failed for {} network. Error: {e}",
                network()
            )
        })
        .unwrap()
        .unwrap();
    let total_transaction_blocks_by_sequence_number = client
        .total_transaction_blocks_by_sequence_number(checkpoint_sequence_number)
        .await
        .unwrap()
        .unwrap();
    assert!(
        total_transaction_blocks_by_sequence_number >= total_transaction_blocks,
        "expected at least {total_transaction_blocks} transaction blocks, found {total_transaction_blocks_by_sequence_number}"
    );

    let checkpoint = client
        .checkpoint_by_sequence_number(checkpoint_sequence_number)
        .await
        .unwrap()
        .unwrap();

    let total_transaction_blocks_by_digest = client
        .total_transaction_blocks_by_digest(checkpoint.digest())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        total_transaction_blocks_by_sequence_number,
        total_transaction_blocks_by_digest
    );
}
