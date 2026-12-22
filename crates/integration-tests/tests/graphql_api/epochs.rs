// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use futures::StreamExt;
use iota_types::CheckpointSummary;

use crate::{backward, graphql_client, is_localnet};

/// Far more epochs than a network goes through while a test runs.
const FAR_AHEAD: u64 = 1_000_000;

#[tokio::test]
async fn epoch_defaults_to_the_epoch_of_the_latest_checkpoint() {
    let client = graphql_client();
    // The epoch may change between the queries, so read the checkpoint on both sides.
    let before = client.checkpoint().await.unwrap().unwrap().epoch;
    let epoch = client.epoch().await.unwrap().unwrap();
    let after = client.checkpoint().await.unwrap().unwrap().epoch;
    assert!(
        (before..=after).contains(&epoch.epoch_id),
        "epoch {} is not within {before}..={after}",
        epoch.epoch_id
    );
    assert!(epoch.reference_gas_price.is_some());
    assert!(epoch.protocol_configs.is_some());

    let by_number = client
        .epoch()
        .epoch_number(epoch.epoch_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(by_number.epoch_id, epoch.epoch_id);
    assert_eq!(by_number.start_timestamp.0, epoch.start_timestamp.0);
}

#[tokio::test]
async fn unknown_epoch_is_none() {
    let client = graphql_client();
    let unknown = client.epoch().await.unwrap().unwrap().epoch_id + FAR_AHEAD;

    assert!(
        client
            .epoch()
            .epoch_number(unknown)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        client
            .epoch_total_checkpoints()
            .epoch_number(unknown)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        client
            .epoch_total_transaction_blocks()
            .epoch_number(unknown)
            .await
            .unwrap(),
        None
    );
}

/// The checkpoint closing `epoch` and the one closing the epoch before it, found by walking the
/// checkpoints back from the latest one.
async fn closing_checkpoints(epoch: u64) -> (CheckpointSummary, CheckpointSummary) {
    let mut stream = graphql_client()
        .checkpoints()
        .pagination(backward(50, None))
        .stream();
    let mut closing = None;
    while let Some(checkpoint) = stream.next().await {
        let checkpoint = checkpoint.unwrap();
        if checkpoint.end_of_epoch_data.is_none() {
            continue;
        }
        if checkpoint.epoch == epoch {
            closing = Some(checkpoint);
        } else if checkpoint.epoch + 1 == epoch {
            return (closing.expect("the epoch has not ended"), checkpoint);
        }
    }
    panic!("the checkpoint closing epoch {} was not found", epoch - 1);
}

#[tokio::test]
async fn past_epoch_totals_match_its_checkpoints() {
    // Walking a whole epoch of checkpoints is only quick on localnet, where epochs are short.
    if !is_localnet() {
        return;
    }
    let client = graphql_client();
    let current = client.epoch().await.unwrap().unwrap().epoch_id;
    // The first epoch has no closing checkpoint before it to count from.
    let Some(past) = current.checked_sub(1).filter(|past| *past > 0) else {
        return;
    };
    let (last, previous_last) = closing_checkpoints(past).await;

    let epoch = client.epoch().epoch_number(past).await.unwrap().unwrap();
    assert_eq!(epoch.epoch_id, past);
    assert!(epoch.end_timestamp.is_some());
    assert_eq!(
        epoch.total_checkpoints,
        Some(last.sequence_number - previous_last.sequence_number)
    );
    assert_eq!(
        client
            .epoch_total_checkpoints()
            .epoch_number(past)
            .await
            .unwrap(),
        epoch.total_checkpoints
    );

    let transactions = last.network_total_transactions - previous_last.network_total_transactions;
    assert_eq!(epoch.total_transactions, Some(transactions));
    assert_eq!(
        client
            .epoch_total_transaction_blocks()
            .epoch_number(past)
            .await
            .unwrap(),
        Some(transactions)
    );
}

#[tokio::test]
async fn epoch_totals_default_to_the_latest_epoch() {
    let client = graphql_client();
    // The counts only compare if every query reads the same epoch, so start over when it changes.
    for _ in 0..10 {
        let before = client.epoch().await.unwrap().unwrap();
        let total_checkpoints = client.epoch_total_checkpoints().await.unwrap();
        let total_transactions = client.epoch_total_transaction_blocks().await.unwrap();
        let transactions_by_number = client
            .epoch_total_transaction_blocks()
            .epoch_number(before.epoch_id)
            .await
            .unwrap();
        let after = client.epoch().await.unwrap().unwrap();
        if before.epoch_id != after.epoch_id {
            continue;
        }

        // The checkpoints so far are counted while the epoch runs.
        let (low, high) = (before.total_checkpoints, after.total_checkpoints);
        assert!(
            (low..=high).contains(&total_checkpoints),
            "{total_checkpoints:?} is not within {low:?}..={high:?}"
        );
        assert_eq!(total_transactions, transactions_by_number);
        return;
    }
    panic!("the epoch changed during every attempt");
}
