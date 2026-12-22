// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use futures::StreamExt;
use iota_types::{CheckpointDigest, CheckpointSummary};

use crate::{backward, collect, forward, graphql_client};

/// Far more checkpoints than a network produces while a test runs.
const FAR_AHEAD: u64 = 1_000_000_000;

fn sequence_numbers(checkpoints: &[CheckpointSummary]) -> Vec<u64> {
    checkpoints.iter().map(|c| c.sequence_number).collect()
}

/// A checkpoint a few behind the latest one, so that a query that ignores which checkpoint it is
/// asked for returns another.
async fn past_checkpoint() -> CheckpointSummary {
    let client = graphql_client();
    let latest = client
        .latest_checkpoint_sequence_number()
        .await
        .unwrap()
        .unwrap();
    let sequence_number = latest - 3;
    let checkpoint = client
        .checkpoint_by_sequence_number(sequence_number)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(checkpoint.sequence_number, sequence_number);
    checkpoint
}

#[tokio::test]
async fn checkpoint_by_digest_is_the_one_by_sequence_number() {
    let checkpoint = past_checkpoint().await;

    // The digest is hashed locally from the summary, so finding the same checkpoint under it also
    // checks that the summary was decoded faithfully.
    let by_digest = graphql_client()
        .checkpoint_by_digest(checkpoint.digest())
        .await
        .unwrap();
    assert_eq!(by_digest, Some(checkpoint));
}

#[tokio::test]
async fn latest_checkpoint_sequence_number_keeps_up_with_the_latest_checkpoint() {
    let client = graphql_client();
    let before = client.checkpoint().await.unwrap().unwrap().sequence_number;
    let latest = client
        .latest_checkpoint_sequence_number()
        .await
        .unwrap()
        .unwrap();
    let after = client.checkpoint().await.unwrap().unwrap().sequence_number;
    assert!(
        (before..=after).contains(&latest),
        "{latest} is not within {before}..={after}"
    );
}

#[tokio::test]
async fn unknown_checkpoint_is_none() {
    let client = graphql_client();
    let latest = client
        .latest_checkpoint_sequence_number()
        .await
        .unwrap()
        .unwrap();
    let ahead = latest + FAR_AHEAD;
    let digest = CheckpointDigest::random();

    assert_eq!(
        client.checkpoint_by_sequence_number(ahead).await.unwrap(),
        None
    );
    assert_eq!(client.checkpoint_by_digest(digest).await.unwrap(), None);
    assert_eq!(
        client
            .total_transaction_blocks_by_sequence_number(ahead)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        client
            .total_transaction_blocks_by_digest(digest)
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn checkpoints_link_to_their_predecessor() {
    let checkpoints = graphql_client()
        .checkpoints()
        .pagination(backward(5, None))
        .await
        .unwrap()
        .into_parts()
        .1;
    assert!(checkpoints.len() > 1, "expected several checkpoints");

    // A backward page still lists its checkpoints oldest first.
    for pair in checkpoints.windows(2) {
        let (previous, next) = (&pair[0], &pair[1]);
        assert_eq!(next.sequence_number, previous.sequence_number + 1);
        assert_eq!(next.previous_digest, Some(previous.digest()));
        assert!(next.network_total_transactions >= previous.network_total_transactions);
        assert!(next.timestamp_ms >= previous.timestamp_ms);
    }
}

#[tokio::test]
async fn checkpoints_paginate_in_both_directions() {
    let client = graphql_client();

    let first = client
        .checkpoints()
        .pagination(forward(2, None))
        .await
        .unwrap();
    let start = first.data()[0].sequence_number;
    assert_eq!(sequence_numbers(first.data()), [start, start + 1]);
    assert!(first.page_info().has_next_page);
    assert!(!first.page_info().has_previous_page);

    let second = client
        .checkpoints()
        .pagination(forward(2, first.page_info().end_cursor.clone()))
        .await
        .unwrap();
    assert_eq!(sequence_numbers(second.data()), [start + 2, start + 3]);
    assert!(second.page_info().has_previous_page);

    // Paging backward from the second page leads to the first one again.
    let back = client
        .checkpoints()
        .pagination(backward(2, second.page_info().start_cursor.clone()))
        .await
        .unwrap();
    assert_eq!(sequence_numbers(back.data()), [start, start + 1]);
    assert!(back.page_info().has_next_page);

    let last = client
        .checkpoints()
        .pagination(backward(2, None))
        .await
        .unwrap();
    assert!(!last.page_info().has_next_page);
    assert!(last.page_info().has_previous_page);
    let numbers = sequence_numbers(last.data());
    assert_eq!(numbers[1], numbers[0] + 1);
    assert!(numbers[0] > start + 1);
}

#[tokio::test]
async fn checkpoints_stream_follows_the_pages() {
    let client = graphql_client();

    // The stream fetches pages of two and crosses three of them.
    let streamed = collect(
        client
            .checkpoints()
            .pagination(forward(2, None))
            .stream()
            .take(5),
    )
    .await;
    let start = streamed[0].sequence_number;
    assert_eq!(
        sequence_numbers(&streamed),
        (start..start + 5).collect::<Vec<_>>()
    );

    // It starts after the pagination's cursor.
    let first = client
        .checkpoints()
        .pagination(forward(2, None))
        .await
        .unwrap();
    let resumed = collect(
        client
            .checkpoints()
            .pagination(forward(2, first.page_info().end_cursor.clone()))
            .stream()
            .take(3),
    )
    .await;
    assert_eq!(
        sequence_numbers(&resumed),
        [start + 2, start + 3, start + 4]
    );
    assert_eq!(resumed, streamed[2..]);

    // Backward, it yields the newest checkpoint first, across pages too.
    let newest = collect(
        client
            .checkpoints()
            .pagination(backward(2, None))
            .stream()
            .take(5),
    )
    .await;
    let latest = newest[0].sequence_number;
    assert_eq!(
        sequence_numbers(&newest),
        (latest - 4..=latest).rev().collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn checkpoints_default_to_the_max_page_size() {
    let client = graphql_client();
    let max_page_size = client.max_page_size().await.unwrap();
    let page = client.checkpoints().await.unwrap();
    // Any network under test has produced more than a page of checkpoints.
    assert_eq!(page.data().len(), max_page_size as usize);
    assert!(page.page_info().has_next_page);
}

#[tokio::test]
async fn total_transaction_blocks_match_the_checkpoint() {
    let client = graphql_client();
    let checkpoint = past_checkpoint().await;
    let expected = Some(checkpoint.network_total_transactions);

    assert_eq!(
        client
            .total_transaction_blocks_by_sequence_number(checkpoint.sequence_number)
            .await
            .unwrap(),
        expected
    );
    assert_eq!(
        client
            .total_transaction_blocks_by_digest(checkpoint.digest())
            .await
            .unwrap(),
        expected
    );
    // Every checkpoint adds at least the transaction that closes its consensus round.
    let latest = client.total_transaction_blocks().await.unwrap().unwrap();
    assert!(latest > checkpoint.network_total_transactions);
}
