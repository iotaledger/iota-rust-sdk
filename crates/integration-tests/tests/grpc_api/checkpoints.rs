// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use futures::StreamExt;
use iota_grpc_client::{
    CHECKPOINT_RESPONSE_CHECKPOINT_DATA,
    read_mask_fields::{CheckpointResponseField, CheckpointResponseReadMask, TransactionField},
};
use iota_grpc_types::v1::filter::{AddressFilter, TransactionFilter};
use iota_types::CheckpointSequenceNumber;

use crate::{
    Account, graphql_client, grpc_client, is_localnet, recent_transactions,
    wait_for_grpc_checkpoint,
};

/// The latest checkpoint GraphQL serves, once the gRPC node has executed it too.
async fn shared_checkpoint() -> CheckpointSequenceNumber {
    let checkpoint = graphql_client()
        .latest_checkpoint_sequence_number()
        .await
        .unwrap()
        .unwrap();
    wait_for_grpc_checkpoint(&grpc_client(), checkpoint).await;
    checkpoint
}

#[tokio::test]
async fn checkpoint_by_sequence_number_and_digest_match_graphql() {
    let sequence_number = shared_checkpoint().await;
    let expected = graphql_client()
        .checkpoint_by_sequence_number(sequence_number)
        .await
        .unwrap()
        .unwrap();
    let client = grpc_client();

    let by_number = client
        .checkpoint_by_sequence_number(sequence_number)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(by_number.sequence_number(), sequence_number);
    assert_eq!(by_number.summary().unwrap().summary().unwrap(), expected);

    let by_digest = client
        .checkpoint_by_digest(expected.digest())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(by_digest.sequence_number(), sequence_number);
    assert_eq!(by_digest.summary().unwrap().summary().unwrap(), expected);
}

#[tokio::test]
async fn checkpoint_latest_is_not_behind_graphql() {
    let sequence_number = shared_checkpoint().await;
    let latest = grpc_client()
        .checkpoint_latest()
        .await
        .unwrap()
        .into_inner();
    assert!(latest.sequence_number() >= sequence_number);
    assert_eq!(
        latest.summary().unwrap().summary().unwrap().sequence_number,
        latest.sequence_number()
    );
}

#[tokio::test]
async fn checkpoint_data_holds_a_transaction_graphql_knows() {
    let graphql = graphql_client();
    let transaction = recent_transactions(1).await.remove(0);
    let digest = transaction.transaction.digest();
    let expected_effects = graphql.transaction_effects(digest).await.unwrap().unwrap();

    let client = grpc_client();
    let sequence_number = client
        .transactions([digest])
        .read_mask(TransactionField::CHECKPOINT)
        .await
        .unwrap()
        .into_inner()
        .remove(0)
        .unwrap()
        .checkpoint_sequence_number()
        .unwrap();
    let expected_summary = graphql
        .checkpoint_by_sequence_number(sequence_number)
        .await
        .unwrap()
        .unwrap();

    let checkpoint = client
        .checkpoint_by_sequence_number(sequence_number)
        .read_mask(CheckpointResponseReadMask::from(
            CHECKPOINT_RESPONSE_CHECKPOINT_DATA,
        ))
        .await
        .unwrap()
        .into_inner();
    let data = checkpoint.checkpoint_data().unwrap();

    // The contents are tied to the summary GraphQL serves, which puts the transaction in this
    // checkpoint.
    assert_eq!(data.checkpoint_summary.checkpoint, expected_summary);
    assert_eq!(
        data.checkpoint_contents.digest(),
        expected_summary.contents_digest
    );
    let found = data
        .transactions
        .iter()
        .find(|tx| tx.transaction.transaction.digest() == digest)
        .expect("the checkpoint does not hold the transaction");
    assert_eq!(found.transaction, transaction);
    assert_eq!(found.effects, expected_effects);
    assert_eq!(
        data.transactions.len(),
        data.checkpoint_contents.transactions().len()
    );
}

#[tokio::test]
async fn checkpoints_stream_matches_graphql() {
    let end = shared_checkpoint().await;
    let start = end.saturating_sub(3);

    let mut stream = grpc_client()
        .checkpoints_stream()
        .start_sequence_number(start)
        .end_sequence_number(end)
        .read_mask(CheckpointResponseField::CHECKPOINT_SUMMARY)
        .await
        .unwrap()
        .into_inner();
    let mut checkpoints = Vec::new();
    while let Some(checkpoint) = tokio::time::timeout(Duration::from_secs(30), stream.next())
        .await
        .expect("the stream stalled")
    {
        checkpoints.push(checkpoint.unwrap());
    }

    // The end is inclusive.
    let numbers: Vec<_> = checkpoints.iter().map(|c| c.sequence_number()).collect();
    assert_eq!(numbers, (start..=end).collect::<Vec<_>>());

    let graphql = graphql_client();
    for checkpoint in checkpoints {
        let expected = graphql
            .checkpoint_by_sequence_number(checkpoint.sequence_number())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(checkpoint.summary().unwrap().summary().unwrap(), expected);
    }
}

#[tokio::test]
async fn checkpoints_stream_filtered_finds_a_transaction_by_sender() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    // The node reads each scanned transaction's input objects, which it prunes soon after, so the
    // scan starts at the head rather than before the funding.
    let start = shared_checkpoint().await;
    let filter = TransactionFilter::default()
        .with_sender(AddressFilter::default().with_address(account.address));
    let mut stream = grpc_client()
        .checkpoints_stream_filtered()
        .start_sequence_number(start)
        .transactions_filter(filter)
        .read_mask(CheckpointResponseReadMask::from([
            CheckpointResponseField::CHECKPOINT_SUMMARY,
            CheckpointResponseField::TRANSACTIONS_TRANSACTION,
        ]))
        .progress_interval_ms(500)
        .await
        .unwrap()
        .into_inner();

    let mut builder = account.graphql_builder();
    builder.transfer_objects(account.address, [account.coins[0].id]);
    let digest = account
        .execute_with_graphql(builder)
        .await
        .as_v1()
        .transaction_digest;

    // Progress messages keep the stream alive, so bound the whole search rather than each item.
    let checkpoint = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let item = stream.next().await.expect("the stream ended").unwrap();
            if let Some(checkpoint) = item.into_checkpoint() {
                return checkpoint;
            }
        }
    })
    .await
    .expect("the transaction never came through the stream");

    // Only the matching transactions are sent.
    let digests: Vec<_> = checkpoint
        .executed_transactions()
        .iter()
        .map(|tx| tx.transaction().unwrap().transaction().unwrap().digest())
        .collect();
    assert_eq!(digests, [digest]);

    let expected = graphql_client()
        .checkpoint_by_sequence_number(checkpoint.sequence_number())
        .await
        .unwrap()
        .unwrap();
    assert!(expected.sequence_number >= start);
    assert_eq!(checkpoint.summary().unwrap().summary().unwrap(), expected);
}
