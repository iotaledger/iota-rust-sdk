// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use iota_graphql_client::query_types::{AddressTransactionRelationship, TransactionsFilter};
use iota_types::TransactionDigest;

use crate::{network, test_client};

#[tokio::test]
async fn test_transaction_effects_query() {
    let client = test_client();
    let transactions = client.transactions().await.unwrap();
    let tx_digest = transactions.data()[0].transaction.digest();
    let effects = client.transaction_effects(tx_digest).await.unwrap();
    assert!(
        effects.is_some(),
        "Transaction effects query failed for {} network.",
        network(),
    );
}

#[tokio::test]
async fn test_transactions_effects_query() {
    let client = test_client();
    client
        .transactions_effects()
        .await
        .map_err(|e| {
            format!(
                "Transactions effects query failed for {} network: Error {e}",
                network()
            )
        })
        .unwrap();
}

#[tokio::test]
async fn test_transactions_query() {
    let client = test_client();
    let transactions = client
        .transactions()
        .await
        .map_err(|e| {
            format!(
                "Transactions query failed for {} network: Error {e}",
                network()
            )
        })
        .unwrap();
    assert!(
        !transactions.is_empty(),
        "Transactions query returned no data for {} network",
        network()
    );
}

#[tokio::test]
async fn test_transactions_by_digest() {
    let client = test_client();
    let transactions = client.transactions().await.unwrap();
    let digest = transactions.data()[0].transaction.digest();
    let missing = TransactionDigest::MAX;

    let transactions = client
        .transactions_by_digest([digest, missing])
        .await
        .unwrap();

    assert_eq!(transactions.len(), 1);
    assert!(transactions.contains_key(&digest));
    assert!(!transactions.contains_key(&missing));
}

#[tokio::test]
async fn test_address_transactions() {
    let client = test_client();
    let transactions = client.transactions().await.unwrap();
    let sender = transactions.data()[0].transaction.as_v1().sender;

    for relation in [
        AddressTransactionRelationship::Sent,
        AddressTransactionRelationship::Recv,
        AddressTransactionRelationship::Affected,
    ] {
        let page = client
            .address_transactions(sender)
            .relation(relation)
            .await
            .map_err(|e| {
                format!(
                    "Address transactions query with relation {relation:?} failed for {} \
                     network: Error {e}",
                    network()
                )
            })
            .unwrap();

        if matches!(relation, AddressTransactionRelationship::Sent) {
            assert!(
                page.data()
                    .iter()
                    .all(|tx| tx.transaction.as_v1().sender == sender),
                "Sent relation returned a transaction from another sender"
            );
        }
    }
}

#[tokio::test]
async fn test_transaction_data_effects() {
    let client = test_client();
    let transactions = client.transactions().await.unwrap();
    let digest = transactions.data()[0].transaction.digest();

    client
        .transaction_data_effects(digest)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn test_transactions_data_effects() {
    let client = test_client();
    let transactions = client.transactions().await.unwrap();
    let digest = transactions.data()[0].transaction.digest();

    client
        .transactions_data_effects()
        .filter(TransactionsFilter::default().with_transaction_ids([digest]))
        .await
        .unwrap();
}
