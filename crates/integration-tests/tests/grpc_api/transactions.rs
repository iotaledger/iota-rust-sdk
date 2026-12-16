// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use iota_grpc_client::read_mask_fields::{TransactionField, TransactionReadMask};
use iota_types::{TransactionDigest, UserSignature};

use crate::{graphql_client, grpc_client, recent_transactions};

#[tokio::test]
async fn transactions_match_graphql() {
    let graphql = graphql_client();
    let expected = recent_transactions(3).await;
    let digests: Vec<_> = expected.iter().map(|tx| tx.transaction.digest()).collect();

    let results = grpc_client()
        .transactions(digests.iter().copied())
        .read_mask(TransactionReadMask::from([
            TransactionField::TRANSACTION,
            TransactionField::SIGNATURES,
            TransactionField::EFFECTS,
        ]))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(results.len(), expected.len());

    for (result, expected) in results.into_iter().zip(expected) {
        let tx = result.unwrap();
        let digest = expected.transaction.digest();
        assert_eq!(
            tx.transaction().unwrap().transaction().unwrap(),
            expected.transaction
        );
        let signatures: Vec<UserSignature> = tx.signatures().unwrap().try_into().unwrap();
        assert_eq!(signatures, expected.signatures);
        assert_eq!(
            tx.effects().unwrap().effects().unwrap(),
            graphql.transaction_effects(digest).await.unwrap().unwrap()
        );
    }
}

#[tokio::test]
async fn unknown_transaction_fails_only_its_slot() {
    let known = recent_transactions(1).await[0].transaction.digest();
    let unknown = TransactionDigest::random();

    let results = grpc_client()
        .transactions([unknown, known])
        .await
        .unwrap()
        .into_inner();
    assert_eq!(results.len(), 2);
    let error = results[0].as_ref().unwrap_err();
    assert!(error.is_not_found(), "unexpected error: {error}");
    let found = results[1].as_ref().unwrap();
    assert_eq!(
        found.transaction().unwrap().transaction().unwrap().digest(),
        known
    );
}
