// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use iota_types::{Address, ObjectId, Version};

use crate::{Account, graphql_client, grpc_client, is_localnet};

/// Objects that only change when the network upgrades its system packages.
const SYSTEM_PACKAGES: [ObjectId; 3] = [ObjectId::STD, ObjectId::FRAMEWORK, ObjectId::SYSTEM];

#[tokio::test]
async fn objects_match_graphql() {
    let mut ids = SYSTEM_PACKAGES.to_vec();
    // The faucet is only reachable on localnet.
    if is_localnet() {
        let account = Account::funded().await;
        ids.extend(account.coins.iter().map(|coin| coin.id));
    }

    let results = grpc_client()
        .objects(ids.iter().copied())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(results.len(), ids.len());

    let graphql = graphql_client();
    for (id, result) in ids.into_iter().zip(results) {
        let expected = graphql.object(id).await.unwrap().unwrap();
        let object = result.unwrap();
        assert_eq!(object.object().unwrap(), expected);
        assert_eq!(object.object_reference().unwrap(), expected.object_ref());
    }
}

#[tokio::test]
async fn object_references_match_graphql() {
    let results = grpc_client()
        .object_references(SYSTEM_PACKAGES)
        .await
        .unwrap()
        .into_inner();

    let graphql = graphql_client();
    for (id, result) in SYSTEM_PACKAGES.into_iter().zip(results) {
        let expected = graphql.object(id).await.unwrap().unwrap().object_ref();
        assert_eq!(result.unwrap(), expected);
    }
}

#[tokio::test]
async fn unknown_object_fails_only_its_slot() {
    let unknown = ObjectId::from(Address::random());
    let results = grpc_client()
        .objects_with_versions([
            (unknown, None),
            (ObjectId::FRAMEWORK, None),
            // A version far beyond any the framework has had.
            (ObjectId::FRAMEWORK, Some(Version::from(u32::MAX as u64))),
        ])
        .await
        .unwrap()
        .into_inner();
    assert_eq!(results.len(), 3);

    let error = results[0].as_ref().unwrap_err();
    assert!(error.is_not_found(), "unexpected error: {error}");
    assert_eq!(
        results[1].as_ref().unwrap().object().unwrap().id(),
        ObjectId::FRAMEWORK
    );
    let error = results[2].as_ref().unwrap_err();
    assert!(error.is_not_found(), "unexpected error: {error}");
}

#[tokio::test]
async fn objects_with_versions_returns_the_version_asked_for() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let coin = account.coins[0].id;
    let graphql = graphql_client();
    let before = graphql.object(coin).await.unwrap().unwrap();

    // Split the coin through GraphQL, giving it a new version.
    let mut builder = account.graphql_builder();
    builder.split_coins(coin, [1_000u64]).assign("part");
    builder.transfer_objects(
        account.address,
        [iota_transaction_builder::assigned("part")],
    );
    account.execute_with_graphql(builder).await;
    let after = graphql.object(coin).await.unwrap().unwrap();
    assert!(after.version() > before.version());

    let results = grpc_client()
        .objects_with_versions([(coin, Some(before.version())), (coin, None)])
        .await
        .unwrap()
        .into_inner();
    let objects: Vec<_> = results
        .into_iter()
        .map(|result| result.unwrap().object().unwrap())
        .collect();
    assert_eq!(objects, [before, after]);
}
