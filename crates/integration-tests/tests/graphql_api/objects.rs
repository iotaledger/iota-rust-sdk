// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashSet;

use iota_graphql_client::query_types::ObjectFilter;
use iota_move_types::iota_framework::{coin::Coin, iota::IOTA};
use iota_transaction_builder::assigned;
use iota_types::{Address, Object, ObjectId, ObjectType, Owner, StructTag, Version};
use serde_json::json;

use crate::{
    Account, backward, collect, forward, forward_pages, graphql_client, is_localnet, transfer_coin,
};

/// Objects every network has: the system packages.
const SYSTEM_PACKAGES: [ObjectId; 3] = [ObjectId::STD, ObjectId::FRAMEWORK, ObjectId::SYSTEM];

fn ids(objects: &[Object]) -> Vec<ObjectId> {
    objects.iter().map(Object::id).collect()
}

#[tokio::test]
async fn object_is_the_coin_the_faucet_sent() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();

    for sent in &account.coins {
        let object = client.object(sent.id).await.unwrap().unwrap();
        assert_eq!(object.id(), sent.id);
        assert_eq!(object.owner(), &Owner::Address(account.address));
        assert_eq!(
            object.object_type(),
            ObjectType::Struct(StructTag::new_gas_coin())
        );
        assert_eq!(object.previous_transaction(), sent.transfer_tx_digest);
        let coin = Coin::<IOTA>::try_from(&object).unwrap();
        assert_eq!(coin.id.object_id(), &sent.id);
        assert_eq!(coin.balance.value(), sent.amount);
    }
}

#[tokio::test]
async fn object_at_a_version_is_the_object_as_it_was() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let coin = account.coins[0].id;
    let amount = account.coins[0].amount;
    let client = graphql_client();
    let before = client.object(coin).await.unwrap().unwrap();

    // Split the coin, giving it a new version.
    let mut builder = account.graphql_builder();
    builder.split_coins(coin, [1_000u64]).assign("part");
    builder.transfer_objects(account.address, [assigned("part")]);
    let digest = account
        .execute_with_graphql(builder)
        .await
        .as_v1()
        .transaction_digest;

    let after = client.object(coin).await.unwrap().unwrap();
    assert!(after.version() > before.version());
    assert_eq!(after.previous_transaction(), digest);
    let balance = |object: &Object| Coin::<IOTA>::try_from(object).unwrap().balance.value();
    assert_eq!(balance(&before), amount);
    assert_eq!(balance(&after), amount - 1_000);

    for object in [&before, &after] {
        let version = object.version();
        let at_version = client.object(coin).version(version).await.unwrap();
        assert_eq!(at_version.as_ref(), Some(object));

        let contents = client
            .move_object_contents(coin)
            .version(version)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            contents["balance"]["value"],
            json!(balance(object).to_string())
        );
        let contents_bcs = client
            .move_object_contents_bcs(coin)
            .version(version)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(contents_bcs, object.as_struct().contents());
    }

    // The coin never had the version in between, nor any beyond its latest.
    for version in [before.version().as_u64() + 1, after.version().as_u64() + 1] {
        if version == after.version().as_u64() {
            continue;
        }
        let version = Version::from(version);
        assert_eq!(client.object(coin).version(version).await.unwrap(), None);
        let contents = client.move_object_contents(coin).version(version).await;
        assert_eq!(contents.unwrap(), None);
        let contents_bcs = client.move_object_contents_bcs(coin).version(version).await;
        assert_eq!(contents_bcs.unwrap(), None);
    }
}

#[tokio::test]
async fn object_bcs_and_contents_are_those_of_the_object() {
    let client = graphql_client();
    // The coin metadata of IOTA is a Move object every network has.
    let id = client
        .coin_metadata(StructTag::new_gas())
        .await
        .unwrap()
        .unwrap()
        .address;
    let object = client.object(id).await.unwrap().unwrap();

    let object_bcs = client.object_bcs(id).await.unwrap().unwrap();
    assert_eq!(object_bcs, bcs::to_bytes(&object).unwrap());

    let contents_bcs = client.move_object_contents_bcs(id).await.unwrap().unwrap();
    assert_eq!(contents_bcs, object.as_struct().contents());

    let contents = client.move_object_contents(id).await.unwrap().unwrap();
    assert_eq!(contents["id"], json!(id.to_string()));
    assert_eq!(contents["symbol"], json!("IOTA"));
    assert_eq!(contents["decimals"], json!(9));
}

#[tokio::test]
async fn package_has_bcs_but_no_move_object_contents() {
    let client = graphql_client();
    for id in SYSTEM_PACKAGES {
        let object = client.object(id).await.unwrap().unwrap();
        assert_eq!(object.id(), id);
        assert_eq!(object.object_type(), ObjectType::Package);
        assert_eq!(object.as_package().id, id);
        assert_eq!(object.owner(), &Owner::Immutable);
        assert_eq!(
            client.object_bcs(id).await.unwrap().unwrap(),
            bcs::to_bytes(&object).unwrap()
        );

        assert_eq!(client.move_object_contents(id).await.unwrap(), None);
        assert_eq!(client.move_object_contents_bcs(id).await.unwrap(), None);
    }
}

#[tokio::test]
async fn unknown_object_is_none() {
    let client = graphql_client();
    let unknown = ObjectId::from(Address::random());

    assert_eq!(client.object(unknown).await.unwrap(), None);
    assert_eq!(client.object_bcs(unknown).await.unwrap(), None);
    assert_eq!(client.move_object_contents(unknown).await.unwrap(), None);
    assert_eq!(
        client.move_object_contents_bcs(unknown).await.unwrap(),
        None
    );
}

#[tokio::test]
async fn objects_filter_by_owner_type_and_ids() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();
    let coins: HashSet<_> = account.coins.iter().map(|coin| coin.id).collect();
    let by_owner = ObjectFilter::default().with_owner(account.address);

    for filter in [
        by_owner.clone(),
        by_owner
            .clone()
            .with_type(StructTag::new_gas_coin().to_string()),
        by_owner.clone().with_type("0x2::coin::Coin"),
        by_owner.clone().with_type("0x2::coin"),
        by_owner.clone().with_type("0x2"),
    ] {
        let objects = client.objects().filter(filter.clone()).await.unwrap();
        assert_eq!(objects.data().len(), coins.len(), "filtered by {filter:?}");
        let found: HashSet<_> = ids(objects.data()).into_iter().collect();
        assert_eq!(found, coins, "filtered by {filter:?}");
        // Each is the object as it is served by id.
        for object in objects.data() {
            let by_id = client.object(object.id()).await.unwrap();
            assert_eq!(by_id.as_ref(), Some(object));
        }
    }

    for filter in [
        by_owner.clone().with_type("0x2::package::UpgradeCap"),
        by_owner.clone().with_type("0x3"),
        ObjectFilter::default().with_owner(Address::random()),
    ] {
        let objects = client.objects().filter(filter.clone()).await.unwrap();
        assert!(objects.is_empty(), "found objects filtered by {filter:?}");
    }

    // The ids select objects whoever owns them, and narrow down an owner's.
    let (transferred, recipient) = (account.coins[0].id, transfer_coin(&account, 0).await.1);
    let wanted = vec![transferred, account.coins[1].id, ObjectId::FRAMEWORK];
    let by_ids = ObjectFilter::default().with_object_ids(wanted.clone());
    let objects = client.objects().filter(by_ids.clone()).await.unwrap();
    assert_eq!(
        ids(objects.data()).into_iter().collect::<HashSet<_>>(),
        wanted.iter().copied().collect()
    );
    let objects = client
        .objects()
        .filter(by_ids.clone().with_owner(account.address))
        .await
        .unwrap();
    assert_eq!(ids(objects.data()), [account.coins[1].id]);
    let objects = client
        .objects()
        .filter(by_ids.with_owner(recipient))
        .await
        .unwrap();
    assert_eq!(ids(objects.data()), [transferred]);
}

#[tokio::test]
async fn objects_paginate_and_stream() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();
    let filter = ObjectFilter::default().with_owner(account.address);
    let coins: HashSet<_> = account.coins.iter().map(|coin| coin.id).collect();

    let pages = forward_pages(2, |pagination| {
        client
            .objects()
            .filter(filter.clone())
            .pagination(pagination)
    })
    .await;
    assert_eq!(pages.len(), coins.len().div_ceil(2));
    let paged = ids(&pages.concat());
    assert_eq!(paged.len(), coins.len());
    assert_eq!(paged.iter().copied().collect::<HashSet<_>>(), coins);

    let streamed = collect(
        client
            .objects()
            .filter(filter.clone())
            .pagination(forward(2, None))
            .stream(),
    )
    .await;
    assert_eq!(ids(&streamed), paged);

    let streamed = collect(
        client
            .objects()
            .filter(filter)
            .pagination(backward(2, None))
            .stream(),
    )
    .await;
    assert_eq!(ids(&streamed), paged.into_iter().rev().collect::<Vec<_>>());
}

#[tokio::test]
async fn objects_default_to_a_full_page_of_live_objects() {
    let client = graphql_client();
    let max_page_size = client.max_page_size().await.unwrap();
    let objects = client.objects().await.unwrap();

    // Any network holds more than a page of objects.
    assert_eq!(objects.data().len(), max_page_size as usize);
    assert!(objects.page_info().has_next_page);
    let unique: HashSet<_> = ids(objects.data()).into_iter().collect();
    assert_eq!(unique.len(), objects.data().len());
}
