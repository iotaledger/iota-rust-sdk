// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::{collections::HashSet, time::Duration};

use iota_types::{ObjectId, StructTag};

use crate::{Account, graphql_client, grpc_client, is_localnet};

/// The faucet's coins as `(id, balance)`.
fn faucet_coins(account: &Account) -> HashSet<(ObjectId, u64)> {
    account
        .coins
        .iter()
        .map(|coin| (coin.id, coin.amount))
        .collect()
}

#[tokio::test]
async fn coins_match_the_faucet() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = grpc_client();

    let coins: HashSet<_> = client
        .coins(account.address)
        .collect(None)
        .await
        .unwrap()
        .into_inner()
        .into_iter()
        .map(|coin| (*coin.id(), coin.balance()))
        .collect();
    assert_eq!(coins, faucet_coins(&account));

    let iota_coins = client
        .coins(account.address)
        .coin_type(StructTag::new_gas())
        .collect(None)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(iota_coins.len(), account.coins.len());

    let other_coins = client
        .coins(account.address)
        .coin_type("0x2::example::EXAMPLE".parse().unwrap())
        .collect(None)
        .await
        .unwrap()
        .into_inner();
    assert!(other_coins.is_empty(), "found coins of another type");
}

#[tokio::test]
async fn coins_paginate() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = grpc_client();

    let mut coins = HashSet::new();
    let mut page_token = None;
    let mut pages = 0;
    loop {
        let mut query = client.coins(account.address).page_size(2);
        if let Some(token) = page_token {
            query = query.page_token(token);
        }
        let page = query.await.unwrap().into_inner();
        assert!(page.items.len() <= 2);
        pages += 1;
        coins.extend(page.items.iter().map(|coin| (*coin.id(), coin.balance())));
        match page.next_page_token {
            Some(token) => page_token = Some(token),
            None => break,
        }
    }
    assert_eq!(coins, faucet_coins(&account));
    assert_eq!(pages, account.coins.len().div_ceil(2));

    let limited = client
        .coins(account.address)
        .page_size(2)
        .collect(3)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(limited.len(), 3);
}

#[tokio::test]
async fn owned_objects_match_the_faucet() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = grpc_client();
    let graphql = graphql_client();

    let objects = client
        .owned_objects(account.address)
        .collect(None)
        .await
        .unwrap()
        .into_inner();
    let ids: HashSet<_> = objects
        .iter()
        .map(|object| object.object().unwrap().id())
        .collect();
    let expected: HashSet<_> = account.coins.iter().map(|coin| coin.id).collect();
    assert_eq!(ids, expected);
    for object in objects {
        let object = object.object().unwrap();
        assert_eq!(object, graphql.object(object.id()).await.unwrap().unwrap());
    }

    let gas_coins = client
        .owned_objects(account.address)
        .object_type(StructTag::new_gas_coin())
        .collect(None)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(gas_coins.len(), account.coins.len());

    let upgrade_caps = client
        .owned_objects(account.address)
        .object_type("0x2::package::UpgradeCap".parse().unwrap())
        .collect(None)
        .await
        .unwrap()
        .into_inner();
    assert!(upgrade_caps.is_empty(), "found objects of another type");
}

#[tokio::test]
async fn coin_info_matches_graphql() {
    let graphql = graphql_client();
    let expected = graphql
        .coin_metadata(StructTag::new_gas())
        .await
        .unwrap()
        .unwrap();

    let info = grpc_client()
        .coin_info(StructTag::new_gas())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        info.coin_type
            .as_deref()
            .map(|t| t.parse::<StructTag>().unwrap()),
        Some(StructTag::new_gas())
    );
    let metadata = info.metadata.unwrap();
    assert_eq!(
        metadata.decimals,
        expected.decimals.map(|d| u32::try_from(d).unwrap())
    );
    assert_eq!(metadata.name, expected.name);
    assert_eq!(metadata.symbol, expected.symbol);
    assert_eq!(metadata.description, expected.description);
    assert_eq!(metadata.icon_url, expected.icon_url);

    // The supply changes at epoch boundaries and GraphQL trails the node, so retry until both
    // agree.
    let total_supply = info.treasury.unwrap().total_supply.unwrap();
    assert!(total_supply > 0);
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let supply = grpc_client()
                .coin_info(StructTag::new_gas())
                .await
                .unwrap()
                .into_inner()
                .treasury
                .unwrap()
                .total_supply;
            let expected = graphql.total_supply(StructTag::new_gas()).await.unwrap();
            if supply == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
    .await
    .expect("the total supply never matched GraphQL");
}
