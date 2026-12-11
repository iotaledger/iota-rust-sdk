// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashSet;

use iota_types::{ObjectId, ObjectType, StructTag, TypeTag, framework::Coin};

use crate::{
    Account, backward, collect, faucet_coins, forward, forward_pages, graphql_client, is_localnet,
    unknown_coin_type,
};

fn id_and_balance(coins: &[Coin]) -> HashSet<(ObjectId, u64)> {
    coins
        .iter()
        .map(|coin| (*coin.id(), coin.balance()))
        .collect()
}

#[tokio::test]
async fn coins_match_the_faucet() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();
    let expected = faucet_coins(&account.coins);

    let coins = client.coins(account.address).await.unwrap();
    assert_eq!(coins.data().len(), expected.len());
    assert_eq!(id_and_balance(coins.data()), expected);
    for coin in coins.data() {
        assert_eq!(coin.coin_type(), &TypeTag::from(StructTag::new_gas()));
    }

    let iota_coins = client
        .coins(account.address)
        .coin_type(StructTag::new_gas())
        .await
        .unwrap();
    assert_eq!(id_and_balance(iota_coins.data()), expected);

    let gas_coins = client.gas_coins(account.address).await.unwrap();
    assert_eq!(id_and_balance(gas_coins.data()), expected);

    let other_coins = client
        .coins(account.address)
        .coin_type(unknown_coin_type())
        .await
        .unwrap();
    assert!(other_coins.is_empty(), "found coins of another type");
}

#[tokio::test]
async fn coins_paginate_and_stream() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();
    let expected = faucet_coins(&account.coins);

    let pages = forward_pages(2, |pagination| {
        client.coins(account.address).pagination(pagination)
    })
    .await;
    assert_eq!(pages.len(), account.coins.len().div_ceil(2));
    let paged: Vec<_> = pages.into_iter().flatten().collect();
    assert_eq!(paged.len(), expected.len());
    assert_eq!(id_and_balance(&paged), expected);

    // The streams cross the same pages, in each direction.
    let ids: Vec<_> = paged.iter().map(|coin| *coin.id()).collect();
    let streamed = collect(
        client
            .coins(account.address)
            .pagination(forward(2, None))
            .stream(),
    )
    .await;
    assert_eq!(
        streamed.iter().map(|coin| *coin.id()).collect::<Vec<_>>(),
        ids
    );
    let streamed = collect(
        client
            .gas_coins(account.address)
            .pagination(backward(2, None))
            .stream(),
    )
    .await;
    assert_eq!(
        streamed.iter().map(|coin| *coin.id()).collect::<Vec<_>>(),
        ids.into_iter().rev().collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn coin_metadata_describes_iota() {
    let client = graphql_client();
    let metadata = client
        .coin_metadata(StructTag::new_gas())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(metadata.name.as_deref(), Some("IOTA"));
    assert_eq!(metadata.symbol.as_deref(), Some("IOTA"));
    assert_eq!(metadata.decimals, Some(9));

    // The address is the one of the metadata object.
    let object = client.object(metadata.address).await.unwrap().unwrap();
    let ObjectType::Struct(object_type) = object.object_type() else {
        panic!("the coin metadata is a package");
    };
    assert_eq!(
        object_type,
        format!("0x2::coin::CoinMetadata<{}>", StructTag::new_gas())
            .parse()
            .unwrap()
    );

    let unknown = client.coin_metadata(unknown_coin_type()).await.unwrap();
    assert!(unknown.is_none());
}

#[tokio::test]
async fn total_supply_is_the_supply_of_the_coin_metadata() {
    let client = graphql_client();
    // The supply changes at epoch boundaries, so read it on both sides of the query.
    let supply = || async {
        let metadata = client
            .coin_metadata(StructTag::new_gas())
            .await
            .unwrap()
            .unwrap();
        u64::try_from(metadata.supply.unwrap()).unwrap()
    };
    let before = supply().await;
    let total_supply = client
        .total_supply(StructTag::new_gas())
        .await
        .unwrap()
        .unwrap();
    let after = supply().await;

    assert!(total_supply > 0);
    assert!(
        total_supply == before || total_supply == after,
        "{total_supply} is neither {before} nor {after}"
    );
    assert_eq!(
        client.total_supply(unknown_coin_type()).await.unwrap(),
        None
    );
}
