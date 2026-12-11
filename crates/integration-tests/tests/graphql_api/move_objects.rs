// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashSet;

use iota_graphql_client::{MoveObjectFilter, OwnedMoveObject};
use iota_move_types::{
    iota_framework::{coin::Coin, iota::IOTA},
    iota_system::staking_pool::StakedIota,
};
use iota_types::ObjectId;

use crate::{
    Account, STAKE, backward, collect, created, faucet_coins, forward, forward_pages,
    graphql_client, is_localnet, stake, validator,
};

fn id_and_balance(coins: &[OwnedMoveObject<Coin<IOTA>>]) -> HashSet<(ObjectId, u64)> {
    coins
        .iter()
        .map(|coin| {
            let object = coin.object();
            (*object.id.object_id(), object.balance.value())
        })
        .collect()
}

fn ids(coins: &[OwnedMoveObject<Coin<IOTA>>]) -> Vec<ObjectId> {
    coins
        .iter()
        .map(|coin| *coin.object().id.object_id())
        .collect()
}

#[tokio::test]
async fn move_objects_decode_the_faucet_coins() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();
    let by_owner = MoveObjectFilter::default().with_owner(account.address);

    let coins = client
        .move_objects::<Coin<IOTA>>()
        .filter(by_owner.clone())
        .await
        .unwrap();
    assert_eq!(coins.data().len(), account.coins.len());
    assert_eq!(id_and_balance(coins.data()), faucet_coins(&account.coins));
    for coin in coins.data() {
        let object = client.object(coin.object_ref().object_id).await.unwrap();
        assert_eq!(coin.object_ref(), object.unwrap().object_ref());
        assert_eq!(coin.object().id.object_id(), &coin.object_ref().object_id);
    }

    // The ids narrow the owner's coins down.
    let wanted = vec![account.coins[0].id, account.coins[2].id];
    let some = client
        .move_objects::<Coin<IOTA>>()
        .filter(by_owner.clone().with_object_ids(wanted.clone()))
        .await
        .unwrap();
    assert_eq!(
        ids(some.data()).into_iter().collect::<HashSet<_>>(),
        wanted.into_iter().collect()
    );

    // The type comes from `T`: the same owner has no stake.
    let stakes = client
        .move_objects::<StakedIota>()
        .filter(by_owner)
        .await
        .unwrap();
    assert!(stakes.is_empty(), "found a stake among coins");
}

#[tokio::test]
async fn move_objects_decode_a_stake() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let validator = validator().await;
    let effects = stake(&account, &validator, STAKE).await;
    let (_, objects) = created(&effects);
    assert_eq!(objects.len(), 1, "expected the stake only");
    let client = graphql_client();

    let stakes = client
        .move_objects::<StakedIota>()
        .filter(MoveObjectFilter::default().with_owner(account.address))
        .await
        .unwrap();
    assert_eq!(stakes.data().len(), 1);
    let staked = stakes.data()[0].object();
    assert_eq!(staked.id(), &objects[0]);
    assert_eq!(staked.principal(), STAKE);
    assert_eq!(staked.pool_id(), &validator.staking_pool_id);
    assert_eq!(stakes.data()[0].object_ref().object_id, objects[0]);
}

#[tokio::test]
async fn move_objects_paginate_and_stream() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();
    let query = || {
        client
            .move_objects::<Coin<IOTA>>()
            .filter(MoveObjectFilter::default().with_owner(account.address))
    };

    let pages = forward_pages(2, |pagination| query().pagination(pagination)).await;
    assert_eq!(pages.len(), account.coins.len().div_ceil(2));
    let paged = pages.concat();
    assert_eq!(paged.len(), account.coins.len());
    assert_eq!(id_and_balance(&paged), faucet_coins(&account.coins));

    let streamed = collect(query().pagination(forward(2, None)).stream()).await;
    assert_eq!(ids(&streamed), ids(&paged));
    let streamed = collect(query().pagination(backward(2, None)).stream()).await;
    assert_eq!(
        ids(&streamed),
        ids(&paged).into_iter().rev().collect::<Vec<_>>()
    );
}

/// The type filter comes from `T`, so a page reached this way holds only objects of that type —
/// every one of them decoded, or the call failed.
#[tokio::test]
async fn move_objects_decode_a_page_of_the_network_coins() {
    let client = graphql_client();
    let coins = client.move_objects::<Coin<IOTA>>().await.unwrap();
    assert!(!coins.is_empty(), "the network has no IOTA coins");

    for coin in coins.data() {
        assert_eq!(coin.object().id.object_id(), &coin.object_ref().object_id);
    }
    let unique: HashSet<_> = ids(coins.data()).into_iter().collect();
    assert_eq!(unique.len(), coins.data().len());
}
