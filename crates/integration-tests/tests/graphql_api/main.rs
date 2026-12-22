// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Queries of the GraphQL client against a running network, selected by the `NETWORK` environment
//! variable: `mainnet`, `testnet`, `devnet`, `local` (the default) or a GraphQL URL.
//!
//! Expected values come from the faucet, from transactions the tests execute, from digests
//! recomputed locally or from what the Move framework is known to hold, so a query is never
//! checked against itself. Tests that need the faucet only run on localnet.

mod balance;
mod checkpoints;
mod client;
mod coins;
mod dry_run;
mod dynamic_fields;
mod epochs;
mod events;
mod faucet;
mod iota_names;
mod move_objects;
mod network;
mod objects;
mod package;
mod subscriptions;
mod transactions;

use std::collections::HashSet;

use futures::{Stream, StreamExt};
use integration_tests::{
    Account, PublishedPackage, assert_success, created, graphql_client, is_localnet,
};
use iota_graphql_client::{
    Direction, GraphQLResult, Page, PaginationFilter, faucet::CoinInfo, query_types::Validator,
};
use iota_types::{Address, ObjectId, StructTag, TransactionEffects};

/// One IOTA, the minimum stake.
const STAKE: u64 = 1_000_000_000;

/// A page of at most `limit` items, the first ones after `cursor`.
fn forward(limit: i32, cursor: Option<String>) -> PaginationFilter {
    PaginationFilter {
        direction: Direction::Forward,
        cursor,
        limit: Some(limit),
    }
}

/// A page of at most `limit` items, the last ones before `cursor`.
fn backward(limit: i32, cursor: Option<String>) -> PaginationFilter {
    PaginationFilter {
        direction: Direction::Backward,
        cursor,
        limit: Some(limit),
    }
}

/// Follow the cursors forward from the first page, `limit` items at a time, and return each page's
/// items.
async fn forward_pages<T, F>(limit: i32, fetch: impl Fn(PaginationFilter) -> F) -> Vec<Vec<T>>
where
    F: IntoFuture<Output = GraphQLResult<Page<T>>>,
{
    let mut pages = Vec::new();
    let mut cursor = None;
    loop {
        let (info, items) = fetch(forward(limit, cursor)).await.unwrap().into_parts();
        assert!(items.len() <= limit as usize, "a page exceeds its limit");
        pages.push(items);
        if !info.has_next_page {
            return pages;
        }
        cursor = Some(
            info.end_cursor
                .expect("a page with a next page has a cursor"),
        );
    }
}

/// Every item of a stream, which must not fail.
async fn collect<T>(stream: impl Stream<Item = GraphQLResult<T>>) -> Vec<T> {
    stream.map(|item| item.unwrap()).collect().await
}

/// The faucet's coins as `(id, balance)`.
fn faucet_coins(coins: &[CoinInfo]) -> HashSet<(ObjectId, u64)> {
    coins.iter().map(|coin| (coin.id, coin.amount)).collect()
}

/// A coin type no address holds.
fn unknown_coin_type() -> StructTag {
    "0x2::example::EXAMPLE".parse().unwrap()
}

/// A validator of the current epoch.
async fn validator() -> Validator {
    graphql_client()
        .active_validators()
        .await
        .unwrap()
        .into_parts()
        .1
        .into_iter()
        .next()
        .expect("no active validators")
}

/// Stake `amount` from `account` with `validator`.
async fn stake(account: &Account, validator: &Validator, amount: u64) -> TransactionEffects {
    let mut builder = account.graphql_builder();
    builder.stake(amount, validator.address.address);
    account.execute_with_graphql(builder).await
}

/// Send the faucet coin at `coin` from `account` to a fresh address, which is returned with the
/// effects.
async fn transfer_coin(account: &Account, coin: usize) -> (TransactionEffects, Address) {
    let recipient = Address::random();
    let mut builder = account.graphql_builder();
    builder.transfer_objects(recipient, [account.coins[coin].id]);
    (account.execute_with_graphql(builder).await, recipient)
}
