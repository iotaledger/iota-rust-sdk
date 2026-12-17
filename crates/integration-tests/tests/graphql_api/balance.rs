// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use iota_types::{Address, StructTag};

use crate::{Account, graphql_client, is_localnet, transfer_coin, unknown_coin_type};

#[tokio::test]
async fn balance_is_the_sum_of_the_faucet_coins() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();
    let expected: u64 = account.coins.iter().map(|coin| coin.amount).sum();

    assert_eq!(
        client.balance(account.address).await.unwrap(),
        Some(expected)
    );
    assert_eq!(
        client
            .balance(account.address)
            .coin_type(StructTag::new_gas())
            .await
            .unwrap(),
        Some(expected)
    );
    assert_eq!(
        client
            .balance(account.address)
            .coin_type(unknown_coin_type())
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn balance_follows_a_transfer() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();
    let before = client.balance(account.address).await.unwrap().unwrap();

    let (effects, recipient) = transfer_coin(&account, 0).await;
    let sent = account.coins[0].amount;
    let gas = &effects.as_v1().gas_cost_summary;
    let gas_paid = gas.computation_cost + gas.storage_cost - gas.storage_rebate;

    assert_eq!(client.balance(recipient).await.unwrap(), Some(sent));
    assert_eq!(
        client.balance(account.address).await.unwrap(),
        Some(before - sent - gas_paid)
    );
}

#[tokio::test]
async fn balance_of_an_address_without_coins_is_none() {
    let balance = graphql_client().balance(Address::random()).await.unwrap();
    assert_eq!(balance, None);
}
