// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! The transaction builder resolving inputs, gas and budget, and executing, through the gRPC
//! client.

use iota_transaction_builder::WaitForTransaction;
use iota_types::Address;

use crate::{Account, assert_success, graphql_client, grpc_client, is_localnet, wait_for_graphql};

const AMOUNT: u64 = 1_000_000_000;

#[tokio::test]
async fn transaction_builder_sends_iota() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let recipient = Address::random();

    let client = grpc_client();
    let mut builder = client.transaction_builder(account.address);
    builder.send_iota(recipient, AMOUNT);
    let effects = builder
        .execute(&account.key, WaitForTransaction::Finalized)
        .await
        .unwrap();
    assert_success(&effects);

    let digest = effects.as_v1().transaction_digest;
    wait_for_graphql(digest).await;
    let graphql = graphql_client();
    assert_eq!(
        graphql.transaction_effects(digest).await.unwrap().unwrap(),
        effects
    );
    let coins = graphql.coins(recipient).await.unwrap();
    let balances: Vec<_> = coins.data().iter().map(|coin| coin.balance()).collect();
    assert_eq!(balances, [AMOUNT]);
}

#[tokio::test]
async fn transaction_builder_dry_runs() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let recipient = Address::random();

    let client = grpc_client();
    let mut builder = client.transaction_builder(account.address);
    builder
        .gas([account.coins[0].id])
        .gas_budget(50_000_000)
        .send_iota(recipient, AMOUNT);
    let simulated = builder.dry_run(false).await.unwrap();
    let effects = simulated
        .executed_transaction()
        .unwrap()
        .effects()
        .unwrap()
        .effects()
        .unwrap();
    assert_success(&effects);

    // Nothing was executed.
    let coins = graphql_client().coins(recipient).await.unwrap();
    assert!(coins.data().is_empty());
}
