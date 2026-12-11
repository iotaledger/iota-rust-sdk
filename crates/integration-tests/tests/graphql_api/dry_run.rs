// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use iota_crypto::IotaSigner;
use iota_graphql_client::TransactionArgument;
use iota_transaction_builder::assigned;
use iota_types::{Address, ExecutionStatus, Owner, StructTag, Transaction, TypeTag};

use crate::{Account, assert_success, graphql_client, is_localnet};

/// A transaction that sends the first faucet coin of `account` to a fresh address, built but not
/// signed.
async fn transfer(account: &Account) -> Transaction {
    let mut builder = account.graphql_builder();
    builder.transfer_objects(Address::random(), [account.coins[0].id]);
    builder.finish().await.unwrap()
}

#[tokio::test]
async fn dry_run_transaction_predicts_the_effects_without_executing() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();
    let transaction = transfer(&account).await;
    let digest = transaction.digest();

    let dry_run = client.dry_run_transaction(&transaction).await.unwrap();
    assert_eq!(dry_run.error, None);
    assert_eq!(dry_run.transaction.as_ref(), Some(&transaction));
    let predicted = dry_run.effects.expect("the dry run has no effects");
    assert_success(&predicted);
    assert_eq!(predicted.as_v1().transaction_digest, digest);
    // One result per command.
    assert_eq!(dry_run.results.len(), 1);
    assert_eq!(
        dry_run.suggested_gas_price,
        client.reference_gas_price().await.unwrap()
    );

    // Nothing was executed: the node does not know the transaction and the coin has not moved.
    assert!(!client.is_transaction_indexed_on_node(digest).await.unwrap());
    let coin = client.object(account.coins[0].id).await.unwrap().unwrap();
    assert_eq!(coin.owner(), &Owner::Address(account.address));

    // Executing it gives the effects the dry run predicted, in a later epoch if one began
    // meanwhile.
    let signature = account.key.sign_transaction(&transaction).unwrap();
    let effects = client
        .execute_transaction(&[signature], &transaction)
        .await
        .unwrap();
    let mut predicted = predicted.as_v1().clone();
    predicted.epoch = effects.as_v1().epoch;
    assert_eq!(effects.as_v1(), &predicted);
}

#[tokio::test]
async fn dry_run_returns_the_values_and_mutations_of_each_command() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();
    let coin = account.coins[0].id;
    let amount = account.coins[0].amount;

    let mut builder = account.graphql_builder();
    builder
        .move_call(Address::STD, "u64", "max")
        .arguments((3u64, 7u64));
    builder.split_coins(coin, [1_000u64]).assign("part");
    builder.transfer_objects(account.address, [assigned("part")]);
    let transaction = builder.finish().await.unwrap();

    let dry_run = client.dry_run_transaction(&transaction).await.unwrap();
    assert_eq!(dry_run.error, None);
    assert_eq!(dry_run.results.len(), 3);

    let max = &dry_run.results[0];
    assert!(max.mutated_references.is_empty());
    assert_eq!(max.return_values.len(), 1);
    assert_eq!(max.return_values[0].type_tag, TypeTag::U64);
    assert_eq!(max.return_values[0].bcs, 7u64.to_le_bytes());

    // The split takes the coin by mutable reference and returns the part.
    let gas_coin = TypeTag::from(StructTag::new_gas_coin());
    let split = &dry_run.results[1];
    assert_eq!(split.mutated_references.len(), 1);
    let mutated = &split.mutated_references[0];
    assert!(matches!(mutated.input, TransactionArgument::Input { .. }));
    assert_eq!(mutated.type_tag, gas_coin);
    // A coin is its id followed by its balance.
    let coin_bcs = |id: &[u8], balance: u64| [id, &balance.to_le_bytes()].concat();
    assert_eq!(mutated.bcs, coin_bcs(coin.as_bytes(), amount - 1_000));
    assert_eq!(split.return_values.len(), 1);
    assert_eq!(split.return_values[0].type_tag, gas_coin);
    assert_eq!(split.return_values[0].bcs[32..], 1_000u64.to_le_bytes());

    let transfer = &dry_run.results[2];
    assert!(transfer.mutated_references.is_empty());
    assert!(transfer.return_values.is_empty());
}

#[tokio::test]
async fn dry_run_reports_a_failing_transaction() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();

    // A split coin that is neither transferred nor destroyed fails the transaction.
    let mut builder = account.graphql_builder();
    builder.split_coins(account.coins[0].id, [1_000u64]);
    let transaction = builder.finish().await.unwrap();

    let dry_run = client.dry_run_transaction(&transaction).await.unwrap();
    let error = dry_run.error.expect("the dry run reported no error");
    assert!(error.contains("UnusedValueWithoutDrop"), "{error}");
    let effects = dry_run.effects.expect("the dry run has no effects");
    assert!(matches!(
        effects.as_v1().status,
        ExecutionStatus::Failure { .. }
    ));
    assert!(dry_run.results.is_empty());
}

#[tokio::test]
async fn dry_run_transaction_kind_needs_no_gas_payment() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();
    let transaction = transfer(&account).await;
    let v1 = transaction.as_v1();
    let price = client.reference_gas_price().await.unwrap().unwrap();

    // The sender alone is enough: the node picks the gas.
    let dry_run = client
        .dry_run_transaction_kind(&v1.kind)
        .sender(account.address)
        .await
        .unwrap();
    assert_eq!(dry_run.error, None);
    assert_success(dry_run.effects.as_ref().unwrap());
    let dry_run_v1 = dry_run.transaction.as_ref().unwrap().as_v1();
    assert_eq!(dry_run_v1.kind, v1.kind);
    assert_eq!(dry_run_v1.sender, account.address);

    // The gas data that is set is the one the transaction runs with.
    let dry_run = client
        .dry_run_transaction_kind(&v1.kind)
        .sender(account.address)
        .gas_budget(v1.gas_payment.budget)
        .gas_price(price)
        .gas_objects(v1.gas_payment.objects.clone())
        .gas_sponsor(account.address)
        .await
        .unwrap();
    assert_eq!(dry_run.error, None);
    assert_eq!(dry_run.transaction, Some(transaction.clone()));
    let effects = dry_run.effects.as_ref().unwrap().as_v1();
    assert_eq!(effects.transaction_digest, transaction.digest());
    // That is what `dry_run_transaction` sends for a whole transaction.
    let full = client.dry_run_transaction(&transaction).await.unwrap();
    assert_eq!(full.transaction, dry_run.transaction);
    assert_eq!(full.results, dry_run.results);
    let full_effects = full.effects.as_ref().unwrap().as_v1();
    assert_eq!(full_effects.changed_objects, effects.changed_objects);

    // A budget below the cost of the transaction fails it.
    let dry_run = client
        .dry_run_transaction_kind(&v1.kind)
        .sender(account.address)
        .gas_budget(1)
        .await;
    match dry_run {
        Ok(dry_run) => assert!(dry_run.error.is_some(), "the budget was not enforced"),
        Err(error) => assert!(error.to_string().contains("udget"), "{error}"),
    }
}

#[tokio::test]
async fn dry_run_skip_checks_lets_another_sender_use_the_objects() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();
    let transaction = transfer(&account).await;
    let kind = &transaction.as_v1().kind;
    // An address that does not own the coin the transaction transfers.
    let stranger = Address::random();

    let checked = client.dry_run_transaction_kind(kind).sender(stranger).await;
    match checked {
        Ok(dry_run) => assert!(dry_run.error.is_some(), "the ownership was not checked"),
        Err(error) => assert!(error.to_string().contains("owned"), "{error}"),
    }

    let unchecked = client
        .dry_run_transaction_kind(kind)
        .sender(stranger)
        .skip_checks(true)
        .await
        .unwrap();
    assert_eq!(unchecked.error, None);
    assert_success(unchecked.effects.as_ref().unwrap());
}
