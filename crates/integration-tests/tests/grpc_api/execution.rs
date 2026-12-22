// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use iota_crypto::{IotaSigner, ed25519::Ed25519PrivateKey};
use iota_grpc_client::{SimulateTransactionInput, read_mask_fields::TransactionField};
use iota_types::{
    Address, ExecutionStatus, ObjectId, Owner, SignedTransaction, Transaction, TransactionEffects,
};

use crate::{Account, assert_success, graphql_client, grpc_client, is_localnet, wait_for_graphql};

/// A transaction built through GraphQL that sends the faucet coin at `coin` to a fresh address,
/// paying gas with the faucet coin at `gas_coin`.
async fn transfer_coin(
    account: &Account,
    coin: usize,
    gas_coin: usize,
) -> (Transaction, ObjectId, Address) {
    let coin = account.coins[coin].id;
    let recipient = Address::random();
    let mut builder = account.graphql_builder_paid_with(gas_coin);
    builder.transfer_objects(recipient, [coin]);
    (builder.finish().await.unwrap(), coin, recipient)
}

fn sign(key: &Ed25519PrivateKey, transaction: Transaction) -> SignedTransaction {
    let signature = key.sign_transaction(&transaction).unwrap();
    SignedTransaction {
        transaction,
        signatures: vec![signature],
    }
}

/// Check through GraphQL that `recipient` owns `coin` after `effects`, which the gRPC node
/// returned.
async fn assert_transferred(effects: &TransactionEffects, coin: ObjectId, recipient: Address) {
    let digest = effects.as_v1().transaction_digest;
    wait_for_graphql(digest).await;
    let graphql = graphql_client();
    assert_eq!(
        &graphql.transaction_effects(digest).await.unwrap().unwrap(),
        effects
    );
    let object = graphql.object(coin).await.unwrap().unwrap();
    assert_eq!(object.owner(), &Owner::Address(recipient));
}

#[tokio::test]
async fn execute_transaction_built_through_graphql() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let (transaction, coin, recipient) = transfer_coin(&account, 0, 1).await;
    let digest = transaction.digest();

    let executed = grpc_client()
        .execute_transaction(sign(&account.key, transaction))
        .await
        .unwrap()
        .into_inner();
    let effects = executed.effects().unwrap().effects().unwrap();
    assert_success(&effects);
    assert_eq!(effects.as_v1().transaction_digest, digest);

    // The default read mask also returns the objects the transaction wrote.
    let outputs: Vec<iota_types::Object> = executed.output_objects().unwrap().try_into().unwrap();
    let output = outputs
        .iter()
        .find(|object| object.id() == coin)
        .expect("the transferred coin is not among the output objects");
    assert_eq!(output.owner(), &Owner::Address(recipient));

    assert_transferred(&effects, coin, recipient).await;
}

#[tokio::test]
async fn execute_transaction_waits_for_its_checkpoint() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let (transaction, coin, recipient) = transfer_coin(&account, 0, 1).await;

    let executed = grpc_client()
        .execute_transaction(sign(&account.key, transaction))
        .checkpoint_inclusion_timeout_ms(30_000)
        .read_mask([
            TransactionField::EFFECTS,
            TransactionField::CHECKPOINT,
            TransactionField::TIMESTAMP,
        ])
        .await
        .unwrap()
        .into_inner();
    let effects = executed.effects().unwrap().effects().unwrap();
    assert_success(&effects);
    assert_transferred(&effects, coin, recipient).await;

    let checkpoint = graphql_client()
        .checkpoint_by_sequence_number(executed.checkpoint_sequence_number().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(checkpoint.timestamp_ms, executed.timestamp_ms().unwrap());
}

#[tokio::test]
async fn execute_transactions_reports_a_bad_signature_in_its_slot() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    // Distinct coins, so the transactions do not conflict.
    assert!(account.coins.len() >= 5);
    let (first, first_coin, first_recipient) = transfer_coin(&account, 0, 1).await;
    let (second, second_coin, second_recipient) = transfer_coin(&account, 2, 3).await;
    let (third, _, _) = transfer_coin(&account, 4, 1).await;
    let wrongly_signed = sign(&Ed25519PrivateKey::random(), third);

    let results = grpc_client()
        .execute_transactions(vec![
            sign(&account.key, first),
            sign(&account.key, second),
            wrongly_signed,
        ])
        .await
        .unwrap()
        .into_inner();
    assert_eq!(results.len(), 3);

    let mut results = results.into_iter();
    for (coin, recipient) in [
        (first_coin, first_recipient),
        (second_coin, second_recipient),
    ] {
        let effects = results
            .next()
            .unwrap()
            .unwrap()
            .effects()
            .unwrap()
            .effects()
            .unwrap();
        assert_success(&effects);
        assert_transferred(&effects, coin, recipient).await;
    }
    assert!(
        results.next().unwrap().is_err(),
        "a transaction signed by another key was executed"
    );
}

#[tokio::test]
async fn simulate_transaction_matches_graphql_dry_run() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let (transaction, coin, _) = transfer_coin(&account, 0, 1).await;
    let graphql = graphql_client();
    let before = graphql.object(coin).await.unwrap().unwrap();

    let simulated = grpc_client()
        .simulate_transaction(transaction.clone())
        .await
        .unwrap()
        .into_inner();
    let effects = simulated
        .executed_transaction()
        .unwrap()
        .effects()
        .unwrap()
        .effects()
        .unwrap();
    assert_success(&effects);

    let expected = graphql
        .dry_run_transaction(&transaction)
        .await
        .unwrap()
        .effects
        .unwrap();
    let (effects, expected) = (effects.as_v1(), expected.as_v1());
    assert_eq!(effects.transaction_digest, transaction.digest());
    assert_eq!(effects.transaction_digest, expected.transaction_digest);
    assert_eq!(effects.gas_cost_summary, expected.gas_cost_summary);
    assert_eq!(effects.changed_objects, expected.changed_objects);

    // Nothing was executed.
    assert_eq!(graphql.object(coin).await.unwrap().unwrap(), before);
}

#[tokio::test]
async fn simulate_transactions_reports_each_outcome() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let (transfer, _, _) = transfer_coin(&account, 0, 1).await;

    // `0x1::option::destroy_some` aborts on `none`. The budget is set as estimating it would run
    // into the abort.
    let mut builder = account.graphql_builder();
    builder
        .move_call(Address::STD, "option", "destroy_some")
        .generics::<u64>()
        .arguments([None::<u64>]);
    builder.gas_budget(50_000_000);
    let aborting = builder.finish().await.unwrap();

    let results = grpc_client()
        .simulate_transactions(vec![
            SimulateTransactionInput::new(transfer),
            SimulateTransactionInput::new(aborting.clone()),
        ])
        .await
        .unwrap()
        .into_inner();
    assert_eq!(results.len(), 2);

    let statuses: Vec<ExecutionStatus> = results
        .into_iter()
        .map(|result| {
            result
                .unwrap()
                .executed_transaction()
                .unwrap()
                .effects()
                .unwrap()
                .effects()
                .unwrap()
                .as_v1()
                .status
                .clone()
        })
        .collect();
    assert_eq!(statuses[0], ExecutionStatus::Success);

    let expected = graphql_client()
        .dry_run_transaction(&aborting)
        .await
        .unwrap()
        .effects
        .unwrap();
    assert_ne!(statuses[1], ExecutionStatus::Success);
    assert_eq!(statuses[1], expected.as_v1().status);
}
