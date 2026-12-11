// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use iota_graphql_client::{
    WaitForTransaction,
    faucet::{BatchSendStatusType, FaucetClient, FaucetError},
};
use iota_types::{Address, Owner};

use crate::{graphql_client, is_localnet};

#[tokio::test]
async fn faucet_request_is_tracked_until_the_coins_are_sent() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let faucet = FaucetClient::new_localnet();
    let address = Address::random();
    let id = faucet
        .request(address)
        .await
        .unwrap()
        .expect("the faucet returned no request id");

    let receipt = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let status = faucet.request_status(id.clone()).await.unwrap();
            let status = status.expect("the faucet does not know the request");
            match status.status {
                BatchSendStatusType::Succeeded => return status.transferred_gas_objects,
                BatchSendStatusType::InProgress => {
                    assert!(status.transferred_gas_objects.is_none());
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                other => panic!("unexpected status {other:?}"),
            }
        }
    })
    .await
    .expect("the faucet request did not complete")
    .expect("the completed request has no coins");
    assert!(!receipt.sent.is_empty());

    // The coins are on chain, owned by the address, once their transaction is.
    let client = graphql_client();
    for coin in &receipt.sent {
        client
            .wait_for_transaction(coin.transfer_tx_digest, WaitForTransaction::Finalized)
            .await
            .unwrap();
    }
    let sent: u64 = receipt.sent.iter().map(|coin| coin.amount).sum();
    assert_eq!(client.balance(address).await.unwrap(), Some(sent));
    for coin in &receipt.sent {
        let object = client.object(coin.id).await.unwrap().unwrap();
        assert_eq!(object.owner(), &Owner::Address(address));
        assert_eq!(object.previous_transaction(), coin.transfer_tx_digest);
    }
}

#[tokio::test]
async fn faucet_request_and_wait_returns_the_coins() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let faucet = FaucetClient::new_localnet();
    let client = graphql_client();
    let (first, second) = (Address::random(), Address::random());

    let receipt = faucet.request_and_wait(first).await.unwrap().unwrap();
    // The transaction was executed, though no checkpoint may include it yet.
    for coin in &receipt.sent {
        client
            .wait_for_transaction(coin.transfer_tx_digest, WaitForTransaction::IndexedOnNode)
            .await
            .unwrap();
    }

    let receipt = faucet
        .request_and_wait_for_finalized(second, &client)
        .await
        .unwrap()
        .unwrap();
    // No retry: the coins are in a checkpoint as soon as the call returns.
    for coin in &receipt.sent {
        let finalized = client.is_transaction_finalized(coin.transfer_tx_digest);
        assert!(finalized.await.unwrap());
    }
    let sent: u64 = receipt.sent.iter().map(|coin| coin.amount).sum();
    assert_eq!(client.balance(second).await.unwrap(), Some(sent));
}

#[tokio::test]
async fn faucet_does_not_know_a_request_it_never_got() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let faucet = FaucetClient::new_localnet();

    let unknown = faucet
        .request_status("00000000-0000-4000-8000-000000000000".to_owned())
        .await;
    assert!(
        matches!(unknown, Ok(None) | Err(FaucetError::Request(_))),
        "{unknown:?}"
    );

    let invalid = faucet.request_status("not/a/uuid".to_owned()).await;
    assert!(
        matches!(invalid, Err(FaucetError::InvalidRequestId(_))),
        "{invalid:?}"
    );
}
