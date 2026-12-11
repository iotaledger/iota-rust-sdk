// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use base64ct::Encoding;
use futures::{Stream, StreamExt};
use iota_graphql_client::{
    GraphQLResult,
    query_types::{SubscriptionEventFilter, SubscriptionTransactionFilter},
};
use iota_move_types::iota_system::validator::StakingRequestEvent;

use crate::{Account, STAKE, graphql_client, is_localnet, stake, transfer_coin, validator};

/// How long a subscription gets to connect before the transaction it should deliver is sent.
const CONNECT: Duration = Duration::from_secs(2);
const TIMEOUT: Duration = Duration::from_secs(60);

/// The first item of `stream` that `find` maps to a value.
async fn first<T, U>(
    stream: &mut (impl Stream<Item = GraphQLResult<T>> + Unpin),
    find: impl Fn(T) -> Option<U>,
) -> U {
    tokio::time::timeout(TIMEOUT, async {
        loop {
            let item = stream.next().await.expect("the subscription ended");
            if let Some(found) = find(item.expect("the subscription failed")) {
                return found;
            }
        }
    })
    .await
    .expect("the subscription did not deliver the item")
}

#[tokio::test]
async fn transactions_subscription_delivers_the_transactions_of_a_sender() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();
    let mut stream = client
        .transactions_subscription()
        .filter(SubscriptionTransactionFilter::SigningAddress(
            account.address,
        ))
        .subscribe();

    let send = async {
        tokio::time::sleep(CONNECT).await;
        let (transfer, _) = transfer_coin(&account, 0).await;
        let stake = stake(&account, &validator().await, STAKE).await;
        [transfer, stake].map(|effects| effects.as_v1().transaction_digest)
    };
    // The subscription only connects once its stream is polled, so it is read while the
    // transactions are sent.
    let receive = async {
        let first_delivered = first(&mut stream, Some).await;
        [first_delivered, first(&mut stream, Some).await]
    };
    let (sent, delivered) = tokio::join!(send, receive);

    // Nothing else is delivered: the faucet signed the funding, not the account.
    assert_eq!(delivered.each_ref().map(|tx| tx.transaction.digest()), sent);
    for transaction in delivered {
        let digest = transaction.transaction.digest();
        assert_eq!(client.transaction(digest).await.unwrap(), Some(transaction));
    }
}

#[tokio::test]
async fn transactions_subscription_resumes_after_a_digest() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let client = graphql_client();
    let (transfer, _) = transfer_coin(&account, 0).await;
    let stake = stake(&account, &validator().await, STAKE).await;
    let digests = [transfer, stake].map(|effects| effects.as_v1().transaction_digest);

    // Both transactions are in the past: resuming after the first delivers the second, with no
    // need to wait for the subscription to connect.
    let mut stream = client
        .transactions_subscription()
        .filter(SubscriptionTransactionFilter::SigningAddress(
            account.address,
        ))
        .start_after(digests[0])
        .subscribe();
    let delivered = first(&mut stream, Some).await;
    assert_eq!(delivered.transaction.digest(), digests[1]);
    assert_eq!(
        client.transaction(digests[1]).await.unwrap(),
        Some(delivered)
    );

    // The function filter selects the stake among everything executed since the transfer.
    let mut stream = client
        .transactions_subscription()
        .filter(SubscriptionTransactionFilter::Function(
            "0x3::iota_system::request_add_stake".to_owned(),
        ))
        .start_after(digests[0])
        .subscribe();
    // Other tests stake too.
    let delivered = first(&mut stream, |transaction| {
        (transaction.transaction.as_v1().sender == account.address).then_some(transaction)
    })
    .await;
    assert_eq!(delivered.transaction.digest(), digests[1]);
}

#[tokio::test]
async fn events_subscription_delivers_the_event_of_a_stake() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let validator = validator().await;
    let client = graphql_client();
    let (anchor, _) = transfer_coin(&account, 0).await;
    let anchor = anchor.as_v1().transaction_digest;
    stake(&account, &validator, STAKE).await;

    // The stake is in the past: resuming after the transfer before it delivers its event.
    let mut stream = client
        .events_subscription()
        .filter(SubscriptionEventFilter::EmittingModule(
            "0x3::iota_system".to_owned(),
        ))
        .start_after(anchor)
        .subscribe();
    // Other tests stake too.
    let (event, request) = first(&mut stream, |event| {
        let bcs = base64ct::Base64::decode_vec(&event.bcs.0).unwrap();
        let request: StakingRequestEvent = bcs::from_bytes(&bcs).ok()?;
        (request.staker_address == account.address).then_some((event, request))
    })
    .await;
    assert!(
        event
            .move_type
            .repr
            .ends_with("::validator::StakingRequestEvent")
    );
    assert_eq!(event.sender.unwrap().address, account.address);
    assert_eq!(request.amount, STAKE);
    assert_eq!(request.validator_address, validator.address.address);
}
