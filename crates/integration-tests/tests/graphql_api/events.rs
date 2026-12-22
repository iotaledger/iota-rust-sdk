// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use base64ct::Encoding;
use iota_graphql_client::query_types::{Event, EventFilter};
use iota_move_types::iota_system::validator::StakingRequestEvent;
use iota_types::{Address, StructTag};
use serde_json::json;

use crate::{
    Account, STAKE, backward, collect, forward, forward_pages, graphql_client, is_localnet, stake,
    validator,
};

const STAKING_REQUEST_EVENT: &str = "0x3::validator::StakingRequestEvent";

fn staking_request(event: &Event) -> StakingRequestEvent {
    let event_type: StructTag = event.move_type.repr.parse().unwrap();
    assert_eq!(event_type, STAKING_REQUEST_EVENT.parse().unwrap());
    let bcs = base64ct::Base64::decode_vec(&event.bcs.0).unwrap();
    bcs::from_bytes(&bcs).unwrap()
}

fn amounts(events: &[Event]) -> Vec<u64> {
    events
        .iter()
        .map(|event| staking_request(event).amount)
        .collect()
}

#[tokio::test]
async fn events_filter_finds_the_event_of_a_stake() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let validator = validator().await;
    let digest = stake(&account, &validator, STAKE)
        .await
        .as_v1()
        .transaction_digest;
    let client = graphql_client();

    let by_digest = client
        .events()
        .filter(EventFilter::default().with_transaction_digest(digest))
        .await
        .unwrap();
    assert_eq!(by_digest.data().len(), 1);
    let event = &by_digest.data()[0];
    assert_eq!(event.sender.as_ref().unwrap().address, account.address);
    let module = event.sending_module.as_ref().unwrap();
    assert_eq!(module.package.address, Address::SYSTEM);
    // The module the transaction called, not the one defining the event.
    assert_eq!(module.name, "iota_system");
    assert!(event.timestamp.is_some());

    let request = staking_request(event);
    assert_eq!(request.staker_address, account.address);
    assert_eq!(request.validator_address, validator.address.address);
    assert_eq!(request.amount, STAKE);
    assert_eq!(event.json["amount"], json!(STAKE.to_string()));
    assert_eq!(
        event.json["staker_address"],
        json!(account.address.to_string())
    );

    // The account sent no other transaction that emits events, so the sender alone selects the
    // same event, as it does narrowed down by type or module.
    let by_sender = EventFilter::default().with_sender(account.address);
    for filter in [
        by_sender.clone(),
        by_sender.clone().with_event_type(STAKING_REQUEST_EVENT),
        by_sender.clone().with_event_type("0x3::validator"),
        by_sender.clone().with_emitting_module("0x3::iota_system"),
        by_sender.clone().with_emitting_module("0x3"),
    ] {
        let events = client.events().filter(filter.clone()).await.unwrap();
        assert_eq!(amounts(events.data()), [STAKE], "filtered by {filter:?}");
        assert_eq!(events.data()[0].bcs.0, event.bcs.0);
    }
    for filter in [
        by_sender
            .clone()
            .with_event_type("0x3::validator::UnstakingRequestEvent"),
        by_sender.clone().with_emitting_module("0x3::validator"),
        EventFilter::default().with_sender(Address::random()),
    ] {
        let events = client.events().filter(filter.clone()).await.unwrap();
        assert!(events.is_empty(), "found events filtered by {filter:?}");
    }
}

#[tokio::test]
async fn events_paginate_and_stream_in_emission_order() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let validator = validator().await;
    let staked = [STAKE, 2 * STAKE, 3 * STAKE];
    for amount in staked {
        stake(&account, &validator, amount).await;
    }
    let client = graphql_client();
    let filter = EventFilter::default().with_sender(account.address);

    let pages = forward_pages(2, |pagination| {
        client
            .events()
            .filter(filter.clone())
            .pagination(pagination)
    })
    .await;
    let pages: Vec<_> = pages.iter().map(|page| amounts(page)).collect();
    assert_eq!(pages, [staked[..2].to_vec(), staked[2..].to_vec()]);

    let streamed = collect(
        client
            .events()
            .filter(filter.clone())
            .pagination(forward(2, None))
            .stream(),
    )
    .await;
    assert_eq!(amounts(&streamed), staked);

    let streamed = collect(
        client
            .events()
            .filter(filter)
            .pagination(backward(2, None))
            .stream(),
    )
    .await;
    assert_eq!(amounts(&streamed), [3 * STAKE, 2 * STAKE, STAKE]);
}

#[tokio::test]
async fn events_page_decodes_whatever_the_network_emitted() {
    let events = graphql_client()
        .events()
        .pagination(backward(10, None))
        .await
        .unwrap();
    assert!(!events.is_empty(), "the network has no events");
    for event in events.data() {
        // Every event names its type and carries the BCS the type describes.
        event.move_type.repr.parse::<StructTag>().unwrap();
        assert!(
            !base64ct::Base64::decode_vec(&event.bcs.0)
                .unwrap()
                .is_empty()
        );
        assert!(event.sending_module.is_some());
    }
}
