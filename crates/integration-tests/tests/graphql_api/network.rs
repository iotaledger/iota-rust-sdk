// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashSet;

use iota_graphql_client::query_types::Validator;
use iota_types::Address;

use crate::{collect, forward, forward_pages, graphql_client};

/// Far more epochs than a network goes through while a test runs.
const FAR_AHEAD: u64 = 1_000_000;

fn addresses(validators: &[Validator]) -> Vec<Address> {
    validators.iter().map(|v| v.address.address).collect()
}

#[tokio::test]
async fn chain_id_is_the_start_of_the_genesis_checkpoint_digest() {
    let client = graphql_client();
    let genesis = client
        .checkpoint_by_sequence_number(0)
        .await
        .unwrap()
        .expect("the genesis checkpoint is not available");
    let expected: String = genesis.digest().bytes()[..4]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    assert_eq!(client.chain_id().await.unwrap(), expected);
}

#[tokio::test]
async fn reference_gas_price_is_the_one_of_the_epoch() {
    let client = graphql_client();
    let epoch = client.epoch().await.unwrap().unwrap();
    let expected: u64 = epoch.reference_gas_price.unwrap().0.parse().unwrap();
    assert!(expected > 0);

    let by_number = client
        .reference_gas_price()
        .epoch_number(epoch.epoch_id)
        .await
        .unwrap();
    assert_eq!(by_number, Some(expected));
    // The validators vote on the price for each epoch, but none changes it during these tests.
    assert_eq!(client.reference_gas_price().await.unwrap(), Some(expected));

    let unknown = client
        .reference_gas_price()
        .epoch_number(epoch.epoch_id + FAR_AHEAD)
        .await
        .unwrap();
    assert_eq!(unknown, None);
}

#[tokio::test]
async fn protocol_config_defaults_to_the_version_of_the_epoch() {
    let client = graphql_client();
    let epoch = client.epoch().await.unwrap().unwrap();
    let version = epoch.protocol_configs.unwrap().protocol_version;

    let latest = client.protocol_config().await.unwrap();
    assert_eq!(latest.protocol_version, version);
    assert!(!latest.feature_flags.is_empty());
    // A limit every version has set.
    let max_gas_payment_objects = latest
        .configs
        .iter()
        .find(|config| config.key == "max_gas_payment_objects")
        .expect("the limit on gas payment objects is missing")
        .value
        .as_ref()
        .unwrap();
    assert!(max_gas_payment_objects.parse::<u64>().unwrap() > 0);

    let by_version = client.protocol_config().version(version).await.unwrap();
    assert_eq!(by_version.protocol_version, version);
    let keys = |configs: &iota_graphql_client::query_types::ProtocolConfigs| -> Vec<String> {
        configs.configs.iter().map(|c| c.key.clone()).collect()
    };
    assert_eq!(keys(&by_version), keys(&latest));

    // The first version is still served, with the limit it already had.
    let first = client.protocol_config().version(1).await.unwrap();
    assert_eq!(first.protocol_version, 1);
    assert!(keys(&first).contains(&"max_gas_payment_objects".to_owned()));
}

#[tokio::test]
async fn active_validators_list_the_committee_of_the_epoch() {
    let client = graphql_client();
    let epoch = client.epoch().await.unwrap().unwrap().epoch_id;
    let validators = client
        .active_validators()
        .epoch_number(epoch)
        .await
        .unwrap();
    assert!(!validators.is_empty(), "the epoch has no validators");

    let pools: HashSet<_> = validators
        .data()
        .iter()
        .map(|v| v.staking_pool_id)
        .collect();
    assert_eq!(
        pools.len(),
        validators.data().len(),
        "a pool is listed twice"
    );
    for validator in validators.data() {
        assert!(validator.name.is_some());
        assert!(validator.staking_pool_iota_balance.is_some());
    }

    // A localnet keeps its committee, and the public ones only change it at an epoch boundary.
    let latest = client.active_validators().await.unwrap();
    if client.epoch().await.unwrap().unwrap().epoch_id == epoch {
        assert_eq!(addresses(latest.data()), addresses(validators.data()));
    }

    let unknown = client
        .active_validators()
        .epoch_number(epoch + FAR_AHEAD)
        .await
        .unwrap();
    assert!(unknown.is_empty());
}

#[tokio::test]
async fn active_validators_paginate_and_stream() {
    let client = graphql_client();
    let epoch = client.epoch().await.unwrap().unwrap().epoch_id;
    let expected = collect(client.active_validators().epoch_number(epoch).stream()).await;
    assert!(!expected.is_empty());

    // Two pages, unless the committee is a single validator.
    let limit = expected.len().div_ceil(2) as i32;
    let pages = forward_pages(limit, |pagination| {
        client
            .active_validators()
            .epoch_number(epoch)
            .pagination(pagination)
    })
    .await;
    assert_eq!(pages.len(), expected.len().min(2));
    let paged: Vec<_> = pages.into_iter().flatten().collect();
    assert_eq!(addresses(&paged), addresses(&expected));

    let streamed = collect(
        client
            .active_validators()
            .epoch_number(epoch)
            .pagination(forward(limit, None))
            .stream(),
    )
    .await;
    assert_eq!(addresses(&streamed), addresses(&expected));
}
