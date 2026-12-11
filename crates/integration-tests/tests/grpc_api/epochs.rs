// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use iota_grpc_client::read_mask_fields::{EpochField, EpochReadMask};

use crate::{graphql_client, grpc_client};

#[tokio::test]
async fn epoch_matches_graphql() {
    let graphql = graphql_client();
    let expected = graphql.epoch().await.unwrap().unwrap();

    let epoch = grpc_client()
        .epoch()
        .epoch_number(expected.epoch_id)
        .read_mask(EpochReadMask::from([
            EpochField::EPOCH,
            EpochField::FIRST_CHECKPOINT,
            EpochField::REFERENCE_GAS_PRICE,
            EpochField::PROTOCOL_CONFIG_PROTOCOL_VERSION,
        ]))
        .await
        .unwrap()
        .into_inner();

    assert_eq!(epoch.epoch_id().unwrap(), expected.epoch_id);
    assert_eq!(
        epoch.gas_price().unwrap(),
        u64::try_from(expected.reference_gas_price.unwrap()).unwrap()
    );
    assert_eq!(
        epoch.protocol_config().unwrap().protocol_version,
        expected.protocol_configs.map(|c| c.protocol_version)
    );

    // The first checkpoint opens the epoch: GraphQL has it in this epoch and the one before it in
    // the previous epoch.
    let first = epoch.first_checkpoint_sequence_number().unwrap();
    let first_summary = graphql
        .checkpoint_by_sequence_number(first)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first_summary.epoch, expected.epoch_id);
    if first > 0 {
        let previous = graphql
            .checkpoint_by_sequence_number(first - 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(previous.epoch + 1, expected.epoch_id);
        assert!(previous.end_of_epoch_data.is_some());
    }
}

#[tokio::test]
async fn past_epoch_ends_at_the_checkpoint_graphql_closes_it_with() {
    let graphql = graphql_client();
    let current = graphql.epoch().await.unwrap().unwrap().epoch_id;
    let Some(past) = current.checked_sub(1) else {
        return;
    };

    let epoch = grpc_client()
        .epoch()
        .epoch_number(past)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(epoch.epoch_id().unwrap(), past);
    let last = epoch
        .last_checkpoint_sequence_number()
        .unwrap()
        .expect("a past epoch has a last checkpoint");
    assert!(epoch.end_ms().unwrap().is_some());

    let summary = graphql
        .checkpoint_by_sequence_number(last)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(summary.epoch, past);
    assert!(summary.end_of_epoch_data.is_some());
}

#[tokio::test]
async fn reference_gas_price_matches_graphql() {
    let expected = graphql_client()
        .reference_gas_price()
        .await
        .unwrap()
        .unwrap();
    let price = grpc_client()
        .reference_gas_price()
        .await
        .unwrap()
        .into_inner();
    assert_eq!(price, expected);
}
