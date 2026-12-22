// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use iota_move_types::iota_system::staking_pool::StakedIota;

use crate::{Account, created, graphql_client, grpc_client, is_localnet};

/// One IOTA, the minimum stake.
const STAKE: u64 = 1_000_000_000;

#[tokio::test]
async fn owned_move_objects_decodes_a_stake() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let account = Account::funded().await;
    let graphql = graphql_client();
    let validators = graphql.active_validators().await.unwrap();
    let validator = validators.data().first().expect("no active validators");

    let mut builder = account.graphql_builder();
    builder.stake(STAKE, validator.address.address);
    let effects = account.execute_with_graphql(builder).await;
    let (_, objects) = created(&effects);
    assert_eq!(objects.len(), 1, "expected the stake only");
    let expected = graphql.object(objects[0]).await.unwrap().unwrap();

    let page = grpc_client()
        .owned_move_objects::<StakedIota>(account.address)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page.items.len(), 1);
    assert!(page.next_page_token.is_none());

    let staked = &page.items[0];
    assert_eq!(staked.object_ref(), expected.object_ref());
    assert_eq!(staked.object().id(), &expected.id());
    assert_eq!(staked.object().principal(), STAKE);
    assert_eq!(staked.object().pool_id(), &validator.staking_pool_id);
}
