// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use base64ct::Encoding;
use iota_graphql_client::BcsName;
use iota_types::{ObjectId, TypeTag};

use crate::{network, test_client};

#[tokio::test]
async fn test_dynamic_field_query() {
    let client = test_client();
    let bcs = base64ct::Base64::decode_vec("AgAAAAAAAAA=").unwrap();
    client
        .dynamic_field(ObjectId::SYSTEM_STATE.into(), TypeTag::U64, BcsName(bcs))
        .await
        .map_err(|e| {
            format!(
                "Dynamic field query failed for {} network. Error: {e}",
                network()
            )
        })
        .unwrap();

    client
        .dynamic_field(ObjectId::SYSTEM_STATE.into(), TypeTag::U64, 2u64)
        .await
        .map_err(|e| {
            format!(
                "Dynamic field query failed for {} network. Error: {e}",
                network()
            )
        })
        .unwrap();
}

#[tokio::test]
async fn test_dynamic_fields_query() {
    let client = test_client();
    client
        .dynamic_fields(ObjectId::SYSTEM_STATE.into())
        .await
        .map_err(|e| {
            format!(
                "Dynamic fields query failed for {} network. Error: {e}",
                network()
            )
        })
        .unwrap();
}
