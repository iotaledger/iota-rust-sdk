// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use crate::{network, test_client};

#[tokio::test]
async fn test_service_config_query() {
    let client = test_client();
    client
        .service_config()
        .await
        .map_err(|e| {
            format!(
                "Service config query failed for {} network: Error: {e}",
                network()
            )
        })
        .unwrap();
}
