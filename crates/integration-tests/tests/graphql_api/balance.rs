// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use iota_types::Address;

use crate::{network, test_client};

#[tokio::test]
async fn test_balance_query() {
    let client = test_client();
    client
        .balance(Address::STD)
        .await
        .map_err(|e| format!("Balance query failed for {} network: Error: {e}", network()))
        .unwrap();
}
