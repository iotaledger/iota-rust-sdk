// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use crate::{network, test_client};

#[tokio::test]
async fn test_events_query() {
    let client = test_client();
    let events = client
        .events()
        .await
        .map_err(|e| format!("Events query failed for {} network: Error {e}", network()))
        .unwrap();
    assert!(
        !events.is_empty(),
        "Events query returned no data for {} network",
        network()
    );
}
