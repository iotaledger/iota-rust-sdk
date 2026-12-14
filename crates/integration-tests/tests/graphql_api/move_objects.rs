// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use futures::StreamExt;
use iota_move_types::iota_framework::{coin::Coin, iota::IOTA};

use crate::{network, test_client};

#[tokio::test]
async fn test_move_objects_query() {
    let client = test_client();
    let coins = client
        .move_objects::<Coin<IOTA>>()
        .await
        .map_err(|e| {
            format!(
                "Move objects query failed for {} network: Error {e}",
                network()
            )
        })
        .unwrap();
    assert!(
        !coins.is_empty(),
        "Move objects query returned no data for {} network",
        network()
    );
}

/// The type filter comes from `T`, so a page reached this way holds only objects of that type —
/// every one of them decoded, or the call failed.
#[tokio::test]
async fn test_move_objects_stream() {
    let client = test_client();
    let mut stream = client.move_objects::<Coin<IOTA>>().stream();
    stream
        .next()
        .await
        .unwrap_or_else(|| {
            panic!(
                "Move objects stream yielded nothing for {} network",
                network()
            )
        })
        .map_err(|e| {
            format!(
                "Move objects stream failed for {} network: Error {e}",
                network()
            )
        })
        .unwrap();
}
