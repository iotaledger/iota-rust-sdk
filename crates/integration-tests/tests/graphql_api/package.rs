// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use iota_types::Address;

use crate::{network, test_client};

#[tokio::test]
async fn test_package() {
    let client = test_client();
    client
        .package(Address::FRAMEWORK)
        .await
        .map_err(|e| format!("Package query failed for {} network. Error: {e}", network()))
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn test_latest_package_query() {
    let client = test_client();
    client
        .package_latest(Address::FRAMEWORK)
        .await
        .map_err(|e| {
            format!(
                "Latest package query failed for {} network. Error: {e}",
                network()
            )
        })
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn test_packages_query() {
    let client = test_client();
    let packages = client
        .packages()
        .await
        .map_err(|e| {
            format!(
                "Packages query failed for {} network. Error: {e}",
                network()
            )
        })
        .unwrap();

    assert!(
        !packages.is_empty(),
        "Packages query returned no data for {} network",
        network()
    );
}
