// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use futures::StreamExt;
use iota_graphql_client::faucet::FaucetClient;
use iota_types::{Address, Ed25519PublicKey, StructTag};
use tokio::time;

use crate::{network, test_client};

/// Number of coins expected from a faucet request.
const NUM_COINS_FROM_FAUCET: usize = 5;

#[tokio::test]
async fn test_coins_query() {
    let client = test_client();
    client
        .coins(Address::STD)
        .await
        .map_err(|e| format!("Coins query failed for {} network: Error {e}", network()))
        .unwrap();
}

#[tokio::test]
async fn test_coins_stream() {
    let client = test_client();
    // The testnet and devnet faucets are web-only and expose no programmatic gas endpoint, so this
    // test can only fund an address on localnet.
    if network() != "local" {
        return;
    }
    let faucet = FaucetClient::new_localnet();
    let key = Ed25519PublicKey::random();
    let address = key.derive_address();
    faucet
        .request_and_wait_for_finalized(address, &client)
        .await
        .unwrap();

    const MAX_RETRIES: u32 = 10;
    const RETRY_DELAY: time::Duration = time::Duration::from_secs(1);

    // Retry until the expected number of coins is streamed. Indexer lag can return a successful
    // but incomplete page, so retry on a low count as well as on a stream error, re-counting
    // from scratch each attempt.
    let mut num_coins = 0;
    for attempt in 0..MAX_RETRIES {
        num_coins = 0;
        let mut stream = client.coins(address).stream();
        let mut errored = false;
        while let Some(result) = stream.next().await {
            match result {
                Ok(_) => num_coins += 1,
                Err(_) => {
                    errored = true;
                    break;
                }
            }
        }

        if !errored && num_coins >= NUM_COINS_FROM_FAUCET {
            break;
        }
        if attempt < MAX_RETRIES - 1 {
            time::sleep(RETRY_DELAY).await;
        }
    }

    assert!(
        num_coins >= NUM_COINS_FROM_FAUCET,
        "expected at least {NUM_COINS_FROM_FAUCET} coins for {address}, got {num_coins}"
    );
}

#[tokio::test]
async fn test_coin_metadata_query() {
    let client = test_client();
    client
        .coin_metadata(StructTag::new_gas())
        .await
        .map_err(|e| {
            format!(
                "Coin metadata query failed for {} network: Error: {e}",
                network()
            )
        })
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn test_total_supply() {
    let client = test_client();
    client
        .total_supply(StructTag::new_gas())
        .await
        .map_err(|e| {
            format!(
                "Total supply query failed for {} network. Error: {e}",
                network()
            )
        })
        .unwrap()
        .unwrap();
}
