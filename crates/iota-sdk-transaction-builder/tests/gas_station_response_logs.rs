// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Checks that gas station logs hold the body of a response, cut to its first 4096 bytes.
//!
//! This test is the only one in its own test binary, and must stay that way, for the reason given
//! in `gas_station_logs.rs`.
//!
//! Needs a TLS provider feature so that the station's default HTTP client also builds in a
//! workspace that enables `reqwest`'s `rustls-no-provider`.

#![cfg(all(
    feature = "gas-station",
    any(feature = "tls-ring", feature = "tls-aws-lc"),
    not(target_arch = "wasm32")
))]

mod common;

use std::sync::{Arc, Mutex};

use iota_crypto::{IotaSigner, ed25519::Ed25519PrivateKey};
use iota_sdk_transaction_builder::{GasStation, TransactionBuilder};
use iota_types::Address;

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn logs_hold_the_start_of_response_bodies() {
    let logs = Logs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let (url, _) = common::serve(vec![
        (500, b"station on fire".to_vec()),
        (200, vec![b'x'; 5000]),
    ]);
    let station = GasStation::new(url.parse().unwrap());

    let keypair = Ed25519PrivateKey::new([9; 32]);
    let mut builder = TransactionBuilder::new(keypair.public_key().derive_address());
    builder
        .move_call(Address::STD, "u64", "sqrt")
        .arguments([64u64]);
    builder.gas_price(1000).gas_budget(5_000_000);
    let transaction = builder.finish().unwrap();
    let signature = keypair.sign_transaction(&transaction).unwrap();
    // An error status, then a body that is not the JSON the station is expected to answer with.
    for _ in 0..2 {
        station
            .execute_reserved_json(7, &transaction, &signature)
            .await
            .unwrap_err();
    }

    let logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("response body"), "{logs}");
    assert!(logs.contains("station on fire"), "{logs}");
    let logged = format!("{}… (truncated)", "x".repeat(4096));
    assert!(logs.contains(&logged), "{logs}");
    assert!(!logs.contains(&"x".repeat(4097)), "{logs}");
}
