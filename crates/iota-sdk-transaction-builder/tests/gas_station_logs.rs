// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Checks that gas station logs leave out the URL credentials and the request headers.
//!
//! This test is the only one in its own test binary, and must stay that way. It captures logs with
//! a subscriber installed for its thread only (`tracing::subscriber::set_default`), while `tracing`
//! decides once per process whether each span or event is enabled, the first time any thread
//! reaches it. When another test reaches the same span on a thread without a subscriber, the span
//! can be cached as disabled for this thread too, and the test fails at random under `cargo test`.

#![cfg(all(feature = "gas-station", not(target_arch = "wasm32")))]

use std::sync::{Arc, Mutex};

use iota_crypto::{IotaSigner, ed25519::Ed25519PrivateKey};
use iota_sdk_transaction_builder::{GasStation, TransactionBuilder};
use iota_types::Address;
use reqwest::header::{AUTHORIZATION, HeaderValue};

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
async fn logs_hide_credentials() {
    let logs = Logs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    // Building the station's HTTP client needs a crypto provider when the workspace enables
    // `rustls-no-provider`.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    // Nothing listens on port 1, so the request fails.
    let station = GasStation::builder(
        "http://user:url-secret@127.0.0.1:1?key=query-secret"
            .parse()
            .unwrap(),
    )
    .header(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer header-secret"),
    )
    .build();

    let keypair = Ed25519PrivateKey::new([9; 32]);
    let mut builder = TransactionBuilder::new(keypair.public_key().derive_address());
    builder
        .move_call(Address::STD, "u64", "sqrt")
        .arguments([64u64]);
    builder.gas_price(1000).gas_budget(5_000_000);
    let transaction = builder.finish().unwrap();
    let signature = keypair.sign_transaction(&transaction).unwrap();
    station
        .execute_reserved_json(7, &transaction, &signature)
        .await
        .unwrap_err();

    let logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("gas_station_request"), "{logs}");
    assert!(logs.contains("request body"), "{logs}");
    assert!(logs.contains("omitted:omitted@127.0.0.1"), "{logs}");
    assert!(!logs.contains("secret"), "{logs}");
}
