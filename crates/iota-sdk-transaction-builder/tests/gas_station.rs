// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Checks what a [`GasStation`] sends to a station and how it handles what the station answers,
//! against a local server.
//!
//! Needs a TLS provider feature so that the station's default HTTP client also builds in a
//! workspace that enables `reqwest`'s `rustls-no-provider`.

#![cfg(all(
    feature = "gas-station",
    any(feature = "tls-ring", feature = "tls-aws-lc"),
    not(target_arch = "wasm32")
))]

mod common;

use std::time::Duration;

use base64ct::{Base64, Encoding};
use iota_crypto::{IotaSigner, ed25519::Ed25519PrivateKey};
use iota_sdk_transaction_builder::{
    GasSponsor, GasStation, GasStationError, GasStationVersion, TransactionBuilder, Url,
};
use iota_types::{
    Address, ObjectDigest, ObjectId, ObjectReference, Transaction, UserSignature, Version,
};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use serde_json::{Value, json};

const SPONSOR: Address = Address::new([0x5b; Address::LENGTH]);

fn signer() -> Ed25519PrivateKey {
    Ed25519PrivateKey::new([9; 32])
}

fn gas_coin(seed: u8, version: u64) -> ObjectReference {
    ObjectReference::new(
        ObjectId::new([seed; ObjectId::LENGTH]),
        Version::from_u64(version),
        ObjectDigest::new([seed; 32]),
    )
}

/// A builder for a transaction of [`signer`] that has everything but its gas coins.
fn builder() -> TransactionBuilder {
    let mut builder = TransactionBuilder::new(signer().public_key().derive_address());
    builder
        .move_call(Address::STD, "u64", "sqrt")
        .arguments([64u64]);
    builder.gas_price(1000).gas_budget(5_000_000);
    builder
}

fn transaction() -> Transaction {
    builder().finish().unwrap()
}

fn signature() -> UserSignature {
    signer().sign_transaction(&transaction()).unwrap()
}

fn ok(body: impl Into<Vec<u8>>) -> (u16, Vec<u8>) {
    (200, body.into())
}

fn ok_json(body: Value) -> (u16, Vec<u8>) {
    ok(body.to_string())
}

/// The version reply of a station new enough to be used.
fn supported_version() -> (u16, Vec<u8>) {
    ok("0.3.1-0123abc")
}

/// A reservation of `gas_coins`, as the station writes it.
fn reservation(gas_coins: Value) -> (u16, Vec<u8>) {
    ok_json(json!({
        "result": {
            "sponsor_address": SPONSOR,
            "reservation_id": 42,
            "gas_coins": gas_coins,
        }
    }))
}

fn gas_coin_json(coin: ObjectReference, version: Value) -> Value {
    json!({ "objectId": coin.object_id, "version": version, "digest": coin.digest })
}

fn station(url: &str) -> GasStation {
    GasStation::new(url.parse().unwrap())
}

fn response_message(err: &GasStationError) -> Option<&str> {
    match err {
        GasStationError::Response { message, .. } => message.as_deref(),
        _ => None,
    }
}

#[tokio::test]
async fn reserve_gas_returns_the_reservation_of_the_station() {
    let (url, requests) = common::serve(vec![
        supported_version(),
        // The station writes a version as a number or as a string.
        reservation(json!([
            gas_coin_json(gas_coin(1, 7), json!(7)),
            gas_coin_json(gas_coin(2, 8), json!("8")),
        ])),
    ]);
    let station = GasStation::builder(url.parse().unwrap())
        .header(AUTHORIZATION, HeaderValue::from_static("Bearer token"))
        .reservation_duration(Duration::from_secs(90))
        .build();

    let (reservation, gas) = station.reserve_gas(&transaction()).await.unwrap();

    assert_eq!(reservation, 42);
    assert_eq!(gas.owner, SPONSOR);
    assert_eq!(gas.objects, [gas_coin(1, 7), gas_coin(2, 8)]);

    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    let (version_head, _) = &requests[0];
    assert!(version_head.starts_with("GET /version "), "{version_head}");
    let (reserve_head, reserve_body) = &requests[1];
    assert!(
        reserve_head.starts_with("POST /v1/reserve_gas "),
        "{reserve_head}"
    );
    let reserve_head = reserve_head.to_lowercase();
    assert!(
        reserve_head.contains("authorization: bearer token"),
        "{reserve_head}"
    );
    assert!(
        reserve_head.contains("content-type: application/json"),
        "{reserve_head}"
    );
    assert_eq!(
        serde_json::from_str::<Value>(reserve_body).unwrap(),
        json!({ "gas_budget": 5_000_000, "reserve_duration_secs": 90 })
    );
}

#[tokio::test]
async fn the_version_of_a_station_is_asked_once() {
    let coins = || json!([gas_coin_json(gas_coin(1, 7), json!(7))]);
    let (url, requests) = common::serve(vec![
        supported_version(),
        reservation(coins()),
        reservation(coins()),
    ]);
    let station = station(&url);

    station.reserve_gas(&transaction()).await.unwrap();
    station.reserve_gas(&transaction()).await.unwrap();

    let requests = requests.lock().unwrap();
    let paths: Vec<_> = requests
        .iter()
        .map(|(head, _)| head.split(' ').nth(1).unwrap())
        .collect();
    assert_eq!(paths, ["/version", "/v1/reserve_gas", "/v1/reserve_gas"]);
}

#[tokio::test]
async fn a_station_older_than_the_minimum_version_is_rejected() {
    let (url, requests) = common::serve(vec![ok("0.2.9-0123abc")]);

    let err = station(&url).reserve_gas(&transaction()).await.unwrap_err();

    assert!(
        matches!(err, GasStationError::UnsupportedVersion { .. }),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        "invalid gas-station version: got version `0.2.9`, but at least version `0.3.0` is required"
    );
    assert_eq!(requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_version_reply_without_a_version_is_rejected() {
    // No revision after the version, and bytes that are not text.
    for body in [b"0.3.1".to_vec(), vec![0xff, b'-', 0xff]] {
        let (url, _) = common::serve(vec![ok(body)]);
        let err = station(&url).reserve_gas(&transaction()).await.unwrap_err();
        assert!(
            matches!(err, GasStationError::Response { message: None, .. }),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            format!("invalid gas station response from {url}/version")
        );
    }

    let (url, _) = common::serve(vec![ok("x.3.1-0123abc")]);
    let err = station(&url).reserve_gas(&transaction()).await.unwrap_err();
    assert!(matches!(err, GasStationError::VersionParsing(_)), "{err:?}");
    assert_eq!(
        err.to_string(),
        "failed to parse a valid SemVer out of `x.3.1`"
    );
}

#[tokio::test]
async fn a_reservation_the_station_refuses_or_garbles_is_rejected() {
    for (reply, expected) in [
        (ok_json(json!({ "error": "out of gas" })), "out of gas"),
        (ok("not json"), "expected ident"),
        (
            reservation(json!([gas_coin_json(gas_coin(1, 7), json!(-7))])),
            "too small",
        ),
        (
            reservation(json!([gas_coin_json(gas_coin(1, 7), json!("seven"))])),
            "invalid digit",
        ),
    ] {
        let (url, _) = common::serve(vec![supported_version(), reply]);
        let err = station(&url).reserve_gas(&transaction()).await.unwrap_err();
        let message = response_message(&err).unwrap_or_else(|| panic!("{err:?}"));
        assert!(message.contains(expected), "{message}");
        assert!(
            err.to_string().starts_with(&format!(
                "invalid gas station response from {url}/v1/reserve_gas: "
            )),
            "{err}"
        );
    }
}

#[tokio::test]
async fn an_error_status_is_a_request_error() {
    let (url, _) = common::serve(vec![supported_version(), (500, b"on fire".to_vec())]);

    let err = station(&url).reserve_gas(&transaction()).await.unwrap_err();

    assert!(matches!(err, GasStationError::Request { .. }), "{err:?}");
    let display = err.to_string();
    assert!(
        display.starts_with(&format!(
            "request to gas station `{url}/v1/reserve_gas` failed"
        )),
        "{display}"
    );
    assert!(display.contains("500"), "{display}");
}

#[tokio::test]
async fn execute_reserved_sends_the_signed_transaction_and_returns_its_digest() {
    let transaction = transaction();
    let effects = json!({ "transactionDigest": transaction.digest(), "status": "success" });
    let reply = || ok_json(json!({ "effects": effects }));
    let (url, requests) = common::serve(vec![reply(), reply()]);
    let station = station(&url);

    let digest = station
        .execute_reserved(42, &transaction, &signature())
        .await
        .unwrap();
    assert_eq!(digest, transaction.digest());
    // The station's own effects are returned as they came.
    let json_effects = station
        .execute_reserved_json(42, &transaction, &signature())
        .await
        .unwrap();
    assert_eq!(json_effects, effects);

    let requests = requests.lock().unwrap();
    let (head, body) = &requests[0];
    assert!(head.starts_with("POST /v1/execute_tx "), "{head}");
    assert_eq!(
        serde_json::from_str::<Value>(body).unwrap(),
        json!({
            "reservation_id": 42,
            "tx_bytes": Base64::encode_string(&bcs::to_bytes(&transaction).unwrap()),
            "user_sig": signature().to_base64(),
            "request_type": "waitForLocalExecution",
        })
    );
}

#[tokio::test]
async fn an_execution_the_station_refuses_or_garbles_is_rejected() {
    for (reply, expected) in [
        (
            json!({ "error": "reservation expired" }),
            "reservation expired",
        ),
        (json!({ "effects": {} }), "Missing transaction digest"),
        (
            json!({ "effects": { "transactionDigest": "not a digest" } }),
            "",
        ),
    ] {
        let (url, _) = common::serve(vec![ok_json(reply)]);
        let err = station(&url)
            .execute_reserved(42, &transaction(), &signature())
            .await
            .unwrap_err();
        let message = response_message(&err).unwrap_or_else(|| panic!("{err:?}"));
        assert!(message.contains(expected), "{message}");
    }
}

/// The builder reserves gas for its transaction, has the sender sign it with the station's gas
/// coins and hands both to the station.
#[tokio::test]
async fn the_builder_executes_through_the_station() {
    let mut sponsored = builder();
    sponsored.sponsor(SPONSOR).gas([gas_coin(1, 7)]);
    let sponsored = sponsored.finish().unwrap();
    let (url, requests) = common::serve(vec![
        supported_version(),
        reservation(json!([gas_coin_json(gas_coin(1, 7), json!(7))])),
        ok_json(json!({ "effects": { "transactionDigest": sponsored.digest() } })),
    ]);

    let digest = builder()
        .execute_with_gas_sponsor(&station(&url), &signer())
        .await
        .unwrap();

    assert_eq!(digest, sponsored.digest());
    let requests = requests.lock().unwrap();
    let executed: Value = serde_json::from_str(&requests[2].1).unwrap();
    assert_eq!(executed["reservation_id"], 42);
    assert_eq!(
        executed["tx_bytes"],
        Base64::encode_string(&bcs::to_bytes(&sponsored).unwrap())
    );
    assert_eq!(
        executed["user_sig"],
        signer().sign_transaction(&sponsored).unwrap().to_base64()
    );
}

#[tokio::test]
async fn the_default_http_client_names_the_crate_as_user_agent() {
    let (url, requests) = common::serve(vec![ok("")]);
    let url: Url = url.parse().unwrap();
    let station = GasStation::try_new(url.clone()).unwrap();
    assert_eq!(station.url(), &url);

    station.http_client().get(url).send().await.unwrap();

    let head = requests.lock().unwrap()[0].0.to_lowercase();
    let user_agent = concat!(
        "user-agent: iota-sdk-transaction-builder/",
        env!("CARGO_PKG_VERSION")
    );
    assert!(head.contains(user_agent), "{head}");
}

/// A query without a `=` is a secret on its own, not the name of one.
#[test]
fn debug_hides_a_query_that_is_only_a_value() {
    let debug = format!(
        "{:?}",
        GasStation::builder("http://127.0.0.1:1?query-secret".parse().unwrap())
    );
    assert!(debug.contains("omitted"), "{debug}");
    assert!(!debug.contains("secret"), "{debug}");
}

#[test]
fn versions_are_read_from_semver_and_ordered_by_their_numbers() {
    let version: GasStationVersion = "1.2.3".parse().unwrap();
    assert_eq!(version.to_string(), "1.2.3");
    let pre_release: GasStationVersion = "1.2.3-alpha.1".parse().unwrap();
    assert_eq!(pre_release.to_string(), "1.2.3-alpha.1");

    assert!(version < "1.10.0".parse().unwrap());
    assert!(version > "0.99.99".parse().unwrap());
    // The suffix takes no part in the order.
    assert_eq!(
        version.partial_cmp(&pre_release),
        Some(std::cmp::Ordering::Equal)
    );
}

#[test]
fn version_parsing_errors_say_what_is_wrong() {
    for (input, expected) in [
        ("", "an empty string cannot be a valid SemVer"),
        ("1.2", "invalid amount of version segments"),
        ("1.2.3.4", "invalid amount of version segments"),
        ("256.2.3", "failed to parse major version into a number"),
        ("1.x.3", "failed to parse minor version into a number"),
        ("1.2.three", "failed to parse patch version into a number"),
    ] {
        let err = input.parse::<GasStationVersion>().unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("failed to parse a valid SemVer out of `{input}`")
        );
        let source = std::error::Error::source(&err).unwrap().to_string();
        assert!(source.contains(expected), "{source}");
    }
}
