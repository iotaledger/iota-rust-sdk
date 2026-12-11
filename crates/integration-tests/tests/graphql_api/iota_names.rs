// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use iota_types::{
    Address,
    iota_names::{Name, NameFormat},
};

use crate::graphql_client;

/// A name nobody registered: its label is half of a fresh random address.
fn unregistered_name() -> Name {
    let label = Address::random().to_string();
    format!("{}.iota", &label[2..34]).parse().unwrap()
}

#[tokio::test]
async fn unregistered_name_resolves_to_no_address() {
    let lookup = graphql_client().iota_names_lookup(unregistered_name());
    assert_eq!(lookup.await.unwrap(), None);
}

#[tokio::test]
async fn address_without_names_has_no_default_name_or_registration() {
    let client = graphql_client();
    let address = Address::random();

    assert_eq!(client.iota_names_default_name(address).await.unwrap(), None);
    for format in [NameFormat::At, NameFormat::Dot] {
        let name = client.iota_names_default_name(address).format(format);
        assert_eq!(name.await.unwrap(), None);
    }
    let registrations = client.iota_names_registrations(address).await.unwrap();
    assert!(registrations.is_empty());
    assert!(!registrations.page_info().has_next_page);
}
