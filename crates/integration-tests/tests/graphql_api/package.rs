// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashSet;

use futures::StreamExt;
use iota_graphql_client::{MoveAbility, MoveFunction, MoveVisibility};
use iota_types::{Address, Identifier, MovePackage, ObjectId, Version};

use crate::{Account, PublishedPackage, backward, collect, forward, graphql_client, is_localnet};

const MODULE: &str = "test_example";

/// `test_example_v1` and its upgrade to `test_example_v2`, with the latest checkpoint before the
/// first was published.
struct Upgraded {
    checkpoint_before: u64,
    v1: ObjectId,
    v2: ObjectId,
}

impl Upgraded {
    async fn publish() -> Self {
        let checkpoint_before = graphql_client()
            .latest_checkpoint_sequence_number()
            .await
            .unwrap()
            .unwrap();
        let account = Account::funded().await;
        let package = PublishedPackage::publish(&account).await;
        let v2 = package.upgrade(&account).await;
        Self {
            checkpoint_before,
            v1: package.id,
            v2,
        }
    }
}

fn id_and_version(packages: &[MovePackage]) -> Vec<(ObjectId, u64)> {
    packages
        .iter()
        .map(|p| (p.id, p.version.as_u64()))
        .collect()
}

fn function_names(functions: &[MoveFunction]) -> HashSet<&str> {
    functions.iter().map(|f| f.name.as_str()).collect()
}

fn reprs(types: &Option<Vec<iota_graphql_client::OpenMoveType>>) -> Vec<&str> {
    let types = types.as_ref().expect("the types are missing");
    types.iter().map(|t| t.repr.as_str()).collect()
}

#[tokio::test]
async fn package_versions_follow_an_upgrade() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let upgraded = Upgraded::publish().await;
    let (v1, v2) = (Address::from(upgraded.v1), Address::from(upgraded.v2));
    let client = graphql_client();
    let module = Identifier::new(MODULE).unwrap();

    // Without a version, the package is the one stored at the address.
    for (address, id, version) in [(v1, upgraded.v1, 1), (v2, upgraded.v2, 2)] {
        let package = client.package(address).await.unwrap().unwrap();
        assert_eq!((package.id, package.version.as_u64()), (id, version));
        assert_eq!(package.modules.keys().collect::<Vec<_>>(), [&module]);
    }
    // With one, it is that version of the package, wherever it is stored.
    for address in [v1, v2] {
        for (id, version) in [(upgraded.v1, 1), (upgraded.v2, 2)] {
            let package = client
                .package(address)
                .version(Version::from(version))
                .await
                .unwrap()
                .unwrap();
            assert_eq!((package.id, package.version.as_u64()), (id, version));
        }
        let missing = client.package(address).version(Version::from(3)).await;
        assert_eq!(missing.unwrap(), None);

        let latest = client.package_latest(address).await.unwrap().unwrap();
        assert_eq!(latest.id, upgraded.v2);
    }

    let expected = [(upgraded.v1, 1), (upgraded.v2, 2)];
    for address in [v1, v2] {
        let versions = client.package_versions(address).await.unwrap();
        assert_eq!(id_and_version(versions.data()), expected);
    }
    // The bounds are exclusive.
    let after = client
        .package_versions(v1)
        .after_version(Version::from(1))
        .await
        .unwrap();
    assert_eq!(id_and_version(after.data()), expected[1..]);
    let before = client
        .package_versions(v1)
        .before_version(Version::from(2))
        .await
        .unwrap();
    assert_eq!(id_and_version(before.data()), expected[..1]);
    let between = client
        .package_versions(v1)
        .after_version(Version::from(1))
        .before_version(Version::from(2))
        .await
        .unwrap();
    assert!(between.is_empty());

    // The node fails this query once it is given a cursor (iota v1.38.1-rc), so only the first page
    // of each direction is read.
    let first = client
        .package_versions(v1)
        .pagination(forward(1, None))
        .await
        .unwrap();
    assert_eq!(id_and_version(first.data()), expected[..1]);
    assert!(first.page_info().has_next_page);
    let last = client
        .package_versions(v1)
        .pagination(backward(1, None))
        .await
        .unwrap();
    assert_eq!(id_and_version(last.data()), expected[1..]);
    assert!(last.page_info().has_previous_page);
}

#[tokio::test]
async fn packages_list_those_published_between_checkpoints() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let upgraded = Upgraded::publish().await;
    let client = graphql_client();
    let published = [upgraded.v1, upgraded.v2];
    let ids = |packages: &[MovePackage]| -> Vec<ObjectId> {
        let packages = packages.iter().map(|p| p.id);
        packages.filter(|id| published.contains(id)).collect()
    };

    // Other tests publish packages too, so only these two are looked for.
    let since = collect(
        client
            .packages()
            .after_checkpoint(upgraded.checkpoint_before)
            .stream(),
    )
    .await;
    assert_eq!(ids(&since), published);

    let until = collect(
        client
            .packages()
            .after_checkpoint(upgraded.checkpoint_before)
            .before_checkpoint(upgraded.checkpoint_before + 1)
            .stream(),
    )
    .await;
    assert!(until.is_empty(), "found a package between two checkpoints");

    let latest = client
        .latest_checkpoint_sequence_number()
        .await
        .unwrap()
        .unwrap();
    let within = collect(
        client
            .packages()
            .after_checkpoint(upgraded.checkpoint_before)
            .before_checkpoint(latest + 1)
            .pagination(forward(1, None))
            .stream(),
    )
    .await;
    assert_eq!(ids(&within), published);
}

#[tokio::test]
async fn packages_paginate_and_are_served_at_their_address() {
    let client = graphql_client();
    // The oldest packages the network serves: a history that no longer changes.
    let first = client.packages().pagination(forward(2, None)).await;
    let first = first.unwrap();
    assert_eq!(first.data().len(), 2);
    assert!(first.page_info().has_next_page);
    let cursor = first.page_info().end_cursor.clone();
    let second = client.packages().pagination(forward(2, cursor)).await;
    let listed = [first.data(), second.unwrap().data()].concat();
    let ids: HashSet<_> = listed.iter().map(|package| package.id).collect();
    assert_eq!(ids.len(), 4, "a package is listed twice");

    let streamed = collect(
        client
            .packages()
            .pagination(forward(2, None))
            .stream()
            .take(4),
    )
    .await;
    assert_eq!(streamed, listed);

    for package in listed {
        let version = package.version;
        let at_address = client.package(Address::from(package.id)).version(version);
        assert_eq!(at_address.await.unwrap(), Some(package));
    }
}

#[tokio::test]
async fn framework_package_is_served_at_its_address() {
    let client = graphql_client();
    let package = client.package(Address::FRAMEWORK).await.unwrap().unwrap();
    assert_eq!(package.id, ObjectId::FRAMEWORK);
    for module in ["coin", "object", "transfer"] {
        let module = Identifier::new(module).unwrap();
        assert!(package.modules.contains_key(&module), "{module} is missing");
    }

    // A system package is upgraded in place, so its latest version is the one at its address.
    let latest = client.package_latest(Address::FRAMEWORK).await.unwrap();
    assert_eq!(latest, Some(package));
}

#[tokio::test]
async fn unknown_package_is_none() {
    let client = graphql_client();
    let unknown = Address::random();

    assert_eq!(client.package(unknown).await.unwrap(), None);
    assert_eq!(client.package_latest(unknown).await.unwrap(), None);
    assert!(client.package_versions(unknown).await.unwrap().is_empty());
    let function = client.normalized_move_function(unknown, "coin", "value");
    assert_eq!(function.await.unwrap(), None);
    let module = client.normalized_move_module(unknown, "coin");
    assert!(module.await.unwrap().is_none());
}

#[tokio::test]
async fn normalized_move_function_describes_a_framework_function() {
    let client = graphql_client();
    let function = client
        .normalized_move_function(Address::FRAMEWORK, "coin", "value")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(function.name, "value");
    assert_eq!(function.visibility, Some(MoveVisibility::Public));
    assert_eq!(function.is_entry, Some(false));
    assert_eq!(
        reprs(&function.parameters),
        [format!("&{}::coin::Coin<$0>", Address::FRAMEWORK)]
    );
    assert_eq!(reprs(&function.return_), ["u64"]);
    // `T` is unconstrained.
    let type_parameters = function.type_parameters.as_ref().unwrap();
    assert_eq!(type_parameters.len(), 1);
    assert!(type_parameters[0].constraints.is_empty());

    for (module, function) in [("coin", "unknown"), ("unknown", "value")] {
        let function = client.normalized_move_function(Address::FRAMEWORK, module, function);
        assert_eq!(function.await.unwrap(), None);
    }
}

#[tokio::test]
async fn normalized_move_function_follows_an_upgrade() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let upgraded = Upgraded::publish().await;
    let (v1, v2) = (Address::from(upgraded.v1), Address::from(upgraded.v2));
    let client = graphql_client();

    let double = client
        .normalized_move_function(v1, MODULE, "double")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(double.visibility, Some(MoveVisibility::Public));
    assert_eq!(double.is_entry, Some(false));
    assert_eq!(reprs(&double.parameters), ["u64"]);
    assert_eq!(reprs(&double.return_), ["u64"]);
    assert_eq!(double.type_parameters, Some(vec![]));

    let new = client
        .normalized_move_function(v1, MODULE, "new")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        reprs(&new.parameters),
        [
            format!("{}::string::String", Address::STD),
            format!("&mut {}::tx_context::TxContext", Address::FRAMEWORK),
        ]
    );
    // The type is defined by the first version of the package, whichever one is asked.
    assert_eq!(reprs(&new.return_), [format!("{v1}::{MODULE}::Object")]);

    // `default_name` came with the upgrade.
    let default_name = || client.normalized_move_function(v1, MODULE, "default_name");
    assert_eq!(default_name().await.unwrap(), None);
    let at_v2 = default_name().version(Version::from(2)).await.unwrap();
    assert_eq!(
        at_v2.as_ref().map(|f| f.name.as_str()),
        Some("default_name")
    );
    let from_v2 = client.normalized_move_function(v2, MODULE, "default_name");
    assert_eq!(from_v2.await.unwrap(), at_v2);
    let back_at_v1 = client
        .normalized_move_function(v2, MODULE, "default_name")
        .version(Version::from(1));
    assert_eq!(back_at_v1.await.unwrap(), None);
}

#[tokio::test]
async fn normalized_move_module_describes_a_published_module() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let upgraded = Upgraded::publish().await;
    let v1 = Address::from(upgraded.v1);
    let client = graphql_client();

    let module = client
        .normalized_move_module(v1, MODULE)
        .await
        .unwrap()
        .unwrap();
    assert!(module.file_format_version > 0);
    assert!(module.friends.is_empty());
    // The module defines no enum.
    assert!(module.enums.is_none_or(|enums| enums.is_empty()));
    let functions = module.functions.unwrap();
    assert_eq!(function_names(functions.data()), ["new", "double"].into());

    let structs = module.structs.unwrap();
    assert_eq!(structs.data().len(), 1);
    let object = &structs.data()[0];
    assert_eq!(object.name, "Object");
    assert_eq!(object.abilities, Some(vec![MoveAbility::Key]));
    assert_eq!(object.type_parameters, Some(vec![]));
    let fields: Vec<_> = object
        .fields
        .as_ref()
        .unwrap()
        .iter()
        .map(|f| (f.name.as_str(), f.move_type.as_ref().unwrap().repr.clone()))
        .collect();
    assert_eq!(
        fields,
        [
            ("id", format!("{}::object::UID", Address::FRAMEWORK)),
            ("name", format!("{}::string::String", Address::STD)),
        ]
    );

    // The upgrade added a function to the module.
    let at_v2 = client
        .normalized_move_module(v1, MODULE)
        .version(Version::from(2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        function_names(at_v2.functions.unwrap().data()),
        ["new", "double", "default_name"].into()
    );

    // The functions of a module are paginated on their own.
    let first = client
        .normalized_move_module(v1, MODULE)
        .functions_pagination(forward(1, None))
        .await
        .unwrap()
        .unwrap()
        .functions
        .unwrap();
    assert_eq!(first.data().len(), 1);
    assert!(first.page_info().has_next_page);
    let second = client
        .normalized_move_module(v1, MODULE)
        .functions_pagination(forward(1, first.page_info().end_cursor.clone()))
        .await
        .unwrap()
        .unwrap()
        .functions
        .unwrap();
    assert!(!second.page_info().has_next_page);
    let mut paged = first.data().to_vec();
    paged.extend_from_slice(second.data());
    assert_eq!(paged, functions.data());
}

#[tokio::test]
async fn normalized_move_module_paginates_a_framework_module() {
    let client = graphql_client();
    let coin = |limit| {
        client
            .normalized_move_module(Address::FRAMEWORK, "coin")
            .functions_pagination(forward(limit, None))
            .structs_pagination(forward(2, None))
    };

    let module = coin(3).await.unwrap().unwrap();
    let functions = module.functions.unwrap();
    assert_eq!(functions.data().len(), 3);
    assert!(functions.page_info().has_next_page);
    let structs = module.structs.unwrap();
    assert_eq!(structs.data().len(), 2);
    assert!(structs.page_info().has_next_page);

    // The paginations are independent: more functions come with the same structs.
    let more = coin(5).await.unwrap().unwrap();
    let more_functions = more.functions.unwrap();
    assert_eq!(more_functions.data()[..3], *functions.data());
    assert_eq!(more.structs.unwrap().data(), structs.data());
}
