// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashSet;

use iota_graphql_client::{BcsName, DynamicFieldOutput};
use iota_move_types::iota_framework::{coin::Coin, iota::IOTA};
use iota_transaction_builder::assigned;
use iota_types::{Address, ObjectId, ObjectType, StructTag, TypeTag};
use serde_json::json;

use crate::{Account, collect, created, forward, forward_pages, graphql_client, is_localnet};

/// The `u64` names and values of the fields in the bag of [`Bags`].
const FIELDS: [(u64, u64); 3] = [(1, 10), (2, 20), (3, 30)];
/// The `u64` name of the coin in the object bag of [`Bags`].
const COIN_NAME: u64 = 7;

/// A `0x2::bag::Bag` holding [`FIELDS`] and a `0x2::object_bag::ObjectBag` holding a coin under
/// [`COIN_NAME`], both owned by a fresh account.
struct Bags {
    bag: Address,
    object_bag: Address,
    coin: ObjectId,
}

impl Bags {
    async fn create() -> Self {
        let account = Account::funded().await;
        let coin = account.coins[0].id;

        let mut builder = account.graphql_builder();
        builder
            .move_call(Address::FRAMEWORK, "bag", "new")
            .assign("bag");
        for (name, value) in FIELDS {
            builder
                .move_call(Address::FRAMEWORK, "bag", "add")
                .generics::<(u64, u64)>()
                .arguments((assigned("bag"), name, value));
        }
        builder
            .move_call(Address::FRAMEWORK, "object_bag", "new")
            .assign("object_bag");
        builder
            .move_call(Address::FRAMEWORK, "object_bag", "add")
            .generics::<(u64, Coin<IOTA>)>()
            .arguments((assigned("object_bag"), COIN_NAME, coin));
        builder.transfer_objects(account.address, [assigned("bag"), assigned("object_bag")]);
        let effects = account.execute_with_graphql(builder).await;

        let client = graphql_client();
        let (mut bag, mut object_bag) = (None, None);
        for id in created(&effects).1 {
            let object = client.object(id).await.unwrap().unwrap();
            let ObjectType::Struct(tag) = object.object_type() else {
                continue;
            };
            match tag.name().as_str() {
                "Bag" => bag = Some(id.into()),
                "ObjectBag" => object_bag = Some(id.into()),
                _ => {}
            }
        }
        Self {
            bag: bag.expect("no bag was created"),
            object_bag: object_bag.expect("no object bag was created"),
            coin,
        }
    }
}

fn names(fields: &[DynamicFieldOutput]) -> Vec<u64> {
    fields
        .iter()
        .map(|field| field.deserialize_name(&TypeTag::U64).unwrap())
        .collect()
}

#[tokio::test]
async fn dynamic_field_returns_the_name_and_value() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let bags = Bags::create().await;
    let client = graphql_client();

    for (name, value) in FIELDS {
        let field = client
            .dynamic_field(bags.bag, TypeTag::U64, name)
            .await
            .unwrap()
            .expect("the field was not found");
        assert_eq!(field.deserialize_name::<u64>(&TypeTag::U64).unwrap(), name);
        assert_eq!(field.name.json, Some(json!(name.to_string())));
        assert_eq!(
            field.deserialize_value::<u64>(&TypeTag::U64).unwrap(),
            value
        );
        assert_eq!(field.value_as_json, Some(json!(value.to_string())));

        // The name as its BCS finds the same field.
        let by_bcs = client
            .dynamic_field(bags.bag, TypeTag::U64, BcsName(name.to_le_bytes().to_vec()))
            .await
            .unwrap();
        assert_eq!(by_bcs, Some(field));
    }

    // Neither a name the bag does not hold nor a held name under another type is found.
    let missing = client.dynamic_field(bags.bag, TypeTag::U64, 9u64).await;
    assert_eq!(missing.unwrap(), None);
    let other_type = client.dynamic_field(bags.bag, TypeTag::U8, 1u8).await;
    assert_eq!(other_type.unwrap(), None);
}

#[tokio::test]
async fn dynamic_fields_list_paginate_and_stream() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let bags = Bags::create().await;
    let client = graphql_client();
    let expected: HashSet<_> = FIELDS.into_iter().collect();

    let fields = client.dynamic_fields(bags.bag).await.unwrap();
    assert!(!fields.page_info().has_next_page);
    let listed: HashSet<(u64, u64)> = fields
        .data()
        .iter()
        .map(|field| {
            (
                field.deserialize_name(&TypeTag::U64).unwrap(),
                field.deserialize_value(&TypeTag::U64).unwrap(),
            )
        })
        .collect();
    assert_eq!(fields.data().len(), FIELDS.len());
    assert_eq!(listed, expected);

    let pages = forward_pages(2, |pagination| {
        client.dynamic_fields(bags.bag).pagination(pagination)
    })
    .await;
    assert_eq!(pages.len(), 2);
    let paged: Vec<_> = pages.into_iter().flatten().collect();
    assert_eq!(paged, fields.data());

    let streamed = collect(
        client
            .dynamic_fields(bags.bag)
            .pagination(forward(2, None))
            .stream(),
    )
    .await;
    assert_eq!(names(&streamed), names(fields.data()));
}

#[tokio::test]
async fn dynamic_object_field_returns_the_object() {
    // The faucet is only reachable on localnet.
    if !is_localnet() {
        return;
    }
    let bags = Bags::create().await;
    let client = graphql_client();
    let coin_type = TypeTag::from(StructTag::new_gas_coin());

    let field = client
        .dynamic_object_field(bags.object_bag, TypeTag::U64, COIN_NAME)
        .await
        .unwrap()
        .expect("the field was not found");
    assert_eq!(
        field.deserialize_name::<u64>(&TypeTag::U64).unwrap(),
        COIN_NAME
    );
    let coin: Coin<IOTA> = field.deserialize_value(&coin_type).unwrap();
    assert_eq!(coin.id.object_id(), &bags.coin);
    // The value is the coin as GraphQL serves it by id, now owned by the field.
    let object = client.object(bags.coin).await.unwrap().unwrap();
    assert_eq!(field.value.unwrap().bcs, object.as_struct().contents());
    assert!(object.is_child_object());

    // The bag's listing holds the same field, while its plain dynamic fields under that name hold
    // none.
    let fields = client.dynamic_fields(bags.object_bag).await.unwrap();
    assert_eq!(names(fields.data()), [COIN_NAME]);
    let missing = client
        .dynamic_object_field(bags.object_bag, TypeTag::U64, 9u64)
        .await;
    assert_eq!(missing.unwrap(), None);
    let plain = client
        .dynamic_field(bags.object_bag, TypeTag::U64, COIN_NAME)
        .await;
    assert_eq!(plain.unwrap(), None);
}

#[tokio::test]
async fn system_state_fields_are_found_by_their_listed_name() {
    let client = graphql_client();
    // The system state object keeps its contents in dynamic fields.
    let parent = Address::from(ObjectId::SYSTEM_STATE);
    let fields = client.dynamic_fields(parent).await.unwrap();
    assert!(!fields.is_empty());

    for listed in fields.data() {
        let name = &listed.name;
        let field = client
            .dynamic_field(parent, name.type_tag.clone(), BcsName(name.bcs.clone()))
            .await
            .unwrap()
            .expect("a listed field was not found by its name");
        assert_eq!(&field.name, name);
        // The value changes with every staking request, its type does not.
        assert_eq!(
            field.value.unwrap().type_tag,
            listed.value.as_ref().unwrap().type_tag
        );
    }
}
