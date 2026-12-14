// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! The type tags of mirrors with a hand-written `MoveType` impl. Dynamic field IDs are hashed from
//! the key's type tag, so these must not change.

use iota_sdk_move_types::{
    MoveType,
    iota_framework::{
        deny_list::{AddressKey, ConfigKey, GlobalPauseKey},
        dynamic_object_field::Wrapper,
        object::ID,
        url::Url,
        vec_map::Entry,
        vec_set::VecSet,
    },
    move_stdlib::{
        ascii, bit_vector::BitVector, fixed_point32::FixedPoint32, option::Option,
        type_name::TypeName, uq32_32::UQ32_32, uq64_64::UQ64_64,
    },
};

#[test]
fn id() {
    assert_eq!(ID::type_tag().to_string(), "0x2::object::ID");
}

#[test]
fn dynamic_object_field_wrapper() {
    assert_eq!(
        Wrapper::<ID>::type_tag().to_string(),
        "0x2::dynamic_object_field::Wrapper<0x2::object::ID>"
    );
}

#[test]
fn deny_list_keys() {
    assert_eq!(
        ConfigKey::type_tag().to_string(),
        "0x2::deny_list::ConfigKey"
    );
    assert_eq!(
        AddressKey::type_tag().to_string(),
        "0x2::deny_list::AddressKey"
    );
    assert_eq!(
        GlobalPauseKey::type_tag().to_string(),
        "0x2::deny_list::GlobalPauseKey"
    );
}

#[test]
fn move_stdlib_value_types() {
    assert_eq!(ascii::String::type_tag().to_string(), "0x1::ascii::String");
    assert_eq!(ascii::Char::type_tag().to_string(), "0x1::ascii::Char");
    assert_eq!(
        BitVector::type_tag().to_string(),
        "0x1::bit_vector::BitVector"
    );
    assert_eq!(
        FixedPoint32::type_tag().to_string(),
        "0x1::fixed_point32::FixedPoint32"
    );
    assert_eq!(
        Option::<ID>::type_tag().to_string(),
        "0x1::option::Option<0x2::object::ID>"
    );
    assert_eq!(
        Option::<u64>::type_tag().to_string(),
        "0x1::option::Option<u64>"
    );
    assert_eq!(TypeName::type_tag().to_string(), "0x1::type_name::TypeName");
    assert_eq!(UQ32_32::type_tag().to_string(), "0x1::uq32_32::UQ32_32");
    assert_eq!(UQ64_64::type_tag().to_string(), "0x1::uq64_64::UQ64_64");
}

#[test]
fn framework_value_types() {
    assert_eq!(Url::type_tag().to_string(), "0x2::url::Url");
    assert_eq!(
        VecSet::<ID>::type_tag().to_string(),
        "0x2::vec_set::VecSet<0x2::object::ID>"
    );
    assert_eq!(
        VecSet::<u8>::type_tag().to_string(),
        "0x2::vec_set::VecSet<u8>"
    );
    assert_eq!(
        Entry::<ID, u64>::type_tag().to_string(),
        "0x2::vec_map::Entry<0x2::object::ID, u64>"
    );
    assert_eq!(
        Entry::<u64, ID>::type_tag().to_string(),
        "0x2::vec_map::Entry<u64, 0x2::object::ID>"
    );
}
