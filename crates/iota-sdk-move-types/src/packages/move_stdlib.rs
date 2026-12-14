// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Types from the Move standard library (system package `0x1`).

/// Types from `0x1::fixed_point32`.
pub mod fixed_point32 {
    /// Rust version of the Move `std::fixed_point32::FixedPoint32` type.
    ///
    /// A fixed-point numeric type with 32 fractional bits, represented by an underlying `u64`.
    ///
    /// # BCS
    ///
    /// The BCS serialized form of this type is specified in
    /// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-move-types/bcs-schema.abnf).
    #[derive(Clone, Debug, Default, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct FixedPoint32 {
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub value: u64,
    }

    impl FixedPoint32 {
        pub const fn new(value: u64) -> Self {
            Self { value }
        }
    }

    impl crate::MoveType for FixedPoint32 {
        /// `0x1::fixed_point32::FixedPoint32`.
        fn type_tag() -> iota_types::TypeTag {
            iota_types::TypeTag::Struct(Box::new(iota_types::StructTag::new(
                iota_types::Address::STD,
                iota_types::Identifier::from_static("fixed_point32"),
                iota_types::Identifier::from_static("FixedPoint32"),
                Vec::new(),
            )))
        }
    }
}

/// Types from `0x1::ascii`.
pub mod ascii {
    /// Rust version of the Move `std::ascii::String` type.
    ///
    /// The Move type guarantees that all bytes are valid ASCII. This Rust mirror does **not**
    /// enforce that invariant — it is up to the caller. Wire format: a length-prefixed byte vector.
    ///
    /// # BCS
    ///
    /// The BCS serialized form of this type is specified in
    /// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-move-types/bcs-schema.abnf).
    #[derive(Clone, Debug, Default, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct String {
        pub bytes: Vec<u8>,
    }

    impl String {
        pub const fn new(bytes: Vec<u8>) -> Self {
            Self { bytes }
        }
    }

    impl crate::MoveType for String {
        /// `0x1::ascii::String`.
        fn type_tag() -> iota_types::TypeTag {
            iota_types::TypeTag::Struct(Box::new(iota_types::StructTag::new_ascii_string()))
        }
    }

    /// Fails only on bytes that are not UTF-8: like the mirror itself, the conversion does not
    /// check for ASCII, so non-ASCII UTF-8 converts too.
    impl TryFrom<String> for std::string::String {
        type Error = std::string::FromUtf8Error;

        fn try_from(value: String) -> Result<Self, Self::Error> {
            Self::from_utf8(value.bytes)
        }
    }

    /// Rust version of the Move `std::ascii::Char` type.
    ///
    /// # BCS
    ///
    /// The BCS serialized form of this type is specified in
    /// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-move-types/bcs-schema.abnf).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Char {
        pub byte: u8,
    }

    impl Char {
        pub const fn new(byte: u8) -> Self {
            Self { byte }
        }
    }

    impl crate::MoveType for Char {
        /// `0x1::ascii::Char`.
        fn type_tag() -> iota_types::TypeTag {
            iota_types::TypeTag::Struct(Box::new(iota_types::StructTag::new(
                iota_types::Address::STD,
                iota_types::Identifier::from_static("ascii"),
                iota_types::Identifier::from_static("Char"),
                Vec::new(),
            )))
        }
    }

    #[cfg(test)]
    mod tests {
        #[cfg(target_arch = "wasm32")]
        use wasm_bindgen_test::wasm_bindgen_test as test;

        use super::String;

        #[test]
        fn ascii_bytes_convert() {
            let converted = std::string::String::try_from(String::new("hello".into()));
            assert_eq!(converted.unwrap(), "hello");
        }

        #[test]
        fn non_utf8_is_rejected() {
            assert!(std::string::String::try_from(String::new(vec![0xff])).is_err());
        }

        #[test]
        fn non_ascii_utf8_converts() {
            let converted = std::string::String::try_from(String::new("héllo".into()));
            assert_eq!(converted.unwrap(), "héllo");
        }
    }
}

/// Types from `0x1::string`.
pub mod string {
    /// Rust version of the Move `std::string::String` type.
    ///
    /// The Move type holds a UTF-8 encoded byte sequence. This Rust mirror does **not** enforce
    /// that invariant. Wire format: a length-prefixed byte vector — identical to Rust's
    /// [`struct@String`].
    ///
    /// # BCS
    ///
    /// The BCS serialized form of this type is specified in
    /// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-move-types/bcs-schema.abnf).
    #[derive(Clone, Debug, Default, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct String {
        pub bytes: Vec<u8>,
    }

    impl String {
        pub const fn new(bytes: Vec<u8>) -> Self {
            Self { bytes }
        }
    }

    impl crate::MoveType for String {
        /// `0x1::string::String`.
        fn type_tag() -> iota_types::TypeTag {
            iota_types::TypeTag::Struct(Box::new(iota_types::StructTag::new_string()))
        }
    }

    impl TryFrom<String> for std::string::String {
        type Error = std::string::FromUtf8Error;

        fn try_from(value: String) -> Result<Self, Self::Error> {
            Self::from_utf8(value.bytes)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::String;

        #[test]
        fn utf8_bytes_convert() {
            let converted = std::string::String::try_from(String::new("héllo".into()));
            assert_eq!(converted.unwrap(), "héllo");
        }

        #[test]
        fn invalid_utf8_is_rejected() {
            assert!(std::string::String::try_from(String::new(vec![0xff, 0xfe])).is_err());
        }
    }
}

/// Types from `0x1::uq32_32`.
pub mod uq32_32 {
    /// Rust version of the Move `std::uq32_32::UQ32_32` type.
    ///
    /// An unsigned fixed-point numeric type with 32 integer bits and 32 fractional bits,
    /// represented by an underlying `u64`.
    ///
    /// # BCS
    ///
    /// The BCS serialized form of this type is specified in
    /// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-move-types/bcs-schema.abnf).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct UQ32_32(
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))] pub u64,
    );

    impl UQ32_32 {
        pub const fn new(value: u64) -> Self {
            Self(value)
        }
    }

    impl crate::MoveType for UQ32_32 {
        /// `0x1::uq32_32::UQ32_32`.
        fn type_tag() -> iota_types::TypeTag {
            iota_types::TypeTag::Struct(Box::new(iota_types::StructTag::new(
                iota_types::Address::STD,
                iota_types::Identifier::from_static("uq32_32"),
                iota_types::Identifier::from_static("UQ32_32"),
                Vec::new(),
            )))
        }
    }
}

/// Types from `0x1::uq64_64`.
pub mod uq64_64 {
    /// Rust version of the Move `std::uq64_64::UQ64_64` type.
    ///
    /// An unsigned fixed-point numeric type with 64 integer bits and 64 fractional bits,
    /// represented by an underlying `u128`.
    ///
    /// # BCS
    ///
    /// The BCS serialized form of this type is specified in
    /// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-move-types/bcs-schema.abnf).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct UQ64_64(
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))] pub u128,
    );

    impl UQ64_64 {
        pub const fn new(value: u128) -> Self {
            Self(value)
        }
    }

    impl crate::MoveType for UQ64_64 {
        /// `0x1::uq64_64::UQ64_64`.
        fn type_tag() -> iota_types::TypeTag {
            iota_types::TypeTag::Struct(Box::new(iota_types::StructTag::new(
                iota_types::Address::STD,
                iota_types::Identifier::from_static("uq64_64"),
                iota_types::Identifier::from_static("UQ64_64"),
                Vec::new(),
            )))
        }
    }
}

/// Types from `0x1::bit_vector`.
pub mod bit_vector {
    /// Rust version of the Move `std::bit_vector::BitVector` type.
    ///
    /// # BCS
    ///
    /// The BCS serialized form of this type is specified in
    /// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-move-types/bcs-schema.abnf).
    #[derive(Clone, Debug, Default, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct BitVector {
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub length: u64,
        pub bit_field: Vec<bool>,
    }

    impl BitVector {
        pub const fn new(length: u64, bit_field: Vec<bool>) -> Self {
            Self { length, bit_field }
        }
    }

    impl crate::MoveType for BitVector {
        /// `0x1::bit_vector::BitVector`.
        fn type_tag() -> iota_types::TypeTag {
            iota_types::TypeTag::Struct(Box::new(iota_types::StructTag::new(
                iota_types::Address::STD,
                iota_types::Identifier::from_static("bit_vector"),
                iota_types::Identifier::from_static("BitVector"),
                Vec::new(),
            )))
        }
    }
}

/// Types from `0x1::type_name`.
pub mod type_name {
    use super::ascii;

    /// Rust version of the Move `std::type_name::TypeName` type.
    ///
    /// String representation of a Move type, using its source syntax. For example:
    /// `00000000000000000000000000000001::string::String`, or for nested generics:
    /// `0a::module_name1::type_name1<0a::module_name2::type_name2<u64>>`.
    ///
    /// # BCS
    ///
    /// The BCS serialized form of this type is specified in
    /// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-move-types/bcs-schema.abnf).
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct TypeName {
        pub name: ascii::String,
    }

    impl TypeName {
        pub const fn new(name: ascii::String) -> Self {
            Self { name }
        }
    }

    impl crate::MoveType for TypeName {
        /// `0x1::type_name::TypeName`.
        fn type_tag() -> iota_types::TypeTag {
            iota_types::TypeTag::Struct(Box::new(iota_types::StructTag::new(
                iota_types::Address::STD,
                iota_types::Identifier::from_static("type_name"),
                iota_types::Identifier::from_static("TypeName"),
                Vec::new(),
            )))
        }
    }
}

/// Types from `0x1::option`.
pub mod option {
    /// Rust version of the Move `std::option::Option<Element>` type.
    ///
    /// Move encodes optional values as a `vector` of length 0 or 1. The wire format is identical to
    /// Rust's prelude [`struct@Option`], so most code can use that instead — this mirror is
    /// provided for parity with the Move source.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Option<Element> {
        pub vec: Vec<Element>,
    }

    impl<Element> Option<Element> {
        pub const fn new(vec: Vec<Element>) -> Self {
            Self { vec }
        }
    }

    impl<Element> Default for Option<Element> {
        fn default() -> Self {
            Self { vec: Vec::new() }
        }
    }

    impl<Element: crate::MoveType> crate::MoveType for Option<Element> {
        /// `0x1::option::Option<Element>`.
        fn type_tag() -> iota_types::TypeTag {
            iota_types::TypeTag::Struct(Box::new(iota_types::StructTag::new_option(
                <Element as crate::MoveType>::type_tag(),
            )))
        }
    }
}
