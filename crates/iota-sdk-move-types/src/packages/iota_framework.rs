// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Types from the IOTA framework (system package `0x2`).

/// Types from `0x2::object`.
pub mod object {
    use core::fmt;

    use iota_types::ObjectId;

    /// Rust version of the Move `iota::object::ID` type.
    ///
    /// # BCS
    ///
    /// The BCS serialized form of this type is specified in
    /// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-move-types/bcs-schema.abnf).
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(feature = "serde", serde(transparent))]
    #[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct ID {
        pub bytes: ObjectId,
    }

    impl ID {
        pub fn new(object_id: ObjectId) -> Self {
            Self { bytes: object_id }
        }
    }

    impl From<ObjectId> for ID {
        fn from(object_id: ObjectId) -> Self {
            Self::new(object_id)
        }
    }

    impl From<ID> for ObjectId {
        fn from(id: ID) -> Self {
            id.bytes
        }
    }

    impl fmt::Display for ID {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.bytes.fmt(f)
        }
    }

    impl crate::MoveType for ID {
        /// `0x2::object::ID`.
        fn type_tag() -> iota_types::TypeTag {
            iota_types::TypeTag::Struct(Box::new(iota_types::StructTag::new_id()))
        }
    }

    /// Rust version of the Move `iota::object::UID` type.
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
    pub struct UID {
        pub id: ID,
    }

    impl UID {
        pub fn new(object_id: ObjectId) -> Self {
            Self {
                id: ID::new(object_id),
            }
        }

        pub fn object_id(&self) -> &ObjectId {
            &self.id.bytes
        }
    }

    impl From<ObjectId> for UID {
        fn from(object_id: ObjectId) -> Self {
            Self::new(object_id)
        }
    }

    impl fmt::Display for UID {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.id.fmt(f)
        }
    }
}

/// Types from `0x2::iota`.
pub mod iota {
    use iota_types::ObjectId;

    use super::coin::TreasuryCap;

    /// Rust version of the Move `iota::iota::IOTA` type.
    ///
    /// Name of the coin. The Move struct is empty; Move bytecode requires at least one field, so
    /// this carries a `dummy_field` to preserve the BCS wire format (1 byte, always `false`).
    // The MoveShape derive lets `Balance<IOTA>` references in mirrors like `Kiosk` resolve `<IOTA
    // as MoveShape>::NAME` at macro time.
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
    pub struct IOTA {
        dummy_field: bool,
    }

    impl crate::MoveType for IOTA {
        /// `0x2::iota::IOTA`.
        fn type_tag() -> iota_types::TypeTag {
            iota_types::TypeTag::Struct(Box::new(iota_types::StructTag::new_gas()))
        }
    }

    /// Rust version of the Move `iota::iota::IotaTreasuryCap` type.
    ///
    /// The non-generic IOTA treasury cap, wrapping a [`TreasuryCap<IOTA>`].
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct IotaTreasuryCap {
        pub inner: TreasuryCap<IOTA>,
    }

    impl IotaTreasuryCap {
        pub const fn new(inner: TreasuryCap<IOTA>) -> Self {
            Self { inner }
        }

        pub fn id(&self) -> &ObjectId {
            self.inner.id()
        }

        pub fn total_supply(&self) -> u64 {
            self.inner.total_supply()
        }
    }
}

/// Types from `0x2::system_admin_cap`.
pub mod system_admin_cap {
    /// Rust version of the Move `iota::system_admin_cap::IotaSystemAdminCap` type.
    ///
    /// Capability allowing the bearer to perform privileged IOTA system operations. The Move struct
    /// is empty; the Rust mirror carries a `dummy_field` to preserve the BCS wire format.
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
    pub struct IotaSystemAdminCap {
        dummy_field: bool,
    }
}

/// Types from `0x2::balance`.
pub mod balance {
    use core::marker::PhantomData;

    /// Rust version of the Move `iota::balance::Supply<T>` type.
    ///
    /// A `Supply` of `T`; used for minting and burning. Wrapped into a `TreasuryCap` in the `coin`
    /// module.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Supply<T> {
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub value: u64,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> Supply<T> {
        pub const fn new(value: u64) -> Self {
            Self {
                value,
                _marker: PhantomData,
            }
        }

        pub fn value(&self) -> u64 {
            self.value
        }
    }

    /// Rust version of the Move `iota::balance::Balance<T>` type.
    ///
    /// A storable balance — the inner struct of a `Coin` type. Can be used to store coins which
    /// don't need the `key` ability.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Balance<T> {
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub value: u64,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> Balance<T> {
        pub const fn new(value: u64) -> Self {
            Self {
                value,
                _marker: PhantomData,
            }
        }

        pub fn value(&self) -> u64 {
            self.value
        }
    }

    /// Compositional tag: `Balance<T>` is itself a valid type argument (e.g.
    /// `TimeLock<Balance<IOTA>>`), so its tag is derived from `T`'s.
    impl<T: crate::MoveType> crate::MoveType for Balance<T> {
        /// `0x2::balance::Balance<T>`.
        fn type_tag() -> iota_types::TypeTag {
            iota_types::TypeTag::Struct(Box::new(iota_types::StructTag::new_balance(T::type_tag())))
        }
    }
}

/// Types from `0x2::bag`.
pub mod bag {
    use super::object::UID;

    /// Rust version of the Move `iota::bag::Bag` type.
    ///
    /// A heterogeneous map-like collection. Keys and values are stored as dynamic fields off the
    /// bag's UID; the struct itself just carries the handle and an entry count.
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
    pub struct Bag {
        /// The ID of this bag.
        pub id: UID,
        /// The number of key-value pairs in the bag.
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub size: u64,
    }

    impl Bag {
        pub const fn new(id: UID, size: u64) -> Self {
            Self { id, size }
        }

        def_id_amount_getters!(id: UID);
    }
}

/// Types from `0x2::coin`.
pub mod coin {
    use core::marker::PhantomData;

    use super::{
        balance::{Balance, Supply},
        object::{ID, UID},
        url::Url,
    };
    use crate::move_stdlib::{ascii, string};

    /// Rust version of the Move `iota::coin::Coin<T>` type.
    ///
    /// A coin of type `T` worth `balance`. Transferable and storable.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Coin<T> {
        pub id: UID,
        pub balance: Balance<T>,
    }

    impl<T> Coin<T> {
        pub const fn new(id: UID, balance: Balance<T>) -> Self {
            Self { id, balance }
        }

        def_id_amount_getters!(id: UID, balance: Balance<T>);
    }

    #[cfg(feature = "serde")]
    impl<T> Coin<T>
    where
        T: serde::de::DeserializeOwned,
    {
        /// Decode a [`Coin<T>`] from BCS bytes without verifying the on-chain type tag.
        pub fn from_bcs(bytes: &[u8]) -> Result<Self, iota_types::BcsError> {
            bcs::from_bytes(bytes).map_err(iota_types::BcsError::new)
        }
    }

    impl_try_from_object_generic!(Coin<phantom T>);

    /// Rust version of the Move `iota::coin::CoinMetadata<T>` type.
    ///
    /// Each `Coin<T>` created through `create_currency` has a unique `CoinMetadata<T>` storing
    /// display metadata for the coin type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct CoinMetadata<T> {
        pub id: UID,
        /// Number of decimal places the coin uses.
        pub decimals: u8,
        /// Name for the token.
        pub name: string::String,
        /// Symbol for the token.
        pub symbol: ascii::String,
        /// Description of the token.
        pub description: string::String,
        /// URL for the token logo.
        pub icon_url: Option<Url>,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> CoinMetadata<T> {
        pub const fn new(
            id: UID,
            decimals: u8,
            name: string::String,
            symbol: ascii::String,
            description: string::String,
            icon_url: Option<Url>,
        ) -> Self {
            Self {
                id,
                decimals,
                name,
                symbol,
                description,
                icon_url,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(id: UID);
    }

    #[cfg(feature = "serde")]
    impl<T> CoinMetadata<T>
    where
        T: serde::de::DeserializeOwned,
    {
        /// Decode a [`CoinMetadata<T>`] from BCS bytes without verifying the on-chain type tag.
        pub fn from_bcs(bytes: &[u8]) -> Result<Self, iota_types::BcsError> {
            bcs::from_bytes(bytes).map_err(iota_types::BcsError::new)
        }
    }

    impl_try_from_object_generic!(CoinMetadata<phantom T>);

    /// Rust version of the Move `iota::coin::RegulatedCoinMetadata<T>` type.
    ///
    /// Similar to [`CoinMetadata`], but created only for regulated coins that use the DenyList.
    /// Always immutable.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct RegulatedCoinMetadata<T> {
        pub id: UID,
        /// The ID of the coin's `CoinMetadata` object.
        pub coin_metadata_object: ID,
        /// The ID of the coin's `DenyCap` object.
        pub deny_cap_object: ID,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> RegulatedCoinMetadata<T> {
        pub const fn new(id: UID, coin_metadata_object: ID, deny_cap_object: ID) -> Self {
            Self {
                id,
                coin_metadata_object,
                deny_cap_object,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(id: UID, coin_metadata_object: ID, deny_cap_object: ID);
    }

    impl_try_from_object_generic!(RegulatedCoinMetadata<phantom T>);

    /// Rust version of the Move `iota::coin::TreasuryCap<T>` type.
    ///
    /// Capability allowing the bearer to mint and burn coins of type `T`.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct TreasuryCap<T> {
        pub id: UID,
        pub total_supply: Supply<T>,
    }

    impl<T> TreasuryCap<T> {
        pub const fn new(id: UID, total_supply: Supply<T>) -> Self {
            Self { id, total_supply }
        }

        def_id_amount_getters!(id: UID, total_supply: Supply<T>);
    }

    impl_try_from_object_generic!(TreasuryCap<phantom T>);

    /// Rust version of the Move `iota::coin::DenyCapV1<T>` type.
    ///
    /// Capability allowing the bearer to deny addresses from using the currency's coins. If
    /// `allow_global_pause` is `true`, the bearer can also enable a global pause.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct DenyCapV1<T> {
        pub id: UID,
        pub allow_global_pause: bool,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> DenyCapV1<T> {
        pub const fn new(id: UID, allow_global_pause: bool) -> Self {
            Self {
                id,
                allow_global_pause,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(id: UID);
    }

    impl_try_from_object_generic!(DenyCapV1<phantom T>);
}

/// Types from `0x2::table`.
pub mod table {
    use core::marker::PhantomData;

    use super::object::UID;

    /// Rust version of the Move `iota::table::Table<K, V>` type.
    ///
    /// A map-like collection. Keys and values are stored as dynamic fields off the table's `UID`,
    /// not inside the struct itself.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Table<K, V> {
        /// The ID of this table.
        pub id: UID,
        /// The number of key-value pairs in the table.
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub size: u64,
        #[cfg_attr(feature = "serde", serde(skip))]
        _k: PhantomData<K>,
        #[cfg_attr(feature = "serde", serde(skip))]
        _v: PhantomData<V>,
    }

    impl<K, V> Table<K, V> {
        pub const fn new(id: UID, size: u64) -> Self {
            Self {
                id,
                size,
                _k: PhantomData,
                _v: PhantomData,
            }
        }

        def_id_amount_getters!(id: UID);
    }
}

/// Types from `0x2::url`.
pub mod url {
    use crate::move_stdlib::ascii;

    /// Rust version of the Move `iota::url::Url` type.
    ///
    /// A standard URL string. The Move type stores ASCII bytes only; this Rust mirror does **not**
    /// enforce that invariant on construction. Use [`Url::try_from_ascii`] for a validating
    /// constructor.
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
    pub struct Url {
        pub url: ascii::String,
    }

    impl Url {
        pub const fn new(url: ascii::String) -> Self {
            Self { url }
        }

        /// Construct a [`Url`] from a Rust string, validating that it is ASCII.
        pub fn try_from_ascii(s: impl Into<String>) -> Result<Self, NonAsciiUrl> {
            let s = s.into();
            if !s.is_ascii() {
                return Err(NonAsciiUrl);
            }
            Ok(Self {
                url: ascii::String::new(s.into_bytes()),
            })
        }
    }

    /// Returned by [`Url::try_from_ascii`] when the input contains non-ASCII bytes.
    ///
    /// This is a Rust-side error type, not a mirror of a Move struct, so it has no Move counterpart
    /// and no `MoveShape` derive.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct NonAsciiUrl;

    impl core::fmt::Display for NonAsciiUrl {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("url is not valid ASCII")
        }
    }

    impl core::error::Error for NonAsciiUrl {}

    /// Converts through the `ascii::String` conversion, so it fails only on bytes that are not
    /// UTF-8 and does not check for ASCII.
    impl TryFrom<Url> for String {
        type Error = std::string::FromUtf8Error;

        fn try_from(value: Url) -> Result<Self, Self::Error> {
            Self::try_from(value.url)
        }
    }

    #[cfg(test)]
    mod tests {
        #[cfg(target_arch = "wasm32")]
        use wasm_bindgen_test::wasm_bindgen_test as test;

        use super::*;

        #[test]
        fn url_rejects_non_ascii() {
            assert!(Url::try_from_ascii("héllo").is_err());
        }

        #[test]
        fn url_converts_into_string() {
            let url = Url::try_from_ascii("https://iota.org").unwrap();
            assert_eq!(String::try_from(url).unwrap(), "https://iota.org");
        }
    }
}

/// Types from `0x2::vec_map`.
pub mod vec_map {
    use crate::move_stdlib::string;

    /// Rust version of the Move `iota::vec_map::Entry<K, V>` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Entry<K, V> {
        pub key: K,
        pub value: V,
    }

    impl<K, V> Entry<K, V> {
        pub const fn new(key: K, value: V) -> Self {
            Self { key, value }
        }
    }

    /// Rust version of the Move `iota::vec_map::VecMap<K, V>` type.
    ///
    /// A map backed by a vector; guaranteed to contain no duplicate keys. Entries are *not* sorted;
    /// they are stored in insertion order. All operations are O(N).
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct VecMap<K, V> {
        pub contents: Vec<Entry<K, V>>,
    }

    impl<K, V> VecMap<K, V> {
        pub const fn new(contents: Vec<Entry<K, V>>) -> Self {
            Self { contents }
        }
    }

    impl<K, V> Default for VecMap<K, V> {
        fn default() -> Self {
            Self {
                contents: Vec::new(),
            }
        }
    }

    impl<K: crate::MoveType, V: crate::MoveType> crate::MoveType for VecMap<K, V> {
        /// `0x2::vec_map::VecMap<K, V>`.
        fn type_tag() -> iota_types::TypeTag {
            iota_types::TypeTag::Struct(Box::new(iota_types::StructTag::new(
                iota_types::Address::FRAMEWORK,
                iota_types::Identifier::from_static("vec_map"),
                iota_types::Identifier::from_static("VecMap"),
                <(K, V) as crate::MoveTypes>::type_tags(),
            )))
        }
    }

    impl TryFrom<VecMap<string::String, string::String>>
        for VecMap<std::string::String, std::string::String>
    {
        type Error = std::string::FromUtf8Error;

        fn try_from(map: VecMap<string::String, string::String>) -> Result<Self, Self::Error> {
            map.contents
                .into_iter()
                .map(|entry| Ok(Entry::new(entry.key.try_into()?, entry.value.try_into()?)))
                .collect::<Result<_, _>>()
                .map(Self::new)
        }
    }

    #[cfg(test)]
    mod tests {
        #[cfg(target_arch = "wasm32")]
        use wasm_bindgen_test::wasm_bindgen_test as test;

        use super::*;

        #[test]
        fn utf8_entries_convert() {
            let map = VecMap::new(vec![
                Entry::new(
                    string::String::new("name".into()),
                    string::String::new("héllo".into()),
                ),
                Entry::new(
                    string::String::new("description".into()),
                    string::String::new("wörld".into()),
                ),
            ]);
            let converted = VecMap::<std::string::String, std::string::String>::try_from(map);
            assert_eq!(
                converted.unwrap(),
                VecMap::new(vec![
                    Entry::new("name".to_owned(), "héllo".to_owned()),
                    Entry::new("description".to_owned(), "wörld".to_owned()),
                ])
            );
        }

        #[test]
        fn invalid_utf8_value_is_rejected() {
            let map = VecMap::new(vec![Entry::new(
                string::String::new("name".into()),
                string::String::new(vec![0xff, 0xfe]),
            )]);
            assert!(VecMap::<std::string::String, std::string::String>::try_from(map).is_err());

            let map = VecMap::new(vec![Entry::new(
                string::String::new(vec![0xff, 0xfe]),
                string::String::new("name".into()),
            )]);
            assert!(VecMap::<std::string::String, std::string::String>::try_from(map).is_err());
        }

        #[cfg(feature = "serde")]
        #[derive(Debug, PartialEq, serde::Deserialize, serde::Serialize)]
        struct AtRisk {
            #[serde(with = "crate::_serde::vec_map_readable_u64_values")]
            map: VecMap<iota_types::Address, u64>,
        }

        #[cfg(feature = "serde")]
        fn at_risk(value: u64) -> AtRisk {
            AtRisk {
                map: VecMap::new(vec![Entry::new(iota_types::Address::ZERO, value)]),
            }
        }

        #[cfg(feature = "serde")]
        #[test]
        fn json_writes_u64_map_values_as_strings() {
            let value = at_risk(u64::MAX);
            let json = serde_json::to_value(&value).unwrap();
            assert_eq!(
                json["map"]["contents"][0]["value"],
                serde_json::json!("18446744073709551615")
            );
            assert_eq!(serde_json::from_value::<AtRisk>(json).unwrap(), value);
        }

        #[cfg(feature = "serde")]
        #[test]
        fn bcs_keeps_u64_map_values_as_bytes() {
            let derived = VecMap::new(vec![Entry::new(iota_types::Address::ZERO, 7u64)]);
            assert_eq!(
                bcs::to_bytes(&at_risk(7)).unwrap(),
                bcs::to_bytes(&derived).unwrap()
            );
        }
    }
}

/// Types from `0x2::vec_set`.
pub mod vec_set {
    /// Rust version of the Move `iota::vec_set::VecSet<K>` type.
    ///
    /// A set backed by a vector; guaranteed to contain no duplicate keys.
    /// All operations are O(N).
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct VecSet<K> {
        pub contents: Vec<K>,
    }

    impl<K> VecSet<K> {
        pub const fn new(contents: Vec<K>) -> Self {
            Self { contents }
        }
    }

    impl<K> Default for VecSet<K> {
        fn default() -> Self {
            Self {
                contents: Vec::new(),
            }
        }
    }
}

/// Types from `0x2::table_vec`.
pub mod table_vec {
    use super::table::Table;

    /// Rust version of the Move `iota::table_vec::TableVec<Element>` type.
    ///
    /// A vector-like collection whose elements are stored as dynamic fields off an inner
    /// [`Table<u64, Element>`].
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct TableVec<Element> {
        /// The contents of the table vector.
        pub contents: Table<u64, Element>,
    }

    impl<Element> TableVec<Element> {
        pub const fn new(contents: Table<u64, Element>) -> Self {
            Self { contents }
        }
    }
}

/// Types from `0x2::versioned`.
pub mod versioned {
    use super::object::{ID, UID};

    /// Rust version of the Move `iota::versioned::Versioned` type.
    ///
    /// A wrapper that supports versioning of an inner type stored as a dynamic field keyed by
    /// `version`. Consumers load the inner object using the type corresponding to the current
    /// `version`.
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
    pub struct Versioned {
        pub id: UID,
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub version: u64,
    }

    impl Versioned {
        pub const fn new(id: UID, version: u64) -> Self {
            Self { id, version }
        }

        def_id_amount_getters!(id: UID);
    }

    /// Rust version of the Move `iota::versioned::VersionChangeCap` type.
    ///
    /// A hot-potato object generated when the inner dynamic field is taken out, ensuring a new
    /// value is always put back.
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
    pub struct VersionChangeCap {
        pub versioned_id: ID,
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub old_version: u64,
    }

    impl VersionChangeCap {
        pub const fn new(versioned_id: ID, old_version: u64) -> Self {
            Self {
                versioned_id,
                old_version,
            }
        }

        def_id_amount_getters!(versioned_id: ID);
    }
}

/// Types from `0x2::bcs`.
pub mod bcs {
    /// Rust version of the Move `iota::bcs::BCS` type.
    ///
    /// A helper struct used by the Move-side BCS deserializer; stores reversed bytes so
    /// `vector::pop_back` can be used efficiently.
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
    pub struct BCS {
        pub bytes: Vec<u8>,
    }

    impl BCS {
        pub const fn new(bytes: Vec<u8>) -> Self {
            Self { bytes }
        }
    }
}

/// Types from `0x2::clock`.
pub mod clock {
    use super::object::UID;

    /// Rust version of the Move `iota::clock::Clock` type.
    ///
    /// Singleton shared object at `0x6` that exposes the current time to Move calls. Entry
    /// functions can only accept it by immutable reference.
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
    pub struct Clock {
        pub id: UID,
        /// The clock's timestamp. Set automatically by a system transaction every time consensus
        /// commits a schedule.
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub timestamp_ms: u64,
    }

    impl Clock {
        pub const fn new(id: UID, timestamp_ms: u64) -> Self {
            Self { id, timestamp_ms }
        }

        def_id_amount_getters!(id: UID);
    }

    #[cfg(feature = "serde")]
    impl Clock {
        /// Decode a [`Clock`] from BCS bytes without verifying the on-chain type tag.
        pub fn from_bcs(bytes: &[u8]) -> Result<Self, iota_types::BcsError> {
            bcs::from_bytes(bytes).map_err(iota_types::BcsError::new)
        }
    }

    impl_try_from_object!(Clock);
}

/// Types from `0x2::tx_context`.
pub mod tx_context {
    use iota_types::Address;

    /// Rust version of the Move `iota::tx_context::TxContext` type.
    ///
    /// Information about the transaction currently being executed. Not constructible from user code
    /// — created by the VM and passed to the transaction entrypoint as `&mut TxContext`.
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
    pub struct TxContext {
        /// Address of the user that signed the current transaction.
        pub sender: Address,
        /// Hash of the current transaction.
        pub tx_hash: Vec<u8>,
        /// The current epoch number.
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub epoch: u64,
        /// Timestamp at which the epoch started.
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub epoch_timestamp_ms: u64,
        /// Counter recording the number of fresh IDs created while executing this transaction.
        /// Always 0 at the start.
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub ids_created: u64,
    }
}

/// Types from `0x2::intent`.
pub mod intent {
    /// Rust version of the Move `iota::intent::Intent` type.
    ///
    /// Compact 3-byte struct prepended to a message before signing as a domain separator.
    ///
    /// # BCS
    ///
    /// The BCS serialized form of this type is specified in
    /// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-move-types/bcs-schema.abnf).
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Intent {
        pub scope: u8,
        pub version: u8,
        pub app_id: u8,
    }

    impl Intent {
        pub const fn new(scope: u8, version: u8, app_id: u8) -> Self {
            Self {
                scope,
                version,
                app_id,
            }
        }
    }
}

/// Types from `0x2::zklogin_verified_id`.
pub mod zklogin_verified_id {
    use iota_types::Address;

    use super::object::UID;
    use crate::move_stdlib::string;

    /// Rust version of the Move `iota::zklogin_verified_id::VerifiedID` type.
    ///
    /// Possession proves that the user's address was created using zkLogin with the given
    /// parameters.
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
    pub struct VerifiedID {
        pub id: UID,
        /// The address this `VerifiedID` is associated with.
        pub owner: Address,
        /// The name of the key claim.
        pub key_claim_name: string::String,
        /// The value of the key claim.
        pub key_claim_value: string::String,
        /// The issuer.
        pub issuer: string::String,
        /// The audience (wallet).
        pub audience: string::String,
    }

    impl VerifiedID {
        def_id_amount_getters!(id: UID);
    }
}

/// Types from `0x2::zklogin_verified_issuer`.
pub mod zklogin_verified_issuer {
    use iota_types::Address;

    use super::object::UID;
    use crate::move_stdlib::string;

    /// Rust version of the Move `iota::zklogin_verified_issuer::VerifiedIssuer` type.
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
    pub struct VerifiedIssuer {
        pub id: UID,
        pub owner: Address,
        pub issuer: string::String,
    }

    impl VerifiedIssuer {
        def_id_amount_getters!(id: UID);
    }
}

/// Types from `0x2::transfer`.
pub mod transfer {
    use core::marker::PhantomData;

    use super::object::ID;

    /// Rust version of the Move `iota::transfer::Receiving<T>` type.
    ///
    /// Represents the ability to `receive` an object of type `T`. Ephemeral per-transaction; cannot
    /// be stored on-chain.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Receiving<T> {
        pub id: ID,
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub version: u64,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> Receiving<T> {
        pub const fn new(id: ID, version: u64) -> Self {
            Self {
                id,
                version,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(id: ID);
    }
}

/// Types from `0x2::timelock`.
pub mod timelock {
    use super::object::UID;
    use crate::move_stdlib::string;

    /// Rust version of the Move `iota::timelock::TimeLock<T>` type.
    ///
    /// A `TimeLock` that holds a locked object until `expiration_timestamp_ms`.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct TimeLock<T> {
        pub id: UID,
        /// The locked object.
        pub locked: T,
        /// Epoch timestamp (ms) of when the lock expires.
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub expiration_timestamp_ms: u64,
        /// Optional timelock-related label.
        pub label: Option<string::String>,
    }

    impl<T> TimeLock<T> {
        pub const fn new(
            id: UID,
            locked: T,
            expiration_timestamp_ms: u64,
            label: Option<string::String>,
        ) -> Self {
            Self {
                id,
                locked,
                expiration_timestamp_ms,
                label,
            }
        }

        def_id_amount_getters!(id: UID);
    }

    #[cfg(feature = "serde")]
    impl<T> TimeLock<T>
    where
        T: serde::de::DeserializeOwned,
    {
        /// Decode a [`TimeLock<T>`] from BCS bytes without verifying the on-chain type tag.
        pub fn from_bcs(bytes: &[u8]) -> Result<Self, iota_types::BcsError> {
            bcs::from_bytes(bytes).map_err(iota_types::BcsError::new)
        }
    }

    impl_try_from_object_generic!(TimeLock<T>);
}

/// Types from `0x2::borrow`.
pub mod borrow {
    use iota_types::Address;

    use super::object::ID;

    /// Rust version of the Move `iota::borrow::Referent<T>` type.
    ///
    /// An object wrapping a `T` and providing the borrow API.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Referent<T> {
        pub id: Address,
        pub value: Option<T>,
    }

    impl<T> Referent<T> {
        pub const fn new(id: Address, value: Option<T>) -> Self {
            Self { id, value }
        }
    }

    /// Rust version of the Move `iota::borrow::Borrow` type.
    ///
    /// A hot potato making sure the object is put back once borrowed. The Move field name `ref` is
    /// a Rust keyword, so it is stored on the raw identifier `r#ref`.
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
    pub struct Borrow {
        pub r#ref: Address,
        pub obj: ID,
    }

    impl Borrow {
        def_id_amount_getters!(obj: ID);
    }
}

/// Types from `0x2::dynamic_field`.
pub mod dynamic_field {
    use super::object::UID;

    /// Rust version of the Move `iota::dynamic_field::Field<Name, Value>` type.
    ///
    /// Internal object used for storing the field and value. The object's ID is determined by
    /// `hash(parent.id || name || Name)`.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Field<Name, Value> {
        pub id: UID,
        /// The value for the name of this field.
        pub name: Name,
        /// The value bound to this field.
        pub value: Value,
    }

    impl<Name, Value> Field<Name, Value> {
        pub const fn new(id: UID, name: Name, value: Value) -> Self {
            Self { id, name, value }
        }

        def_id_amount_getters!(id: UID);
    }
}

/// Types from `0x2::dynamic_object_field`.
pub mod dynamic_object_field {
    /// Rust version of the Move `iota::dynamic_object_field::Wrapper<Name>` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Wrapper<Name> {
        pub name: Name,
    }

    impl<Name> Wrapper<Name> {
        pub const fn new(name: Name) -> Self {
            Self { name }
        }
    }

    impl<Name: crate::MoveType> crate::MoveType for Wrapper<Name> {
        /// `0x2::dynamic_object_field::Wrapper<Name>`.
        fn type_tag() -> iota_types::TypeTag {
            iota_types::TypeTag::Struct(Box::new(
                iota_types::StructTag::new_dynamic_object_field_wrapper(Name::type_tag()),
            ))
        }
    }
}

/// Types from `0x2::labeler`.
pub mod labeler {
    use core::marker::PhantomData;

    use super::object::UID;

    /// Rust version of the Move `iota::labeler::LabelerCap<L>` type.
    ///
    /// Allows creating labels of the specific type `L`. Can be publicly transferred like any other
    /// object.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct LabelerCap<L> {
        pub id: UID,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<L>,
    }

    impl<L> LabelerCap<L> {
        pub const fn new(id: UID) -> Self {
            Self {
                id,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(id: UID);
    }

    impl_try_from_object_generic!(LabelerCap<phantom L>);
}

/// Types from `0x2::linked_table`.
pub mod linked_table {
    use core::marker::PhantomData;

    use super::object::UID;

    /// Rust version of the Move `iota::linked_table::LinkedTable<K, V>` type.
    ///
    /// A map-like collection with ordered insertion and removal. Like a `Table`, keys and values
    /// are stored as dynamic fields off the table's UID, not inside the struct.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct LinkedTable<K, V> {
        pub id: UID,
        /// The number of key-value pairs in the table.
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub size: u64,
        /// The front of the table — the key of the first entry.
        pub head: Option<K>,
        /// The back of the table — the key of the last entry.
        pub tail: Option<K>,
        #[cfg_attr(feature = "serde", serde(skip))]
        _v: PhantomData<V>,
    }

    impl<K, V> LinkedTable<K, V> {
        pub const fn new(id: UID, size: u64, head: Option<K>, tail: Option<K>) -> Self {
            Self {
                id,
                size,
                head,
                tail,
                _v: PhantomData,
            }
        }

        def_id_amount_getters!(id: UID);
    }

    /// Rust version of the Move `iota::linked_table::Node<K, V>` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Node<K, V> {
        pub prev: Option<K>,
        pub next: Option<K>,
        pub value: V,
    }

    impl<K, V> Node<K, V> {
        pub const fn new(prev: Option<K>, next: Option<K>, value: V) -> Self {
            Self { prev, next, value }
        }
    }
}

/// Types from `0x2::object_table`.
pub mod object_table {
    use core::marker::PhantomData;

    use super::object::UID;

    /// Rust version of the Move `iota::object_table::ObjectTable<K, V>` type.
    ///
    /// Similar to `Table`, but the values bound as dynamic fields *must* be objects themselves.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct ObjectTable<K, V> {
        pub id: UID,
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub size: u64,
        #[cfg_attr(feature = "serde", serde(skip))]
        _k: PhantomData<K>,
        #[cfg_attr(feature = "serde", serde(skip))]
        _v: PhantomData<V>,
    }

    impl<K, V> ObjectTable<K, V> {
        pub const fn new(id: UID, size: u64) -> Self {
            Self {
                id,
                size,
                _k: PhantomData,
                _v: PhantomData,
            }
        }

        def_id_amount_getters!(id: UID);
    }
}

/// Types from `0x2::object_bag`.
pub mod object_bag {
    use super::object::UID;

    /// Rust version of the Move `iota::object_bag::ObjectBag` type.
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
    pub struct ObjectBag {
        pub id: UID,
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub size: u64,
    }

    impl ObjectBag {
        def_id_amount_getters!(id: UID);
    }
}

/// Types from `0x2::priority_queue`.
pub mod priority_queue {
    /// Rust version of the Move `iota::priority_queue::Entry<T>` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Entry<T> {
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub priority: u64,
        pub value: T,
    }

    impl<T> Entry<T> {
        pub const fn new(priority: u64, value: T) -> Self {
            Self { priority, value }
        }
    }

    /// Rust version of the Move `iota::priority_queue::PriorityQueue<T>` type.
    ///
    /// A priority queue implemented as a max-heap. `entries[0]` is the root; children of
    /// `entries[i]` are at `i * 2 + 1` and `i * 2 + 2`.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct PriorityQueue<T> {
        pub entries: Vec<Entry<T>>,
    }

    impl<T> PriorityQueue<T> {
        pub const fn new(entries: Vec<Entry<T>>) -> Self {
            Self { entries }
        }
    }
}

/// Types from `0x2::derived_object`.
pub mod derived_object {
    /// Rust version of the Move `iota::derived_object::DerivedObjectKey<K>` type.
    ///
    /// An internal key to protect from generating the same UID twice.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct DerivedObjectKey<K>(pub K);

    impl<K> DerivedObjectKey<K> {
        pub const fn new(inner: K) -> Self {
            Self(inner)
        }
    }
}

/// Types from `0x2::authenticator_state`.
pub mod authenticator_state {
    use super::object::UID;
    use crate::move_stdlib::string;

    /// Rust version of the Move `iota::authenticator_state::AuthenticatorState` type.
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
    pub struct AuthenticatorState {
        pub id: UID,
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub version: u64,
    }

    impl AuthenticatorState {
        def_id_amount_getters!(id: UID);
    }

    /// Rust version of the Move `iota::authenticator_state::AuthenticatorStateInner` type.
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
    pub struct AuthenticatorStateInner {
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub version: u64,
        /// List of currently active JWKs.
        pub active_jwks: Vec<ActiveJwk>,
    }

    /// Rust version of the Move `iota::authenticator_state::JWK` type.
    ///
    /// Must match the `JWK` struct in fastcrypto-zkp.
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
    pub struct JWK {
        pub kty: string::String,
        pub e: string::String,
        pub n: string::String,
        pub alg: string::String,
    }

    /// Rust version of the Move `iota::authenticator_state::JwkId` type.
    ///
    /// Must match the `JwkId` struct in fastcrypto-zkp.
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
    pub struct JwkId {
        pub iss: string::String,
        pub kid: string::String,
    }

    /// Rust version of the Move `iota::authenticator_state::ActiveJwk` type.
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
    pub struct ActiveJwk {
        pub jwk_id: JwkId,
        pub jwk: JWK,
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub epoch: u64,
    }
}

/// Types from `0x2::display`.
pub mod display {
    use core::marker::PhantomData;

    use super::{
        object::{ID, UID},
        vec_map::VecMap,
    };
    use crate::move_stdlib::string;

    /// Rust version of the Move `iota::display::Display<T>` type.
    ///
    /// Defines the way a `T` instance should be displayed. Uses `String` types throughout because
    /// display rules are external-facing and the property names take priority over their types.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Display<T> {
        pub id: UID,
        /// Fields for display. Currently supported field names are `name`, `link`, `image`,
        /// `description`.
        pub fields: VecMap<string::String, string::String>,
        /// Version that can only be updated manually by the publisher.
        pub version: u16,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> Display<T> {
        pub const fn new(
            id: UID,
            fields: VecMap<string::String, string::String>,
            version: u16,
        ) -> Self {
            Self {
                id,
                fields,
                version,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(id: UID);
    }

    impl_try_from_object_generic!(Display<phantom T>);

    /// Rust version of the Move `iota::display::DisplayCreated<T>` event type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct DisplayCreated<T> {
        pub id: ID,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> DisplayCreated<T> {
        pub const fn new(id: ID) -> Self {
            Self {
                id,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(id: ID);
    }

    /// Rust version of the Move `iota::display::VersionUpdated<T>` event type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct VersionUpdated<T> {
        pub id: ID,
        pub version: u16,
        pub fields: VecMap<string::String, string::String>,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> VersionUpdated<T> {
        pub const fn new(
            id: ID,
            version: u16,
            fields: VecMap<string::String, string::String>,
        ) -> Self {
            Self {
                id,
                version,
                fields,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(id: ID);
    }
}

/// Types from `0x2::package`.
pub mod package {
    use super::object::{ID, UID};
    use crate::move_stdlib::ascii;

    /// Rust version of the Move `iota::package::Publisher` type.
    ///
    /// Can only be created in the transaction that creates a module, by consuming its one-time
    /// witness, so it can be used to identify the publishing address.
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
    pub struct Publisher {
        pub id: UID,
        pub package: ascii::String,
        pub module_name: ascii::String,
    }

    impl Publisher {
        def_id_amount_getters!(id: UID);
    }

    #[cfg(feature = "serde")]
    impl Publisher {
        /// Decode a [`Publisher`] from BCS bytes without verifying the on-chain type tag.
        pub fn from_bcs(bytes: &[u8]) -> Result<Self, iota_types::BcsError> {
            bcs::from_bytes(bytes).map_err(iota_types::BcsError::new)
        }
    }

    impl_try_from_object!(Publisher);

    /// Rust version of the Move `iota::package::UpgradeCap` type.
    ///
    /// Capability controlling the ability to upgrade a package.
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
    pub struct UpgradeCap {
        pub id: UID,
        /// (Mutable) ID of the package that can be upgraded.
        pub package: ID,
        /// (Mutable) The version of the package at `package`: 1 when the package is published,
        /// plus one for each upgrade applied to it.
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub version: u64,
        /// What kind of upgrades are allowed.
        pub policy: u8,
    }

    impl UpgradeCap {
        pub const fn new(id: UID, package: ID, version: u64, policy: u8) -> Self {
            Self {
                id,
                package,
                version,
                policy,
            }
        }

        def_id_amount_getters!(id: UID, package: ID);
    }

    #[cfg(feature = "serde")]
    impl UpgradeCap {
        /// Decode an [`UpgradeCap`] from BCS bytes without verifying the on-chain type tag.
        pub fn from_bcs(bytes: &[u8]) -> Result<Self, iota_types::BcsError> {
            bcs::from_bytes(bytes).map_err(iota_types::BcsError::new)
        }
    }

    impl_try_from_object!(UpgradeCap);

    /// Rust version of the Move `iota::package::UpgradeTicket` type.
    ///
    /// Permission to perform a particular upgrade. An `UpgradeCap` can only issue one ticket at a
    /// time — the ticket is a hot potato.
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
    pub struct UpgradeTicket {
        pub cap: ID,
        pub package: ID,
        pub policy: u8,
        /// SHA-256 digest of the bytecode and transitive dependencies that will be used in the
        /// upgrade.
        pub digest: Vec<u8>,
    }

    impl UpgradeTicket {
        def_id_amount_getters!(cap: ID, package: ID);
    }

    /// Rust version of the Move `iota::package::UpgradeReceipt` type.
    ///
    /// Issued as a result of a successful upgrade, containing info to be used to update the
    /// `UpgradeCap`. A hot potato to ensure that the upgrade is recorded before the transaction
    /// ends.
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
    pub struct UpgradeReceipt {
        pub cap: ID,
        pub package: ID,
    }

    impl UpgradeReceipt {
        pub const fn new(cap: ID, package: ID) -> Self {
            Self { cap, package }
        }

        def_id_amount_getters!(cap: ID, package: ID);
    }
}

/// Types from `0x2::bls12381`.
///
/// Each of the marker structs is empty in Move; the Rust mirrors carry a `dummy_field` to preserve
/// the BCS wire format (1 byte).
pub mod bls12381 {
    /// Rust version of the Move `iota::bls12381::Scalar` type.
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
    pub struct Scalar {
        dummy_field: bool,
    }

    /// Rust version of the Move `iota::bls12381::G1` type.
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
    pub struct G1 {
        dummy_field: bool,
    }

    /// Rust version of the Move `iota::bls12381::G2` type.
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
    pub struct G2 {
        dummy_field: bool,
    }

    /// Rust version of the Move `iota::bls12381::GT` type.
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
    pub struct GT {
        dummy_field: bool,
    }

    /// Rust version of the Move `iota::bls12381::UncompressedG1` type.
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
    pub struct UncompressedG1 {
        dummy_field: bool,
    }
}

/// Types from `0x2::groth16`.
pub mod groth16 {
    /// Rust version of the Move `iota::groth16::Curve` type.
    ///
    /// Represents an elliptic-curve construction to be used in the verifier. Currently BLS12-381
    /// and BN254 are supported.
    ///
    /// # BCS
    ///
    /// The BCS serialized form of this type is specified in
    /// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-move-types/bcs-schema.abnf).
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Curve {
        pub id: u8,
    }

    /// Rust version of the Move `iota::groth16::PreparedVerifyingKey` type.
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
    pub struct PreparedVerifyingKey {
        pub vk_gamma_abc_g1_bytes: Vec<u8>,
        pub alpha_g1_beta_g2_bytes: Vec<u8>,
        pub gamma_g2_neg_pc_bytes: Vec<u8>,
        pub delta_g2_neg_pc_bytes: Vec<u8>,
    }

    /// Rust version of the Move `iota::groth16::PublicProofInputs` type.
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
    pub struct PublicProofInputs {
        pub bytes: Vec<u8>,
    }

    /// Rust version of the Move `iota::groth16::ProofPoints` type.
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
    pub struct ProofPoints {
        pub bytes: Vec<u8>,
    }
}

/// Types from `0x2::group_ops`.
pub mod group_ops {
    use core::marker::PhantomData;

    /// Rust version of the Move `iota::group_ops::Element<T>` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Element<T> {
        pub bytes: Vec<u8>,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> Element<T> {
        pub const fn new(bytes: Vec<u8>) -> Self {
            Self {
                bytes,
                _marker: PhantomData,
            }
        }
    }
}

/// Types from `0x2::authenticator_function`.
pub mod authenticator_function {
    use core::marker::PhantomData;

    use super::object::ID;
    use crate::move_stdlib::ascii;

    /// Rust version of the Move `iota::authenticator_function::AuthenticatorFunctionRefV1<Account>`
    /// type.
    ///
    /// Represents a validated authenticate function.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct AuthenticatorFunctionRefV1<Account> {
        pub package: ID,
        pub module_name: ascii::String,
        pub function_name: ascii::String,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<Account>,
    }

    impl<Account> AuthenticatorFunctionRefV1<Account> {
        pub const fn new(
            package: ID,
            module_name: ascii::String,
            function_name: ascii::String,
        ) -> Self {
            Self {
                package,
                module_name,
                function_name,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(package: ID);
    }
}

/// Types from `0x2::account`.
pub mod account {
    use super::{authenticator_function::AuthenticatorFunctionRefV1, object::ID};

    /// Rust version of the Move `iota::account::ImmutableAccountCreated` event type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct ImmutableAccountCreated<Account> {
        pub account_id: ID,
        pub authenticator: AuthenticatorFunctionRefV1<Account>,
    }

    impl<Account> ImmutableAccountCreated<Account> {
        def_id_amount_getters!(account_id: ID);
    }

    /// Rust version of the Move `iota::account::MutableAccountCreated` event type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct MutableAccountCreated<Account> {
        pub account_id: ID,
        pub authenticator: AuthenticatorFunctionRefV1<Account>,
    }

    impl<Account> MutableAccountCreated<Account> {
        def_id_amount_getters!(account_id: ID);
    }

    /// Rust version of the Move `iota::account::AuthenticatorFunctionRefV1Rotated` event type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct AuthenticatorFunctionRefV1Rotated<Account> {
        pub account_id: ID,
        pub from: AuthenticatorFunctionRefV1<Account>,
        pub to: AuthenticatorFunctionRefV1<Account>,
    }

    impl<Account> AuthenticatorFunctionRefV1Rotated<Account> {
        def_id_amount_getters!(account_id: ID);
    }

    /// Rust version of the Move `iota::account::AuthenticatorFunctionRefV1Key` type.
    ///
    /// Dynamic-field key used to locate a potential authenticate function. The Move struct is
    /// empty; the Rust mirror carries a `dummy_field` to preserve the BCS wire format.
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
    pub struct AuthenticatorFunctionRefV1Key {
        dummy_field: bool,
    }
}

/// Types from `0x2::signature_scheme`.
pub mod signature_scheme {
    /// Rust version of the Move `iota::signature_scheme::SignatureScheme` type.
    ///
    /// # BCS
    ///
    /// The BCS serialized form of this type is specified in
    /// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-move-types/bcs-schema.abnf).
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct SignatureScheme {
        pub flag: u8,
    }

    impl TryFrom<SignatureScheme> for iota_types::SignatureScheme {
        type Error = AccountSignatureSchemeError;

        fn try_from(scheme: SignatureScheme) -> Result<Self, Self::Error> {
            iota_types::SignatureScheme::from_byte(scheme.flag)
                .ok()
                .filter(|scheme| is_account_scheme(*scheme))
                .ok_or(AccountSignatureSchemeError::Unsupported(scheme.flag))
        }
    }

    impl TryFrom<iota_types::SignatureScheme> for SignatureScheme {
        type Error = AccountSignatureSchemeError;

        fn try_from(scheme: iota_types::SignatureScheme) -> Result<Self, Self::Error> {
            if is_account_scheme(scheme) {
                Ok(Self {
                    flag: scheme.to_u8(),
                })
            } else {
                Err(AccountSignatureSchemeError::Unsupported(scheme.to_u8()))
            }
        }
    }

    fn is_account_scheme(scheme: iota_types::SignatureScheme) -> bool {
        use iota_types::SignatureScheme::*;
        matches!(
            scheme,
            Ed25519 | Secp256k1 | Secp256r1 | Multisig | PasskeyAuthenticator
        )
    }

    /// Error returned by the conversions between [`SignatureScheme`] and
    /// [`iota_types::SignatureScheme`].
    #[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
    #[non_exhaustive]
    pub enum AccountSignatureSchemeError {
        /// The flag is unknown or names a scheme that accounts cannot use.
        #[error("signature scheme flag {0:#04x} is not supported for account public keys")]
        Unsupported(u8),
    }

    #[cfg(test)]
    mod tests {
        #[cfg(target_arch = "wasm32")]
        use wasm_bindgen_test::wasm_bindgen_test as test;

        use super::*;

        #[test]
        fn conversions_accept_only_account_schemes() {
            const ACCOUNT_FLAGS: [u8; 5] = [0x00, 0x01, 0x02, 0x03, 0x06];
            for flag in 0..=u8::MAX {
                let move_scheme = SignatureScheme { flag };
                let result = iota_types::SignatureScheme::try_from(move_scheme);
                if ACCOUNT_FLAGS.contains(&flag) {
                    let scheme = result.expect("account scheme converts");
                    assert_eq!(scheme.to_u8(), flag);
                    assert_eq!(SignatureScheme::try_from(scheme), Ok(move_scheme));
                } else {
                    assert_eq!(result, Err(AccountSignatureSchemeError::Unsupported(flag)));
                }
            }
        }

        #[test]
        fn rejects_known_schemes_accounts_cannot_use() {
            for scheme in [
                iota_types::SignatureScheme::Bls12381,
                iota_types::SignatureScheme::MoveAuthenticator,
            ] {
                assert_eq!(
                    SignatureScheme::try_from(scheme),
                    Err(AccountSignatureSchemeError::Unsupported(scheme.to_u8()))
                );
            }
        }
    }
}

/// Types from `0x2::public_key`.
pub mod public_key {
    use super::signature_scheme::{AccountSignatureSchemeError, SignatureScheme};

    /// Rust version of the Move `iota::public_key::PublicKey` type.
    ///
    /// Move checks the scheme and the key bytes when it creates a `PublicKey`. [`PublicKey::new`]
    /// and [`PublicKey::validate`], which need the `crypto` feature, run the same checks, and so
    /// does [`PublicKey::new_multisig`] for a MultiSig key. Building this struct from its fields,
    /// with [`PublicKey::new_unchecked`] or from an [`iota_types::PublicKey`] checks nothing.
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
    pub struct PublicKey {
        pub scheme: SignatureScheme,
        /// Key material without the scheme flag. For MultiSig it is the BCS-encoded committee.
        pub raw_bytes: Vec<u8>,
    }

    impl PublicKey {
        /// Creates a key from `scheme` and `raw_bytes` and checks it with [`Self::validate`], as
        /// the Move `public_key::create` function does.
        ///
        /// Returns an error if `scheme` is not a scheme that accounts can use, if `raw_bytes` is
        /// not the length of a compressed key of `scheme` or not a point on its curve, if a
        /// secp256r1 or passkey key is in the SEC1 compact encoding (first byte `0x05`), or, for
        /// MultiSig, if `raw_bytes` is not a BCS-encoded committee that passes
        /// [`MultisigCommittee::validate`].
        ///
        /// [`MultisigCommittee::validate`]: iota_types::MultisigCommittee::validate
        #[cfg(feature = "crypto")]
        pub fn new(
            scheme: iota_types::SignatureScheme,
            raw_bytes: Vec<u8>,
        ) -> Result<Self, AccountPublicKeyError> {
            let key = Self::new_unchecked(scheme, raw_bytes);
            key.validate()?;
            Ok(key)
        }

        /// Creates a key from `scheme` and `raw_bytes` without validating the result.
        ///
        /// Unlike [`Self::new`], this performs no checks: `scheme` may be one that accounts cannot
        /// use, and `raw_bytes` may be bytes that are not a key of `scheme`. The Move
        /// `public_key::create` function rejects such a key.
        ///
        /// Prefer [`Self::new`]; this constructor is intended for deserialization paths and tests
        /// where the inputs are already known to be well-formed.
        pub fn new_unchecked(scheme: iota_types::SignatureScheme, raw_bytes: Vec<u8>) -> Self {
            Self {
                scheme: SignatureScheme {
                    flag: scheme.to_u8(),
                },
                raw_bytes,
            }
        }

        /// Creates the key of the MultiSig `committee`.
        ///
        /// Returns an error if `committee` does not pass [`MultisigCommittee::validate`], which
        /// the Move `public_key::create` function requires.
        ///
        /// [`MultisigCommittee::validate`]: iota_types::MultisigCommittee::validate
        #[cfg(feature = "serde")]
        pub fn new_multisig(
            committee: &iota_types::MultisigCommittee,
        ) -> Result<Self, AccountPublicKeyError> {
            committee.validate()?;
            Ok(Self {
                scheme: SignatureScheme {
                    flag: iota_types::SignatureScheme::Multisig.to_u8(),
                },
                raw_bytes: bcs::to_bytes(committee).expect("bcs serialization failed"),
            })
        }

        /// The signature scheme of the key.
        ///
        /// Returns an error if [`Self::scheme`] is not the flag of a scheme that accounts can use.
        pub fn signature_scheme(
            &self,
        ) -> Result<iota_types::SignatureScheme, AccountSignatureSchemeError> {
            self.scheme.try_into()
        }

        /// Checks the key as the Move `public_key::create` function does.
        ///
        /// Returns an error if the scheme is not one that accounts can use, if the key bytes are
        /// not the length of a compressed key of the scheme or not a point on its curve, if a
        /// secp256r1 or passkey key is in the SEC1 compact encoding (first byte `0x05`), or, for
        /// MultiSig, if the bytes are not a BCS-encoded committee that passes
        /// [`MultisigCommittee::validate`]. As in Move, the keys of the committee members are not
        /// checked against their curves.
        ///
        /// [`MultisigCommittee::validate`]: iota_types::MultisigCommittee::validate
        #[cfg(feature = "crypto")]
        pub fn validate(&self) -> Result<(), AccountPublicKeyError> {
            use iota_crypto::{
                ed25519::Ed25519VerifyingKey, secp256k1::Secp256k1VerifyingKey,
                secp256r1::Secp256r1VerifyingKey,
            };
            use iota_types::{Ed25519PublicKey, Secp256k1PublicKey, Secp256r1PublicKey};

            let scheme = self.signature_scheme()?;
            let is_curve_point = match scheme {
                iota_types::SignatureScheme::Ed25519 => {
                    let key = Ed25519PublicKey::new(key_bytes(scheme, &self.raw_bytes)?);
                    Ed25519VerifyingKey::new(&key).is_ok()
                }
                iota_types::SignatureScheme::Secp256k1 => {
                    let key = Secp256k1PublicKey::new(key_bytes(scheme, &self.raw_bytes)?);
                    Secp256k1VerifyingKey::new(&key).is_ok()
                }
                iota_types::SignatureScheme::Secp256r1
                | iota_types::SignatureScheme::PasskeyAuthenticator => {
                    let key =
                        Secp256r1PublicKey::new(secp256r1_key_bytes(scheme, &self.raw_bytes)?);
                    Secp256r1VerifyingKey::new(&key).is_ok()
                }
                iota_types::SignatureScheme::Multisig => {
                    decode_committee(&self.raw_bytes)?.validate()?;
                    return Ok(());
                }
                other => {
                    return Err(AccountSignatureSchemeError::Unsupported(other.to_u8()).into());
                }
            };
            if is_curve_point {
                Ok(())
            } else {
                Err(AccountPublicKeyError::InvalidCurvePoint { scheme })
            }
        }

        /// Derives the address of the key, which is the address a transaction signed by the
        /// corresponding private key is sent from.
        ///
        /// Returns an error if the scheme or the length of the key bytes is invalid, if a
        /// secp256r1 or passkey key is in the SEC1 compact encoding (first byte `0x05`), or, for
        /// MultiSig, if the bytes are not a BCS-encoded committee. The committee itself is not
        /// validated, and the key bytes are not checked to be a point on the curve;
        /// [`Self::validate`], which needs the `crypto` feature, checks both.
        #[cfg(all(feature = "hash", feature = "serde"))]
        pub fn derive_address(&self) -> Result<iota_types::Address, AccountPublicKeyError> {
            let scheme = self.signature_scheme()?;
            Ok(match scheme {
                iota_types::SignatureScheme::Multisig => {
                    decode_committee(&self.raw_bytes)?.derive_address()
                }
                _ => decode_simple_key(scheme, &self.raw_bytes)?.derive_address(),
            })
        }
    }

    impl From<&iota_types::PublicKey> for PublicKey {
        fn from(key: &iota_types::PublicKey) -> Self {
            Self {
                scheme: SignatureScheme {
                    flag: key.scheme().to_u8(),
                },
                raw_bytes: key.as_ref().to_vec(),
            }
        }
    }

    impl From<iota_types::PublicKey> for PublicKey {
        fn from(key: iota_types::PublicKey) -> Self {
            Self::from(&key)
        }
    }

    /// Decodes the key of a scheme other than MultiSig from its bytes, which must be the
    /// compressed form of the key.
    #[cfg(all(feature = "hash", feature = "serde"))]
    fn decode_simple_key(
        scheme: iota_types::SignatureScheme,
        raw_bytes: &[u8],
    ) -> Result<iota_types::PublicKey, AccountPublicKeyError> {
        use iota_types::{
            Ed25519PublicKey, PasskeyPublicKey, Secp256k1PublicKey, Secp256r1PublicKey,
        };

        Ok(match scheme {
            iota_types::SignatureScheme::Ed25519 => {
                Ed25519PublicKey::new(key_bytes(scheme, raw_bytes)?).into()
            }
            iota_types::SignatureScheme::Secp256k1 => {
                Secp256k1PublicKey::new(key_bytes(scheme, raw_bytes)?).into()
            }
            iota_types::SignatureScheme::Secp256r1 => {
                Secp256r1PublicKey::new(secp256r1_key_bytes(scheme, raw_bytes)?).into()
            }
            iota_types::SignatureScheme::PasskeyAuthenticator => {
                let key = Secp256r1PublicKey::new(secp256r1_key_bytes(scheme, raw_bytes)?);
                PasskeyPublicKey::new(key).into()
            }
            other => {
                return Err(AccountSignatureSchemeError::Unsupported(other.to_u8()).into());
            }
        })
    }

    /// Decodes a BCS-encoded MultiSig committee, rejecting trailing bytes.
    #[cfg(any(feature = "crypto", all(feature = "hash", feature = "serde")))]
    fn decode_committee(
        raw_bytes: &[u8],
    ) -> Result<iota_types::MultisigCommittee, AccountPublicKeyError> {
        bcs::from_bytes(raw_bytes).map_err(|e| {
            AccountPublicKeyError::MultisigCommitteeEncoding(iota_types::BcsError::new(e))
        })
    }

    #[cfg(any(feature = "crypto", all(feature = "hash", feature = "serde")))]
    fn key_bytes<const N: usize>(
        scheme: iota_types::SignatureScheme,
        raw_bytes: &[u8],
    ) -> Result<[u8; N], AccountPublicKeyError> {
        raw_bytes
            .try_into()
            .map_err(|_| AccountPublicKeyError::Length {
                scheme,
                expected: N,
                actual: raw_bytes.len(),
            })
    }

    /// The bytes of a secp256r1 or passkey key, which must be the compressed form of the key, not
    /// the SEC1 compact encoding (first byte `0x05`).
    #[cfg(any(feature = "crypto", all(feature = "hash", feature = "serde")))]
    fn secp256r1_key_bytes(
        scheme: iota_types::SignatureScheme,
        raw_bytes: &[u8],
    ) -> Result<[u8; 33], AccountPublicKeyError> {
        const SEC1_COMPACT_TAG: u8 = 0x05;
        let bytes: [u8; 33] = key_bytes(scheme, raw_bytes)?;
        if bytes[0] == SEC1_COMPACT_TAG {
            return Err(AccountPublicKeyError::CompactEncoding { scheme });
        }
        Ok(bytes)
    }

    /// Error returned when the scheme and the bytes of a [`PublicKey`] do not describe a key that
    /// accounts can use.
    #[cfg(feature = "serde")]
    #[derive(Debug, thiserror::Error)]
    #[non_exhaustive]
    pub enum AccountPublicKeyError {
        /// The scheme is not one that accounts can use.
        #[error(transparent)]
        Scheme(#[from] AccountSignatureSchemeError),
        /// The key bytes are not the length of a compressed key of the scheme.
        #[error("{scheme} public key has {actual} bytes, expected {expected}")]
        Length {
            scheme: iota_types::SignatureScheme,
            expected: usize,
            actual: usize,
        },
        /// The key bytes are not a point on the curve of the scheme.
        #[error("{scheme} public key is not a point on the curve")]
        InvalidCurvePoint { scheme: iota_types::SignatureScheme },
        /// The secp256r1 or passkey key bytes are in the SEC1 compact encoding (first byte
        /// `0x05`) instead of the compressed form.
        #[error("{scheme} public key is in the SEC1 compact encoding")]
        CompactEncoding { scheme: iota_types::SignatureScheme },
        /// The MultiSig key bytes are not a BCS-encoded committee.
        #[error("invalid MultiSig committee encoding: {0}")]
        MultisigCommitteeEncoding(iota_types::BcsError),
        /// The MultiSig committee does not pass [`iota_types::MultisigCommittee::validate`].
        #[error("invalid MultiSig committee: {0}")]
        MultisigCommittee(#[from] iota_types::MultisigError),
    }

    #[cfg(test)]
    mod tests {
        #[cfg(target_arch = "wasm32")]
        use wasm_bindgen_test::wasm_bindgen_test as test;

        use super::*;

        #[test]
        fn signature_scheme_returns_account_schemes() {
            use iota_types::SignatureScheme::*;
            for scheme in [
                Ed25519,
                Secp256k1,
                Secp256r1,
                Multisig,
                PasskeyAuthenticator,
            ] {
                let key = PublicKey {
                    scheme: SignatureScheme {
                        flag: scheme.to_u8(),
                    },
                    raw_bytes: vec![1; 32],
                };
                assert_eq!(key.signature_scheme(), Ok(scheme));
            }
        }

        #[test]
        fn signature_scheme_fails_on_invalid_flags() {
            for flag in [0x04, 0x05, 0x07, 0x08, 0xFF] {
                let key = PublicKey {
                    scheme: SignatureScheme { flag },
                    raw_bytes: vec![1; 32],
                };
                assert_eq!(
                    key.signature_scheme(),
                    Err(AccountSignatureSchemeError::Unsupported(flag))
                );
            }
        }

        #[cfg(feature = "serde")]
        #[test]
        fn bcs_is_the_flag_then_the_length_prefixed_key() {
            let key = PublicKey {
                scheme: SignatureScheme { flag: 0x02 },
                raw_bytes: vec![1; 33],
            };
            let bytes = bcs::to_bytes(&key).unwrap();
            assert_eq!(bytes[..2], [0x02, 33]);
            assert_eq!(bytes[2..], [1; 33]);
            assert_eq!(bcs::from_bytes::<PublicKey>(&bytes).unwrap(), key);
        }

        fn simple_keys() -> [iota_types::PublicKey; 4] {
            use iota_types::{
                Ed25519PublicKey, PasskeyPublicKey, Secp256k1PublicKey, Secp256r1PublicKey,
            };
            [
                Ed25519PublicKey::new([1; 32]).into(),
                Secp256k1PublicKey::new([2; 33]).into(),
                Secp256r1PublicKey::new([3; 33]).into(),
                PasskeyPublicKey::new(Secp256r1PublicKey::new([4; 33])).into(),
            ]
        }

        #[cfg(feature = "serde")]
        fn committee(threshold: u16) -> iota_types::MultisigCommittee {
            use iota_types::{MultisigMember, Secp256k1PublicKey, Secp256r1PublicKey};
            iota_types::MultisigCommittee::new_unchecked(
                vec![
                    MultisigMember::new(Secp256k1PublicKey::new([2; 33]), 1),
                    MultisigMember::new(Secp256r1PublicKey::new([3; 33]), 1),
                ],
                threshold,
            )
        }

        #[test]
        fn from_typed_key_keeps_the_scheme_and_the_bytes() {
            for typed in simple_keys() {
                let key = PublicKey::from(&typed);
                assert_eq!(key.signature_scheme(), Ok(typed.scheme()));
                assert_eq!(key.raw_bytes, typed.as_ref());
            }
        }

        #[test]
        fn new_unchecked_checks_nothing() {
            let key = PublicKey::new_unchecked(iota_types::SignatureScheme::Bls12381, vec![1; 3]);
            assert_eq!(
                key.scheme.flag,
                iota_types::SignatureScheme::Bls12381.to_u8()
            );
            assert_eq!(key.raw_bytes, [1; 3]);
        }

        #[cfg(feature = "crypto")]
        #[test]
        fn new_accepts_what_from_builds() {
            for typed in keys_on_the_curve() {
                let key = PublicKey::from(&typed);
                let checked = PublicKey::new(typed.scheme(), key.raw_bytes.clone()).unwrap();
                assert_eq!(checked, key);
            }
            let committee = committee(2);
            let key = PublicKey::new_multisig(&committee).unwrap();
            let checked =
                PublicKey::new(iota_types::SignatureScheme::Multisig, key.raw_bytes.clone())
                    .unwrap();
            assert_eq!(checked, key);
        }

        #[cfg(feature = "crypto")]
        #[test]
        fn new_rejects_lengths_other_than_the_compressed_key() {
            for (scheme, length) in [
                (iota_types::SignatureScheme::Ed25519, 32),
                (iota_types::SignatureScheme::Secp256k1, 33),
                (iota_types::SignatureScheme::Secp256r1, 33),
                (iota_types::SignatureScheme::PasskeyAuthenticator, 33),
            ] {
                // 65 is the length of an uncompressed secp256k1 or secp256r1 key.
                for actual in [0, length - 1, length + 1, 65] {
                    let error = PublicKey::new(scheme, vec![1; actual]).unwrap_err();
                    assert!(
                        matches!(
                            error,
                            AccountPublicKeyError::Length { scheme: s, expected, actual: a }
                                if s == scheme && expected == length && a == actual
                        ),
                        "{scheme} with {actual} bytes: {error}"
                    );
                }
            }
        }

        #[cfg(feature = "crypto")]
        #[test]
        fn new_rejects_schemes_accounts_cannot_use() {
            for scheme in [
                iota_types::SignatureScheme::Bls12381,
                iota_types::SignatureScheme::MoveAuthenticator,
            ] {
                assert!(matches!(
                    PublicKey::new(scheme, vec![1; 96]),
                    Err(AccountPublicKeyError::Scheme(
                        AccountSignatureSchemeError::Unsupported(flag)
                    )) if flag == scheme.to_u8()
                ));
            }
        }

        #[cfg(feature = "crypto")]
        #[test]
        fn new_rejects_invalid_multisig_committees() {
            let mut trailing = bcs::to_bytes(&committee(2)).unwrap();
            trailing.push(0);
            assert!(matches!(
                PublicKey::new(iota_types::SignatureScheme::Multisig, trailing),
                Err(AccountPublicKeyError::MultisigCommitteeEncoding(_))
            ));
            assert!(matches!(
                PublicKey::new(iota_types::SignatureScheme::Multisig, vec![]),
                Err(AccountPublicKeyError::MultisigCommitteeEncoding(_))
            ));

            // A threshold above the total weight fails `MultisigCommittee::validate`.
            let invalid = committee(3);
            assert!(matches!(
                PublicKey::new(
                    iota_types::SignatureScheme::Multisig,
                    bcs::to_bytes(&invalid).unwrap()
                ),
                Err(AccountPublicKeyError::MultisigCommittee(_))
            ));
        }

        #[cfg(feature = "serde")]
        #[test]
        fn new_multisig_rejects_an_invalid_committee() {
            // A threshold above the total weight fails `MultisigCommittee::validate`.
            assert!(matches!(
                PublicKey::new_multisig(&committee(3)),
                Err(AccountPublicKeyError::MultisigCommittee(_))
            ));
        }

        #[cfg(all(feature = "hash", feature = "serde"))]
        #[test]
        fn derive_address_matches_the_typed_key() {
            for typed in simple_keys() {
                assert_eq!(
                    PublicKey::from(&typed).derive_address().unwrap(),
                    typed.derive_address()
                );
            }
            let committee = committee(2);
            assert_eq!(
                PublicKey::new_multisig(&committee)
                    .unwrap()
                    .derive_address()
                    .unwrap(),
                committee.derive_address()
            );
        }

        #[cfg(all(feature = "hash", feature = "serde"))]
        #[test]
        fn derive_address_fails_on_invalid_keys() {
            for key in [
                PublicKey {
                    scheme: SignatureScheme { flag: 0x05 },
                    raw_bytes: vec![1; 32],
                },
                PublicKey {
                    scheme: SignatureScheme { flag: 0x00 },
                    raw_bytes: vec![1; 33],
                },
                PublicKey {
                    scheme: SignatureScheme { flag: 0x03 },
                    raw_bytes: vec![1; 3],
                },
            ] {
                assert!(key.derive_address().is_err());
            }
        }

        #[cfg(all(feature = "hash", feature = "serde"))]
        #[test]
        fn derive_address_rejects_the_sec1_compact_encoding() {
            for scheme in [
                iota_types::SignatureScheme::Secp256r1,
                iota_types::SignatureScheme::PasskeyAuthenticator,
            ] {
                let key = PublicKey::new_unchecked(scheme, SECP256R1_G_COMPACT.to_vec());
                assert!(
                    matches!(
                        key.derive_address(),
                        Err(AccountPublicKeyError::CompactEncoding { scheme: s }) if s == scheme
                    ),
                    "{scheme}"
                );
            }
        }

        // Bytes of the length of a compressed key that are not a point on the curve: no Ed25519
        // point has y = 2, no secp256k1 point has x = 0 and no secp256r1 point has x = 1. `0x02`
        // is the tag of a compressed secp256k1 or secp256r1 key.
        #[cfg(feature = "crypto")]
        const ED25519_OFF_CURVE: [u8; 32] = {
            let mut bytes = [0; 32];
            bytes[0] = 2;
            bytes
        };
        #[cfg(feature = "crypto")]
        const SECP256K1_OFF_CURVE: [u8; 33] = {
            let mut bytes = [0; 33];
            bytes[0] = 0x02;
            bytes
        };
        #[cfg(feature = "crypto")]
        const SECP256R1_OFF_CURVE: [u8; 33] = {
            let mut bytes = [0; 33];
            bytes[0] = 0x02;
            bytes[32] = 1;
            bytes
        };

        /// The public keys of fixed private keys, so their bytes are points on the curves.
        #[cfg(feature = "crypto")]
        fn keys_on_the_curve() -> [iota_types::PublicKey; 4] {
            use iota_crypto::{
                ed25519::Ed25519PrivateKey, secp256k1::Secp256k1PrivateKey,
                secp256r1::Secp256r1PrivateKey,
            };
            let secp256r1 = Secp256r1PrivateKey::new([7; 32]).unwrap().public_key();
            [
                Ed25519PrivateKey::new([7; 32]).public_key().into(),
                Secp256k1PrivateKey::new([7; 32])
                    .unwrap()
                    .public_key()
                    .into(),
                secp256r1.into(),
                iota_types::PasskeyPublicKey::new(secp256r1).into(),
            ]
        }

        #[cfg(feature = "crypto")]
        #[test]
        fn validate_accepts_keys_on_the_curve() {
            for typed in keys_on_the_curve() {
                let key = PublicKey::from(&typed);
                assert!(key.validate().is_ok(), "{}", typed.scheme());
            }
            let key = PublicKey::new_multisig(&committee(2)).unwrap();
            assert!(key.validate().is_ok());
        }

        #[cfg(feature = "crypto")]
        #[test]
        fn new_and_validate_reject_bytes_off_the_curve() {
            for (scheme, raw_bytes) in [
                (
                    iota_types::SignatureScheme::Ed25519,
                    ED25519_OFF_CURVE.to_vec(),
                ),
                (
                    iota_types::SignatureScheme::Secp256k1,
                    SECP256K1_OFF_CURVE.to_vec(),
                ),
                (
                    iota_types::SignatureScheme::Secp256r1,
                    SECP256R1_OFF_CURVE.to_vec(),
                ),
                (
                    iota_types::SignatureScheme::PasskeyAuthenticator,
                    SECP256R1_OFF_CURVE.to_vec(),
                ),
            ] {
                let key = PublicKey::new_unchecked(scheme, raw_bytes.clone());
                assert!(
                    matches!(
                        key.validate(),
                        Err(AccountPublicKeyError::InvalidCurvePoint { scheme: s }) if s == scheme
                    ),
                    "{scheme}"
                );
                assert!(
                    matches!(
                        PublicKey::new(scheme, raw_bytes),
                        Err(AccountPublicKeyError::InvalidCurvePoint { scheme: s }) if s == scheme
                    ),
                    "{scheme}"
                );
            }
        }

        /// The secp256r1 generator point in the SEC1 compact encoding (first byte `0x05`), which
        /// decodes to the generator point.
        #[cfg(any(feature = "crypto", all(feature = "hash", feature = "serde")))]
        const SECP256R1_G_COMPACT: [u8; 33] = [
            0x05, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63,
            0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39,
            0x45, 0xd8, 0x98, 0xc2, 0x96,
        ];

        #[cfg(feature = "crypto")]
        #[test]
        fn new_and_validate_reject_the_sec1_compact_encoding() {
            use iota_crypto::secp256r1::Secp256r1VerifyingKey;

            // The curve check alone accepts this form.
            assert!(
                Secp256r1VerifyingKey::new(&iota_types::Secp256r1PublicKey::new(
                    SECP256R1_G_COMPACT
                ))
                .is_ok()
            );
            for scheme in [
                iota_types::SignatureScheme::Secp256r1,
                iota_types::SignatureScheme::PasskeyAuthenticator,
            ] {
                let key = PublicKey::new_unchecked(scheme, SECP256R1_G_COMPACT.to_vec());
                assert!(
                    matches!(
                        key.validate(),
                        Err(AccountPublicKeyError::CompactEncoding { scheme: s }) if s == scheme
                    ),
                    "{scheme}"
                );
                assert!(
                    matches!(
                        PublicKey::new(scheme, SECP256R1_G_COMPACT.to_vec()),
                        Err(AccountPublicKeyError::CompactEncoding { scheme: s }) if s == scheme
                    ),
                    "{scheme}"
                );
            }
        }

        #[cfg(feature = "crypto")]
        #[test]
        fn validate_rejects_what_new_rejects() {
            let multisig = SignatureScheme {
                flag: iota_types::SignatureScheme::Multisig.to_u8(),
            };

            let short = PublicKey {
                scheme: SignatureScheme { flag: 0x00 },
                raw_bytes: vec![1; 31],
            };
            assert!(matches!(
                short.validate(),
                Err(AccountPublicKeyError::Length {
                    expected: 32,
                    actual: 31,
                    ..
                })
            ));

            let unknown_scheme = PublicKey {
                scheme: SignatureScheme { flag: 0x05 },
                raw_bytes: vec![1; 32],
            };
            assert!(matches!(
                unknown_scheme.validate(),
                Err(AccountPublicKeyError::Scheme(
                    AccountSignatureSchemeError::Unsupported(0x05)
                ))
            ));

            let mut trailing = bcs::to_bytes(&committee(2)).unwrap();
            trailing.push(0);
            let trailing = PublicKey {
                scheme: multisig,
                raw_bytes: trailing,
            };
            assert!(matches!(
                trailing.validate(),
                Err(AccountPublicKeyError::MultisigCommitteeEncoding(_))
            ));

            // A threshold above the total weight fails `MultisigCommittee::validate`.
            let invalid_committee = PublicKey {
                scheme: multisig,
                raw_bytes: bcs::to_bytes(&committee(3)).unwrap(),
            };
            assert!(matches!(
                invalid_committee.validate(),
                Err(AccountPublicKeyError::MultisigCommittee(_))
            ));
        }

        #[cfg(feature = "crypto")]
        #[test]
        fn validate_does_not_check_the_keys_of_multisig_members() {
            use iota_types::{MultisigMember, Secp256k1PublicKey, Secp256r1PublicKey};
            let committee = iota_types::MultisigCommittee::new_unchecked(
                vec![
                    MultisigMember::new(Secp256k1PublicKey::new(SECP256K1_OFF_CURVE), 1),
                    MultisigMember::new(Secp256r1PublicKey::new(SECP256R1_OFF_CURVE), 1),
                    MultisigMember::new(Secp256r1PublicKey::new(SECP256R1_G_COMPACT), 1),
                ],
                3,
            );
            let key = PublicKey::new_multisig(&committee).unwrap();
            assert!(key.validate().is_ok());
        }
    }
}

/// Types from `0x2::builtin_authenticator_functions`.
pub mod builtin_authenticator_functions {
    use iota_types::ObjectId;

    use super::{
        authenticator_function::AuthenticatorFunctionRefV1, object::ID, public_key::PublicKey,
    };
    use crate::move_stdlib::ascii;

    /// Rust version of the Move `iota::builtin_authenticator_functions::PublicKeyAttached` event
    /// type.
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
    pub struct PublicKeyAttached {
        pub account_id: ID,
        pub public_key: PublicKey,
    }

    impl PublicKeyAttached {
        def_id_amount_getters!(account_id: ID);
    }

    /// Rust version of the Move `iota::builtin_authenticator_functions::PublicKeyDetached` event
    /// type.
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
    pub struct PublicKeyDetached {
        pub account_id: ID,
        pub public_key: PublicKey,
    }

    impl PublicKeyDetached {
        def_id_amount_getters!(account_id: ID);
    }

    /// Rust version of the Move `iota::builtin_authenticator_functions::PublicKeyRotated` event
    /// type.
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
    pub struct PublicKeyRotated {
        pub account_id: ID,
        pub from: PublicKey,
        pub to: PublicKey,
    }

    impl PublicKeyRotated {
        def_id_amount_getters!(account_id: ID);
    }

    /// Rust version of the Move `iota::builtin_authenticator_functions::PublicKeyFieldName` type.
    ///
    /// Dynamic-field key under which an account stores its public key. The Move struct is empty;
    /// the Rust mirror carries a `dummy_field` to preserve the BCS wire format.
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
    pub struct PublicKeyFieldName {
        dummy_field: bool,
    }

    const MODULE_NAME: &[u8] = b"builtin_authenticator_functions";
    const FUNCTION_V1_NAME: &[u8] = b"builtin_authenticator_v1";

    /// Returns the reference to the built-in authenticator, the value the Move
    /// `builtin_authenticator_functions::builtin_authenticator_function_ref_v1` function returns.
    pub fn builtin_authenticator_function_ref_v1<Account>() -> AuthenticatorFunctionRefV1<Account> {
        AuthenticatorFunctionRefV1::new(
            ID::new(ObjectId::FRAMEWORK),
            ascii::String::new(MODULE_NAME.to_vec()),
            ascii::String::new(FUNCTION_V1_NAME.to_vec()),
        )
    }

    /// Returns true if `authenticator_function_ref` references the built-in authenticator, which
    /// checks signatures against the public key attached to the account.
    pub fn is_builtin_authenticator_function_ref<Account>(
        authenticator_function_ref: &AuthenticatorFunctionRefV1<Account>,
    ) -> bool {
        authenticator_function_ref.package == ID::new(ObjectId::FRAMEWORK)
            && authenticator_function_ref.module_name.bytes == MODULE_NAME
            && authenticator_function_ref.function_name.bytes == FUNCTION_V1_NAME
    }

    #[cfg(test)]
    mod tests {
        #[cfg(target_arch = "wasm32")]
        use wasm_bindgen_test::wasm_bindgen_test as test;

        use super::*;
        use crate::iota_framework::smart_account::SmartAccount;

        #[test]
        fn builtin_ref_names_the_framework_function() {
            let builtin = builtin_authenticator_function_ref_v1::<SmartAccount>();
            assert_eq!(builtin.package, ID::new(ObjectId::FRAMEWORK));
            assert_eq!(
                builtin.module_name.bytes,
                b"builtin_authenticator_functions"
            );
            assert_eq!(builtin.function_name.bytes, b"builtin_authenticator_v1");
            assert!(is_builtin_authenticator_function_ref(&builtin));
        }

        #[test]
        fn other_refs_are_not_builtin() {
            let builtin = builtin_authenticator_function_ref_v1::<SmartAccount>();
            let other_package = AuthenticatorFunctionRefV1::<SmartAccount>::new(
                ID::new(ObjectId::new([7; 32])),
                builtin.module_name.clone(),
                builtin.function_name.clone(),
            );
            let other_module = AuthenticatorFunctionRefV1::<SmartAccount>::new(
                builtin.package.clone(),
                ascii::String::new(b"authenticator_function".to_vec()),
                builtin.function_name.clone(),
            );
            let other_function = AuthenticatorFunctionRefV1::<SmartAccount>::new(
                builtin.package,
                builtin.module_name,
                ascii::String::new(b"builtin_authenticator_v2".to_vec()),
            );
            for other in [other_package, other_module, other_function] {
                assert!(!is_builtin_authenticator_function_ref(&other));
            }
        }
    }
}

/// Types from `0x2::smart_account`.
pub mod smart_account {
    use super::{authenticator_function::AuthenticatorFunctionRefV1, object::UID};

    /// Rust version of the Move `iota::smart_account::SmartAccount` type.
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
    pub struct SmartAccount {
        pub id: UID,
    }

    impl SmartAccount {
        def_id_amount_getters!(id: UID);
    }

    #[cfg(feature = "serde")]
    impl SmartAccount {
        /// Decode a [`SmartAccount`] from BCS bytes without verifying the on-chain type tag.
        pub fn from_bcs(bytes: &[u8]) -> Result<Self, iota_types::BcsError> {
            bcs::from_bytes(bytes).map_err(iota_types::BcsError::new)
        }
    }

    impl_try_from_object!(SmartAccount);

    /// Rust version of the Move `iota::smart_account::SmartAccountBuilder` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct SmartAccountBuilder {
        pub account: SmartAccount,
        pub authenticator: AuthenticatorFunctionRefV1<SmartAccount>,
    }
}

/// Types from `0x2::coin_manager`.
pub mod coin_manager {
    use core::marker::PhantomData;

    use super::{
        coin::{CoinMetadata, TreasuryCap},
        object::UID,
        url::Url,
    };
    use crate::move_stdlib::{ascii, string};

    /// Rust version of the Move `iota::coin_manager::CoinManager<T>` type.
    ///
    /// Holds all the related objects to the coin of type `T` in a single shared object.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct CoinManager<T> {
        pub id: UID,
        /// The original `TreasuryCap` object as returned by `create_currency`.
        pub treasury_cap: TreasuryCap<T>,
        /// Metadata object, original one from the `coin` module, if available.
        pub metadata: Option<CoinMetadata<T>>,
        /// Immutable metadata object, only to be used as a last resort if the original metadata is
        /// frozen.
        pub immutable_metadata: Option<ImmutableCoinMetadata<T>>,
        /// Optional maximum supply.
        #[cfg_attr(
            feature = "serde",
            serde(default, with = "iota_types::OptionReadableDisplay")
        )]
        pub maximum_supply: Option<u64>,
        /// Flag indicating if the supply is considered immutable.
        pub supply_immutable: bool,
        /// Flag indicating if the metadata is considered immutable.
        pub metadata_immutable: bool,
    }

    impl<T> CoinManager<T> {
        def_id_amount_getters!(id: UID);
    }

    impl_try_from_object_generic!(CoinManager<phantom T>);

    /// Rust version of the Move `iota::coin_manager::CoinManagerTreasuryCap<T>` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct CoinManagerTreasuryCap<T> {
        pub id: UID,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> CoinManagerTreasuryCap<T> {
        pub const fn new(id: UID) -> Self {
            Self {
                id,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(id: UID);
    }

    impl_try_from_object_generic!(CoinManagerTreasuryCap<phantom T>);

    /// Rust version of the Move `iota::coin_manager::CoinManagerMetadataCap<T>` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct CoinManagerMetadataCap<T> {
        pub id: UID,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> CoinManagerMetadataCap<T> {
        pub const fn new(id: UID) -> Self {
            Self {
                id,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(id: UID);
    }

    impl_try_from_object_generic!(CoinManagerMetadataCap<phantom T>);

    /// Rust version of the Move `iota::coin_manager::ImmutableCoinMetadata<T>` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct ImmutableCoinMetadata<T> {
        pub decimals: u8,
        pub name: string::String,
        pub symbol: ascii::String,
        pub description: string::String,
        pub icon_url: Option<Url>,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> ImmutableCoinMetadata<T> {
        pub const fn new(
            decimals: u8,
            name: string::String,
            symbol: ascii::String,
            description: string::String,
            icon_url: Option<Url>,
        ) -> Self {
            Self {
                decimals,
                name,
                symbol,
                description,
                icon_url,
                _marker: PhantomData,
            }
        }
    }

    /// Rust version of the Move `iota::coin_manager::CoinManaged` event.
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
    pub struct CoinManaged {
        pub coin_name: ascii::String,
    }

    /// Rust version of the Move `iota::coin_manager::TreasuryOwnershipRenounced` event.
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
    pub struct TreasuryOwnershipRenounced {
        pub coin_name: ascii::String,
    }

    /// Rust version of the Move `iota::coin_manager::MetadataOwnershipRenounced` event.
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
    pub struct MetadataOwnershipRenounced {
        pub coin_name: ascii::String,
    }
}

/// Types from `0x2::token`.
pub mod token {
    use core::marker::PhantomData;

    use iota_types::Address;

    use super::{
        balance::Balance,
        object::{ID, UID},
        vec_map::VecMap,
        vec_set::VecSet,
    };
    use crate::move_stdlib::{string, type_name::TypeName};

    /// Rust version of the Move `iota::token::Token<T>` type.
    ///
    /// A single `Token` with a `Balance` inside. Can only be owned by an address; actions on it
    /// must be confirmed in a matching `TokenPolicy`.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Token<T> {
        pub id: UID,
        pub balance: Balance<T>,
    }

    impl<T> Token<T> {
        pub const fn new(id: UID, balance: Balance<T>) -> Self {
            Self { id, balance }
        }

        def_id_amount_getters!(id: UID, balance: Balance<T>);
    }

    impl_try_from_object_generic!(Token<phantom T>);

    /// Rust version of the Move `iota::token::TokenPolicyCap<T>` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct TokenPolicyCap<T> {
        pub id: UID,
        pub r#for: ID,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> TokenPolicyCap<T> {
        pub const fn new(id: UID, r#for: ID) -> Self {
            Self {
                id,
                r#for,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(id: UID, r#for: ID);
    }

    impl_try_from_object_generic!(TokenPolicyCap<phantom T>);

    /// Rust version of the Move `iota::token::TokenPolicy<T>` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct TokenPolicy<T> {
        pub id: UID,
        /// Balance effectively spent on the `spend` action. Cannot be accessed by anyone but the
        /// `TreasuryCap` owner.
        pub spent_balance: Balance<T>,
        /// Rules that define what actions can be performed on the token, keyed by action name.
        pub rules: VecMap<string::String, VecSet<TypeName>>,
    }

    impl<T> TokenPolicy<T> {
        pub const fn new(
            id: UID,
            spent_balance: Balance<T>,
            rules: VecMap<string::String, VecSet<TypeName>>,
        ) -> Self {
            Self {
                id,
                spent_balance,
                rules,
            }
        }

        def_id_amount_getters!(id: UID, spent_balance: Balance<T>);
    }

    impl_try_from_object_generic!(TokenPolicy<phantom T>);

    /// Rust version of the Move `iota::token::ActionRequest<T>` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct ActionRequest<T> {
        /// Name of the action — one of `transfer`, `spend`, `to_coin`, `from_coin`, or a custom
        /// action.
        pub name: string::String,
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub amount: u64,
        pub sender: Address,
        /// Only present for the `transfer` action.
        pub recipient: Option<Address>,
        /// Balance to be spent in the `TokenPolicy`. Only present for the `spend` action.
        pub spent_balance: Option<Balance<T>>,
        /// Collected approvals from completed rules.
        pub approvals: VecSet<TypeName>,
    }

    /// Rust version of the Move `iota::token::RuleKey<T>` type.
    ///
    /// Dynamic-field key for storing a `Config` for a specific action rule.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct RuleKey<T> {
        pub is_protected: bool,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> RuleKey<T> {
        pub const fn new(is_protected: bool) -> Self {
            Self {
                is_protected,
                _marker: PhantomData,
            }
        }
    }

    /// Rust version of the Move `iota::token::TokenPolicyCreated<T>` event.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct TokenPolicyCreated<T> {
        pub id: ID,
        pub is_mutable: bool,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> TokenPolicyCreated<T> {
        pub const fn new(id: ID, is_mutable: bool) -> Self {
            Self {
                id,
                is_mutable,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(id: ID);
    }
}

/// Types from `0x2::module_metadata`.
pub mod module_metadata {
    use super::object::UID;
    use crate::move_stdlib::ascii;

    /// Rust version of the Move `iota::module_metadata::ModuleMetadata` type.
    ///
    /// On-chain metadata associated with a single module of a package: a key-value store backed by
    /// dynamic fields, owned by the package's
    /// [`PackageMetadataV1`](super::package_metadata::PackageMetadataV1) object. Like the other
    /// dynamic-field containers, the mirror carries only the handle and an entry count.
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
    pub struct ModuleMetadata {
        pub id: UID,
        /// The number of key-value pairs stored in the metadata's dynamic fields.
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub size: u64,
    }

    impl ModuleMetadata {
        def_id_amount_getters!(id: UID);
    }

    impl_try_from_object!(ModuleMetadata);

    /// Rust version of the Move `iota::module_metadata::ModuleMetadataKey` type.
    ///
    /// Key used to derive the address of a [`ModuleMetadata`] object from the owning package ID and
    /// the module name.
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
    pub struct ModuleMetadataKey(pub ascii::String);

    /// Rust version of the Move `iota::module_metadata::ViewFunctionMetadataV1FieldName` type.
    ///
    /// Dynamic-field key for the list of view function names of the module. The Move struct is
    /// empty; the Rust mirror carries a `dummy_field` to preserve the BCS wire format.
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
    pub struct ViewFunctionMetadataV1FieldName {
        dummy_field: bool,
    }
}

/// Types from `0x2::package_metadata`.
pub mod package_metadata {
    use super::{
        object::{ID, UID},
        vec_map::VecMap,
    };
    use crate::move_stdlib::{ascii, type_name::TypeName};

    /// Rust version of the Move `iota::package_metadata::PackageMetadataKey` type.
    ///
    /// Key type for deriving the package metadata object address. Empty in Move; the Rust mirror
    /// carries a `dummy_field` for BCS shape.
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
    pub struct PackageMetadataKey {
        dummy_field: bool,
    }

    /// Rust version of the Move `iota::package_metadata::PackageMetadataVersionFieldName` type.
    ///
    /// Dynamic-field key for the package metadata version. Empty in Move; the Rust mirror carries a
    /// `dummy_field` for BCS shape.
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
    pub struct PackageMetadataVersionFieldName {
        dummy_field: bool,
    }

    /// Rust version of the Move `iota::package_metadata::ModuleMetadataV1FieldName` type.
    ///
    /// Dynamic-field key for a module's [`ModuleMetadataV1`]. Empty in Move; the Rust mirror
    /// carries a `dummy_field` for BCS shape.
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
    pub struct ModuleMetadataV1FieldName {
        dummy_field: bool,
    }

    /// Rust version of the Move `iota::package_metadata::ModulesMetadataFieldName` type.
    ///
    /// Dynamic-field key for the map from module names to
    /// [`ModuleMetadata`](super::module_metadata::ModuleMetadata) objects. Empty in Move; the Rust
    /// mirror carries a `dummy_field` for BCS shape.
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
    pub struct ModulesMetadataFieldName {
        dummy_field: bool,
    }

    /// Rust version of the Move `iota::package_metadata::ModuleName` type.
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
    pub struct ModuleName(pub ascii::String);

    /// Rust version of the Move `iota::package_metadata::PackageMetadataV1` type.
    ///
    /// Represents the metadata of a Move package, including storage ID, runtime ID, version, and
    /// per-module metadata.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct PackageMetadataV1 {
        pub id: UID,
        /// Storage ID of the package represented by this metadata.
        pub storage_id: ID,
        /// Runtime ID of the package — the storage ID of the first version.
        pub runtime_id: ID,
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub package_version: u64,
        /// Per-module metadata, keyed by module name. Deprecated upstream in favor of a dynamic
        /// field attached to this object that maps module names to
        /// [`ModuleMetadata`](super::module_metadata::ModuleMetadata) objects.
        pub modules_metadata: VecMap<ascii::String, ModuleMetadataV1>,
    }

    impl PackageMetadataV1 {
        def_id_amount_getters!(id: UID, storage_id: ID, runtime_id: ID);
    }

    impl_try_from_object!(PackageMetadataV1);

    /// Rust version of the Move `iota::package_metadata::ModuleMetadataV1` type.
    ///
    /// V1 includes only the authenticator function information. Deprecated upstream in favor of
    /// [`ModuleMetadata`](super::module_metadata::ModuleMetadata).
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
    pub struct ModuleMetadataV1 {
        pub authenticator_metadata: Vec<AuthenticatorMetadataV1>,
    }

    /// Rust version of the Move `iota::package_metadata::AuthenticatorMetadataV1` type.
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
    pub struct AuthenticatorMetadataV1 {
        pub function_name: ascii::String,
        pub account_type: TypeName,
    }
}

/// Types from `0x2::deny_list`.
pub mod deny_list {
    use iota_types::Address;

    use super::{
        bag::Bag,
        object::{ID, UID},
    };

    /// Rust version of the Move `iota::deny_list::DenyList` type.
    ///
    /// Shared object storing addresses blocked for a given core type.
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
    pub struct DenyList {
        pub id: UID,
        /// The individual deny lists.
        pub lists: Bag,
    }

    impl DenyList {
        def_id_amount_getters!(id: UID);
    }

    impl_try_from_object!(DenyList);

    /// Rust version of the Move `iota::deny_list::ConfigWriteCap` type.
    ///
    /// Move's source declares `ConfigWriteCap()` (positional empty) but the compiler injects a
    /// `dummy_field: bool` into the bytecode, so the Rust mirror carries the same named field to
    /// preserve the BCS wire format.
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
    pub struct ConfigWriteCap {
        dummy_field: bool,
    }

    /// Rust version of the Move `iota::deny_list::ConfigKey` type.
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
    pub struct ConfigKey {
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub per_type_index: u64,
        pub per_type_key: Vec<u8>,
    }

    impl crate::MoveType for ConfigKey {
        /// `0x2::deny_list::ConfigKey`.
        fn type_tag() -> iota_types::TypeTag {
            iota_types::TypeTag::Struct(Box::new(iota_types::StructTag::new_deny_list_config_key()))
        }
    }

    /// Rust version of the Move `iota::deny_list::AddressKey` type.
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
    pub struct AddressKey(pub Address);

    impl crate::MoveType for AddressKey {
        /// `0x2::deny_list::AddressKey`.
        fn type_tag() -> iota_types::TypeTag {
            iota_types::TypeTag::Struct(
                Box::new(iota_types::StructTag::new_deny_list_address_key()),
            )
        }
    }

    /// Rust version of the Move `iota::deny_list::GlobalPauseKey` type.
    ///
    /// Move's source declares `GlobalPauseKey()` (positional empty) but the compiler injects a
    /// `dummy_field: bool` into the bytecode.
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
    pub struct GlobalPauseKey {
        dummy_field: bool,
    }

    impl crate::MoveType for GlobalPauseKey {
        /// `0x2::deny_list::GlobalPauseKey`.
        fn type_tag() -> iota_types::TypeTag {
            iota_types::TypeTag::Struct(Box::new(
                iota_types::StructTag::new_deny_list_global_pause_key(),
            ))
        }
    }

    /// Rust version of the Move `iota::deny_list::PerTypeConfigCreated` event.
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
    pub struct PerTypeConfigCreated {
        pub key: ConfigKey,
        pub config_id: ID,
    }

    impl PerTypeConfigCreated {
        def_id_amount_getters!(config_id: ID);
    }
}

/// Types from `0x2::transaction_deny_rules`.
pub mod transaction_deny_rules {
    use iota_types::Address;

    use super::{
        linked_table::LinkedTable,
        object::{ID, UID},
        versioned::Versioned,
    };

    /// Rust version of the Move `iota::transaction_deny_rules::TransactionDenyRules` type.
    ///
    /// Singleton shared object storing the active transaction deny rules.
    /// The actual state lives in a versioned inner field.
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
    pub struct TransactionDenyRules {
        pub id: UID,
        pub inner: Versioned,
    }

    impl TransactionDenyRules {
        def_id_amount_getters!(id: UID);
    }

    impl_try_from_object!(TransactionDenyRules);

    /// Rust version of the Move `iota::transaction_deny_rules::TransactionDenyRulesInnerV1` type.
    ///
    /// The deny lists are `LinkedTable` membership sets — the `bool` value is always `true` and
    /// never read. Each entry is its own child object, so the sets are enumerated by walking the
    /// linked keys with child-object reads, not by decoding this struct.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct TransactionDenyRulesInnerV1 {
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub version: u64,
        /// Addresses denied as transaction sender or gas sponsor.
        pub denied_addresses: LinkedTable<Address, bool>,
        /// Objects denied as transaction inputs or receiving objects.
        pub denied_objects: LinkedTable<ID, bool>,
        /// Packages denied as a (transitive) dependency of any command.
        pub denied_packages: LinkedTable<ID, bool>,
        /// Denies all package publishing.
        pub package_publish_disabled: bool,
        /// Denies all package upgrades.
        pub package_upgrade_disabled: bool,
        /// Denies transactions that use shared objects as inputs.
        pub shared_object_disabled: bool,
        /// Denies all user transactions (kill switch).
        pub user_transaction_disabled: bool,
        /// Denies transactions that contain receiving objects.
        pub receiving_objects_disabled: bool,
        /// Denies transactions signed with a Move authenticator.
        pub move_authenticator_disabled: bool,
    }

    /// Rust version of the Move `iota::transaction_deny_rules::TransactionDenyRulesUpdated` event.
    ///
    /// Emitted on every update; the event stream is the audit history of the network's deny rules.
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
    pub struct TransactionDenyRulesUpdated {
        /// The epoch in which the update was executed.
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub epoch: u64,
        /// Addresses added to / removed from the sender-or-sponsor deny list.
        pub added_addresses: Vec<Address>,
        pub removed_addresses: Vec<Address>,
        /// Objects added to / removed from the input-or-receiving deny list.
        pub added_objects: Vec<ID>,
        pub removed_objects: Vec<ID>,
        /// Packages added to / removed from the dependency deny list.
        pub added_packages: Vec<ID>,
        pub removed_packages: Vec<ID>,
        /// Denies all package publishing.
        pub package_publish_disabled: bool,
        /// Denies all package upgrades.
        pub package_upgrade_disabled: bool,
        /// Denies transactions that use shared objects as inputs.
        pub shared_object_disabled: bool,
        /// Denies all user transactions (kill switch).
        pub user_transaction_disabled: bool,
        /// Denies transactions that contain receiving objects.
        pub receiving_objects_disabled: bool,
        /// Denies transactions signed with a Move authenticator.
        pub move_authenticator_disabled: bool,
        /// Deny list sizes after applying the delta.
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub denied_addresses_len: u64,
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub denied_objects_len: u64,
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub denied_packages_len: u64,
    }
}

/// Types from `0x2::random`.
pub mod random {
    use super::{object::UID, versioned::Versioned};

    /// Rust version of the Move `iota::random::Random` type.
    ///
    /// Singleton shared object storing the global randomness state. The actual state lives in a
    /// versioned inner field.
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
    pub struct Random {
        pub id: UID,
        pub inner: Versioned,
    }

    impl Random {
        def_id_amount_getters!(id: UID);
    }

    impl_try_from_object!(Random);

    /// Rust version of the Move `iota::random::RandomInner` type.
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
    pub struct RandomInner {
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub version: u64,
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub epoch: u64,
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub randomness_round: u64,
        pub random_bytes: Vec<u8>,
    }

    /// Rust version of the Move `iota::random::RandomGenerator` type.
    ///
    /// Unique randomness generator derived from the global randomness.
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
    pub struct RandomGenerator {
        pub seed: Vec<u8>,
        pub counter: u16,
        pub buffer: Vec<u8>,
    }
}

/// Types from `0x2::config`.
pub mod config {
    use core::marker::PhantomData;

    use super::object::UID;

    /// Rust version of the Move `iota::config::Config<WriteCap>` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Config<WriteCap> {
        pub id: UID,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<WriteCap>,
    }

    impl<WriteCap> Config<WriteCap> {
        pub const fn new(id: UID) -> Self {
            Self {
                id,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(id: UID);
    }

    impl_try_from_object_generic!(Config<phantom WriteCap>);

    /// Rust version of the Move `iota::config::Setting<Value>` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Setting<Value> {
        pub data: Option<SettingData<Value>>,
    }

    impl<Value> Setting<Value> {
        pub const fn new(data: Option<SettingData<Value>>) -> Self {
            Self { data }
        }

        /// The value [`SettingData::read_value`] reads, or `None` without `data`.
        pub fn read_value(&self, current_epoch: Option<iota_types::EpochId>) -> Option<&Value> {
            self.data.as_ref()?.read_value(current_epoch)
        }
    }

    /// Rust version of the Move `iota::config::SettingData<Value>` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct SettingData<Value> {
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub newer_value_epoch: u64,
        pub newer_value: Option<Value>,
        pub older_value_opt: Option<Value>,
    }

    impl<Value> SettingData<Value> {
        /// `newer_value` once `current_epoch` is past `newer_value_epoch`, otherwise
        /// `older_value_opt`. Without `current_epoch`, always `newer_value`.
        pub fn read_value(&self, current_epoch: Option<iota_types::EpochId>) -> Option<&Value> {
            let use_newer_value = match current_epoch {
                Some(current_epoch) => current_epoch > self.newer_value_epoch,
                None => true,
            };
            if use_newer_value {
                self.newer_value.as_ref()
            } else {
                self.older_value_opt.as_ref()
            }
        }
    }

    #[cfg(test)]
    mod tests {
        #[cfg(target_arch = "wasm32")]
        use wasm_bindgen_test::wasm_bindgen_test as test;

        use super::*;

        fn setting() -> Setting<u8> {
            Setting::new(Some(SettingData {
                newer_value_epoch: 5,
                newer_value: Some(2),
                older_value_opt: Some(1),
            }))
        }

        #[test]
        fn newer_value_after_its_epoch() {
            assert_eq!(setting().read_value(Some(6)), Some(&2));
        }

        #[test]
        fn older_value_up_to_the_newer_epoch() {
            assert_eq!(setting().read_value(Some(5)), Some(&1));
        }

        #[test]
        fn newer_value_without_an_epoch() {
            assert_eq!(setting().read_value(None), Some(&2));
        }

        #[test]
        fn nothing_without_data() {
            assert_eq!(Setting::<u8>::new(None).read_value(None), None);
        }
    }
}

/// Types from `0x2::ptb_command`.
pub mod ptb_command {
    use super::object::ID;
    use crate::move_stdlib::{ascii, type_name::TypeName};

    /// Rust version of the Move `iota::ptb_command::Argument` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub enum Argument {
        GasCoin,
        Input(u16),
        Result(u16),
        NestedResult(u16, u16),
    }

    /// Rust version of the Move `iota::ptb_command::ProgrammableMoveCall` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct ProgrammableMoveCall {
        pub package: ID,
        pub module_name: ascii::String,
        pub function: ascii::String,
        pub type_arguments: Vec<TypeName>,
        pub arguments: Vec<Argument>,
    }

    impl ProgrammableMoveCall {
        def_id_amount_getters!(package: ID);
    }

    /// Rust version of the Move `iota::ptb_command::TransferObjectsData` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct TransferObjectsData {
        pub objects: Vec<Argument>,
        pub recipient: Argument,
    }

    /// Rust version of the Move `iota::ptb_command::SplitCoinsData` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct SplitCoinsData {
        pub coin: Argument,
        pub amounts: Vec<Argument>,
    }

    /// Rust version of the Move `iota::ptb_command::MergeCoinsData` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct MergeCoinsData {
        pub target_coin: Argument,
        pub source_coins: Vec<Argument>,
    }

    /// Rust version of the Move `iota::ptb_command::PublishData` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct PublishData {
        pub modules: Vec<Vec<u8>>,
        pub dependencies: Vec<ID>,
    }

    /// Rust version of the Move `iota::ptb_command::MakeMoveVecData` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct MakeMoveVecData {
        pub type_arg: Option<TypeName>,
        pub elements: Vec<Argument>,
    }

    /// Rust version of the Move `iota::ptb_command::UpgradeData` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct UpgradeData {
        pub modules: Vec<Vec<u8>>,
        pub dependencies: Vec<ID>,
        pub package: ID,
        pub upgrade_ticket: Argument,
    }

    impl UpgradeData {
        def_id_amount_getters!(package: ID);
    }

    /// Rust version of the Move `iota::ptb_command::Command` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub enum Command {
        MoveCall(ProgrammableMoveCall),
        TransferObjects(TransferObjectsData),
        SplitCoins(SplitCoinsData),
        MergeCoins(MergeCoinsData),
        Publish(PublishData),
        MakeMoveVec(MakeMoveVecData),
        Upgrade(UpgradeData),
    }
}

/// Types from `0x2::ptb_call_arg`.
pub mod ptb_call_arg {
    use super::object::ID;

    /// Rust version of the Move `iota::ptb_call_arg::ObjectRef` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct ObjectRef {
        pub object_id: ID,
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub sequence_number: u64,
        pub object_digest: Vec<u8>,
    }

    impl ObjectRef {
        def_id_amount_getters!(object_id: ID);
    }

    /// Rust version of the Move `iota::ptb_call_arg::ObjectArg` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub enum ObjectArg {
        ImmOrOwnedObject(ObjectRef),
        SharedObject {
            id: ID,
            #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
            initial_shared_version: u64,
            mutable: bool,
        },
        ReceivingObject(ObjectRef),
    }

    /// Rust version of the Move `iota::ptb_call_arg::CallArg` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub enum CallArg {
        PureData(Vec<u8>),
        ObjectData(ObjectArg),
    }
}

/// Types from `0x2::ptb`.
pub mod ptb {
    use super::{ptb_call_arg::CallArg, ptb_command::Command};

    /// Rust version of the Move `iota::ptb::ProgrammableTransaction` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct ProgrammableTransaction {
        pub inputs: Vec<CallArg>,
        pub commands: Vec<Command>,
    }
}

/// Types from `0x2::auth_context`.
pub mod auth_context {
    use super::{object::ID, ptb_call_arg::CallArg, ptb_command::Command};
    use crate::move_stdlib::ascii;

    /// Rust version of the Move `iota::auth_context::AuthContext` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct AuthContext {
        /// Digest of the `MoveAuthenticator`.
        pub auth_digest: Vec<u8>,
        /// Transaction input objects or primitive values.
        pub tx_inputs: Vec<CallArg>,
        /// Transaction commands to be executed sequentially.
        pub tx_commands: Vec<Command>,
    }

    /// Rust version of the Move `iota::auth_context::AuthenticatorFunctionInfoV1` type.
    ///
    /// Identifies the `authenticate` function used by a `MoveAuthenticator` signature, without
    /// binding to a specific account type.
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
    pub struct AuthenticatorFunctionInfoV1 {
        pub package: ID,
        pub module_name: ascii::String,
        pub function_name: ascii::String,
    }

    impl AuthenticatorFunctionInfoV1 {
        def_id_amount_getters!(package: ID);
    }
}

/// Types from `0x2::kiosk`.
pub mod kiosk {
    use core::marker::PhantomData;

    use iota_types::Address;

    use super::{
        balance::Balance,
        iota::IOTA,
        object::{ID, UID},
    };

    /// Rust version of the Move `iota::kiosk::Kiosk` type.
    ///
    /// An object which allows selling collectibles within the kiosk ecosystem.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Kiosk {
        pub id: UID,
        /// Balance of the Kiosk — all profits from sales go here.
        pub profits: Balance<IOTA>,
        /// Always points to the `sender` of the transaction; can be changed by calling `set_owner`
        /// with the owner cap.
        pub owner: Address,
        /// Number of items stored in the Kiosk.
        pub item_count: u32,
    }

    impl Kiosk {
        def_id_amount_getters!(id: UID, profits: Balance<IOTA>);
    }

    #[cfg(feature = "serde")]
    impl Kiosk {
        /// Decode a [`Kiosk`] from BCS bytes without verifying the on-chain type tag.
        pub fn from_bcs(bytes: &[u8]) -> Result<Self, iota_types::BcsError> {
            bcs::from_bytes(bytes).map_err(iota_types::BcsError::new)
        }
    }

    impl_try_from_object!(Kiosk);

    /// Rust version of the Move `iota::kiosk::KioskOwnerCap` type.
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
    pub struct KioskOwnerCap {
        pub id: UID,
        pub r#for: ID,
    }

    impl KioskOwnerCap {
        def_id_amount_getters!(id: UID, r#for: ID);
    }

    #[cfg(feature = "serde")]
    impl KioskOwnerCap {
        /// Decode a [`KioskOwnerCap`] from BCS bytes without verifying the on-chain type tag.
        pub fn from_bcs(bytes: &[u8]) -> Result<Self, iota_types::BcsError> {
            bcs::from_bytes(bytes).map_err(iota_types::BcsError::new)
        }
    }

    impl_try_from_object!(KioskOwnerCap);

    /// Rust version of the Move `iota::kiosk::PurchaseCap<T>` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct PurchaseCap<T> {
        pub id: UID,
        pub kiosk_id: ID,
        pub item_id: ID,
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub min_price: u64,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> PurchaseCap<T> {
        pub const fn new(id: UID, kiosk_id: ID, item_id: ID, min_price: u64) -> Self {
            Self {
                id,
                kiosk_id,
                item_id,
                min_price,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(id: UID, kiosk_id: ID, item_id: ID);
    }

    impl_try_from_object_generic!(PurchaseCap<phantom T>);

    /// Rust version of the Move `iota::kiosk::Borrow` type.
    ///
    /// Hot potato ensuring an item was returned after being taken with `borrow_val`. Schema named
    /// `kiosk-borrow` to disambiguate from [`super::borrow::Borrow`].
    ///
    /// # BCS
    ///
    /// The BCS serialized form of this type is specified in
    /// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-move-types/bcs-schema.abnf).
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        feature = "bcs-schema",
        derive(iota_bcs_schema::BcsSchema),
        bcs_schema(name = "kiosk-borrow")
    )]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct Borrow {
        pub kiosk_id: ID,
        pub item_id: ID,
    }

    impl Borrow {
        def_id_amount_getters!(kiosk_id: ID, item_id: ID);
    }

    /// Rust version of the Move `iota::kiosk::Item` type.
    ///
    /// Dynamic-field key for an item placed into the kiosk.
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
    pub struct Item {
        pub id: ID,
    }

    impl Item {
        def_id_amount_getters!(id: ID);
    }

    /// Rust version of the Move `iota::kiosk::Listing` type.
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
    pub struct Listing {
        pub id: ID,
        pub is_exclusive: bool,
    }

    impl Listing {
        def_id_amount_getters!(id: ID);
    }

    /// Rust version of the Move `iota::kiosk::Lock` type.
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
    pub struct Lock {
        pub id: ID,
    }

    impl Lock {
        def_id_amount_getters!(id: ID);
    }

    /// Rust version of the Move `iota::kiosk::ItemListed<T>` event.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct ItemListed<T> {
        pub kiosk: ID,
        pub id: ID,
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub price: u64,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> ItemListed<T> {
        pub const fn new(kiosk: ID, id: ID, price: u64) -> Self {
            Self {
                kiosk,
                id,
                price,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(kiosk: ID, id: ID);
    }

    /// Rust version of the Move `iota::kiosk::ItemPurchased<T>` event.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct ItemPurchased<T> {
        pub kiosk: ID,
        pub id: ID,
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub price: u64,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> ItemPurchased<T> {
        pub const fn new(kiosk: ID, id: ID, price: u64) -> Self {
            Self {
                kiosk,
                id,
                price,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(kiosk: ID, id: ID);
    }

    /// Rust version of the Move `iota::kiosk::ItemDelisted<T>` event.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct ItemDelisted<T> {
        pub kiosk: ID,
        pub id: ID,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> ItemDelisted<T> {
        pub const fn new(kiosk: ID, id: ID) -> Self {
            Self {
                kiosk,
                id,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(kiosk: ID, id: ID);
    }
}

/// Types from `0x2::kiosk_extension`.
pub mod kiosk_extension {
    use core::marker::PhantomData;

    use super::bag::Bag;

    /// Rust version of the Move `iota::kiosk_extension::Extension` type.
    ///
    /// Configuration and storage for a kiosk extension; stored under the [`ExtensionKey`] dynamic
    /// field.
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
    pub struct Extension {
        pub storage: Bag,
        /// Bitmap of permissions. Bit 0 = `place`, bit 1 = `lock` (and `place`).
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub permissions: u128,
        /// Whether the extension can call protected actions.
        pub is_enabled: bool,
    }

    /// Rust version of the Move `iota::kiosk_extension::ExtensionKey<Ext>` type.
    #[derive(Clone, Debug, Default, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct ExtensionKey<Ext> {
        dummy_field: bool,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<Ext>,
    }
}

/// Types from `0x2::transfer_policy`.
pub mod transfer_policy {
    use core::marker::PhantomData;

    use super::{
        balance::Balance,
        iota::IOTA,
        object::{ID, UID},
        vec_set::VecSet,
    };
    use crate::move_stdlib::type_name::TypeName;

    /// Rust version of the Move `iota::transfer_policy::TransferRequest<T>` type.
    ///
    /// A hot potato forcing the buyer to get a transfer permission from the item type's owner on
    /// purchase.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct TransferRequest<T> {
        pub item: ID,
        /// Amount of IOTA paid for the item.
        #[cfg_attr(feature = "serde", serde(with = "iota_types::ReadableDisplay"))]
        pub paid: u64,
        /// ID of the kiosk / safe the object is being sold from.
        pub from: ID,
        /// Collected receipts. Used to verify that all rules were followed.
        pub receipts: VecSet<TypeName>,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> TransferRequest<T> {
        pub const fn new(item: ID, paid: u64, from: ID, receipts: VecSet<TypeName>) -> Self {
            Self {
                item,
                paid,
                from,
                receipts,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(item: ID, from: ID);
    }

    /// Rust version of the Move `iota::transfer_policy::TransferPolicy<T>` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct TransferPolicy<T> {
        pub id: UID,
        /// The Balance of the `TransferPolicy` (collected in IOTA).
        pub balance: Balance<IOTA>,
        /// Set of types of attached rules.
        pub rules: VecSet<TypeName>,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> TransferPolicy<T> {
        pub const fn new(id: UID, balance: Balance<IOTA>, rules: VecSet<TypeName>) -> Self {
            Self {
                id,
                balance,
                rules,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(id: UID, balance: Balance<IOTA>);
    }

    impl_try_from_object_generic!(TransferPolicy<phantom T>);

    /// Rust version of the Move `iota::transfer_policy::TransferPolicyCap<T>` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct TransferPolicyCap<T> {
        pub id: UID,
        pub policy_id: ID,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> TransferPolicyCap<T> {
        pub const fn new(id: UID, policy_id: ID) -> Self {
            Self {
                id,
                policy_id,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(id: UID, policy_id: ID);
    }

    impl_try_from_object_generic!(TransferPolicyCap<phantom T>);

    /// Rust version of the Move `iota::transfer_policy::TransferPolicyCreated<T>` event.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct TransferPolicyCreated<T> {
        pub id: ID,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> TransferPolicyCreated<T> {
        pub const fn new(id: ID) -> Self {
            Self {
                id,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(id: ID);
    }

    /// Rust version of the Move `iota::transfer_policy::TransferPolicyDestroyed<T>` event.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct TransferPolicyDestroyed<T> {
        pub id: ID,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> TransferPolicyDestroyed<T> {
        pub const fn new(id: ID) -> Self {
            Self {
                id,
                _marker: PhantomData,
            }
        }

        def_id_amount_getters!(id: ID);
    }

    /// Rust version of the Move `iota::transfer_policy::RuleKey<T>` type.
    #[derive(Clone, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
    #[cfg_attr(
        all(test, not(target_arch = "wasm32")),
        derive(iota_bcs_schema::MoveShape)
    )]
    pub struct RuleKey<T> {
        dummy_field: bool,
        #[cfg_attr(feature = "serde", serde(skip))]
        _marker: PhantomData<T>,
    }

    impl<T> RuleKey<T> {
        pub const fn new() -> Self {
            Self {
                dummy_field: false,
                _marker: PhantomData,
            }
        }
    }

    impl<T> Default for RuleKey<T> {
        fn default() -> Self {
            Self::new()
        }
    }
}
