// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2025 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{DeserializeSeed, Visitor},
};
use serde_with::{DeserializeAs, SerializeAs};

use super::*;
use crate::Address;

/// BCS container depth at which a nested [`TypeTag`] is rejected when deserialized from a
/// non-human-readable format such as BCS. A `TypeTag`'s depth is the number of `TypeTag` and
/// [`StructTag`] values it is nested inside, the way BCS counts containers: a `vector<...>` level
/// adds one (the `TypeTag` enum) and a struct type parameter adds two (the `TypeTag` enum and the
/// `StructTag` struct), or one for the type parameters of a standalone `StructTag`. So 255 nested
/// `vector`s around a primitive are accepted and 256 are not, and 127 nested struct type parameters
/// are accepted and 128 are not. The innermost `TypeTag` adds its own containers on top, so a
/// struct with no type parameters ends two containers deeper. This leaves headroom below BCS's own
/// limit for the types that wrap a `TypeTag`, so anything that deserializes can be serialized again
/// inside them.
///
/// Only deserialization checks this limit: a deeper `TypeTag` still serializes, but the bytes do
/// not deserialize again.
const MAX_BCS_TYPE_TAG_DEPTH: usize = 256;

/// Deserializes a [`TypeTag`] that sits below `depth` BCS containers of the outermost type tag.
struct TypeTagSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for TypeTagSeed {
    type Value = TypeTag;

    fn deserialize<D>(self, deserializer: D) -> Result<TypeTag, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth >= MAX_BCS_TYPE_TAG_DEPTH {
            return Err(serde::de::Error::custom(format!(
                "type tag is nested {MAX_BCS_TYPE_TAG_DEPTH} or more containers deep"
            )));
        }
        let variants = &[
            "bool", "u8", "u64", "u128", "address", "signer", "vector", "struct", "u16", "u32",
            "u256",
        ];
        deserializer.deserialize_enum("TypeTag", variants, self)
    }
}

/// Deserializes the `T` of a compactly encoded `0x2::coin::Coin<T>`, counting it as a type
/// parameter of the `Coin` struct, as it would be in the full [`StructTag`] encoding.
pub(crate) fn deserialize_coin_type<'de, D>(deserializer: D) -> Result<TypeTag, D::Error>
where
    D: Deserializer<'de>,
{
    if deserializer.is_human_readable() {
        TypeTag::deserialize(deserializer)
    } else {
        TypeTagSeed { depth: 1 }.deserialize(deserializer)
    }
}

/// Deserializes a [`StructTag`] whose type parameters sit below `type_param_depth` BCS containers
/// of the outermost type tag.
struct StructTagSeed {
    type_param_depth: usize,
}

impl<'de> DeserializeSeed<'de> for StructTagSeed {
    type Value = StructTag;

    fn deserialize<D>(self, deserializer: D) -> Result<StructTag, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_struct(
            "StructTag",
            &["address", "module", "name", "type_params"],
            self,
        )
    }
}

/// Deserializes a list of [`TypeTag`]s that all sit below `depth` BCS containers of the outermost
/// type tag.
struct TypeTagVecSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for TypeTagVecSeed {
    type Value = Vec<TypeTag>;

    fn deserialize<D>(self, deserializer: D) -> Result<Vec<TypeTag>, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_seq(self)
    }
}

impl Serialize for Identifier {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serde_with::DisplayFromStr::serialize_as(self, serializer)
    }
}

impl<'de> Deserialize<'de> for Identifier {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        serde_with::DisplayFromStr::deserialize_as(deserializer)
    }
}

/// BCS wire-format variant indices for [`TypeTag`].
///
/// The variant order here matches the on-chain BCS encoding, which differs from the Rust
/// [`TypeTag`] enum declaration order. This type is also used to generate the ABNF schema via
/// [`BcsSchema`](iota_bcs_schema::BcsSchema).
#[repr(u32)]
#[cfg_attr(
    feature = "bcs-schema",
    derive(iota_bcs_schema::BcsSchema),
    bcs_schema(
        name = "type-tag",
        note = "A type-tag nested inside 256 or more type-tag and struct-tag values is rejected.\nThe type-tag of the Coin variant of compressed-struct-tag counts as nested inside one struct-tag."
    )
)]
enum SerializedTypeTagVariant {
    Bool = 0,
    U8 = 1,
    U64 = 2,
    U128 = 3,
    Address = 4,
    Signer = 5,
    #[cfg_attr(feature = "bcs-schema", bcs_schema(as_type = "type-tag"))]
    Vector = 6,
    #[cfg_attr(feature = "bcs-schema", bcs_schema(as_type = "struct-tag"))]
    Struct = 7,
    U16 = 8,
    U32 = 9,
    U256 = 10,
}

impl SerializedTypeTagVariant {
    fn new(variant: u32) -> Result<Self, u32> {
        Ok(match variant {
            0 => Self::Bool,
            1 => Self::U8,
            2 => Self::U64,
            3 => Self::U128,
            4 => Self::Address,
            5 => Self::Signer,
            6 => Self::Vector,
            7 => Self::Struct,
            8 => Self::U16,
            9 => Self::U32,
            10 => Self::U256,
            unknown => return Err(unknown),
        })
    }
}

impl Serialize for TypeTag {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serde_with::DisplayFromStr::serialize_as(self, serializer)
        } else {
            match self {
                TypeTag::U8 => serializer.serialize_unit_variant(
                    "TypeTag",
                    SerializedTypeTagVariant::U8 as u32,
                    "u8",
                ),
                TypeTag::U16 => serializer.serialize_unit_variant(
                    "TypeTag",
                    SerializedTypeTagVariant::U16 as u32,
                    "u16",
                ),
                TypeTag::U32 => serializer.serialize_unit_variant(
                    "TypeTag",
                    SerializedTypeTagVariant::U32 as u32,
                    "u32",
                ),
                TypeTag::U64 => serializer.serialize_unit_variant(
                    "TypeTag",
                    SerializedTypeTagVariant::U64 as u32,
                    "u64",
                ),
                TypeTag::U128 => serializer.serialize_unit_variant(
                    "TypeTag",
                    SerializedTypeTagVariant::U128 as u32,
                    "u128",
                ),
                TypeTag::U256 => serializer.serialize_unit_variant(
                    "TypeTag",
                    SerializedTypeTagVariant::U256 as u32,
                    "u256",
                ),
                TypeTag::Bool => serializer.serialize_unit_variant(
                    "TypeTag",
                    SerializedTypeTagVariant::Bool as u32,
                    "bool",
                ),
                TypeTag::Address => serializer.serialize_unit_variant(
                    "TypeTag",
                    SerializedTypeTagVariant::Address as u32,
                    "address",
                ),
                TypeTag::Signer => serializer.serialize_unit_variant(
                    "TypeTag",
                    SerializedTypeTagVariant::Signer as u32,
                    "signer",
                ),
                TypeTag::Vector(v) => serializer.serialize_newtype_variant(
                    "TypeTag",
                    SerializedTypeTagVariant::Vector as u32,
                    "vector",
                    v,
                ),
                TypeTag::Struct(s) => serializer.serialize_newtype_variant(
                    "TypeTag",
                    SerializedTypeTagVariant::Struct as u32,
                    "struct",
                    s,
                ),
            }
        }
    }
}

impl<'de> Deserialize<'de> for TypeTag {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            serde_with::DisplayFromStr::deserialize_as(deserializer)
        } else {
            TypeTagSeed { depth: 0 }.deserialize(deserializer)
        }
    }
}

impl<'de> Visitor<'de> for TypeTagSeed {
    type Value = TypeTag;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("TypeTag")
    }

    fn visit_enum<A>(self, data: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::EnumAccess<'de>,
    {
        use serde::de::VariantAccess;

        let (variant, deserializer) = data.variant::<u32>()?;
        match SerializedTypeTagVariant::new(variant)
            .map_err(|e| serde::de::Error::custom(format!("unknown variant {e}")))?
        {
            SerializedTypeTagVariant::Bool => deserializer.unit_variant().map(|_| TypeTag::Bool),
            SerializedTypeTagVariant::U8 => deserializer.unit_variant().map(|_| TypeTag::U8),
            SerializedTypeTagVariant::U64 => deserializer.unit_variant().map(|_| TypeTag::U64),
            SerializedTypeTagVariant::U128 => deserializer.unit_variant().map(|_| TypeTag::U128),
            SerializedTypeTagVariant::Address => {
                deserializer.unit_variant().map(|_| TypeTag::Address)
            }
            SerializedTypeTagVariant::Signer => {
                deserializer.unit_variant().map(|_| TypeTag::Signer)
            }
            SerializedTypeTagVariant::Vector => deserializer
                .newtype_variant_seed(TypeTagSeed {
                    depth: self.depth + 1,
                })
                .map(|t| TypeTag::Vector(Box::new(t))),
            SerializedTypeTagVariant::Struct => deserializer
                .newtype_variant_seed(StructTagSeed {
                    type_param_depth: self.depth + 2,
                })
                .map(|s| TypeTag::Struct(Box::new(s))),
            SerializedTypeTagVariant::U16 => deserializer.unit_variant().map(|_| TypeTag::U16),
            SerializedTypeTagVariant::U32 => deserializer.unit_variant().map(|_| TypeTag::U32),
            SerializedTypeTagVariant::U256 => deserializer.unit_variant().map(|_| TypeTag::U256),
        }
    }
}

impl<'de> Visitor<'de> for StructTagSeed {
    type Value = StructTag;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("StructTag")
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        let address = seq
            .next_element()?
            .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
        let module = seq
            .next_element()?
            .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
        let name = seq
            .next_element()?
            .ok_or_else(|| serde::de::Error::invalid_length(2, &self))?;
        let type_params = seq
            .next_element_seed(TypeTagVecSeed {
                depth: self.type_param_depth,
            })?
            .ok_or_else(|| serde::de::Error::invalid_length(3, &self))?;
        Ok(StructTag {
            address,
            module,
            name,
            type_params,
        })
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        #[derive(serde::Deserialize)]
        #[serde(field_identifier, rename_all = "snake_case")]
        enum Field {
            Address,
            Module,
            Name,
            TypeParams,
            #[serde(other)]
            Unknown,
        }

        let mut address = None;
        let mut module = None;
        let mut name = None;
        let mut type_params = None;
        while let Some(field) = map.next_key()? {
            match field {
                Field::Address if address.is_none() => address = Some(map.next_value()?),
                Field::Module if module.is_none() => module = Some(map.next_value()?),
                Field::Name if name.is_none() => name = Some(map.next_value()?),
                Field::TypeParams if type_params.is_none() => {
                    type_params = Some(map.next_value_seed(TypeTagVecSeed {
                        depth: self.type_param_depth,
                    })?)
                }
                Field::Address => return Err(serde::de::Error::duplicate_field("address")),
                Field::Module => return Err(serde::de::Error::duplicate_field("module")),
                Field::Name => return Err(serde::de::Error::duplicate_field("name")),
                Field::TypeParams => {
                    return Err(serde::de::Error::duplicate_field("type_params"));
                }
                Field::Unknown => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        Ok(StructTag {
            address: address.ok_or_else(|| serde::de::Error::missing_field("address"))?,
            module: module.ok_or_else(|| serde::de::Error::missing_field("module"))?,
            name: name.ok_or_else(|| serde::de::Error::missing_field("name"))?,
            type_params: type_params
                .ok_or_else(|| serde::de::Error::missing_field("type_params"))?,
        })
    }
}

impl<'de> Visitor<'de> for TypeTagVecSeed {
    type Value = Vec<TypeTag>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a sequence of TypeTags")
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        let mut type_tags = Vec::new();
        while let Some(type_tag) = seq.next_element_seed(TypeTagSeed { depth: self.depth })? {
            type_tags.push(type_tag);
        }
        Ok(type_tags)
    }
}

#[derive(serde::Serialize)]
#[serde(rename = "StructTag")]
struct BinaryStructTagRef<'a> {
    address: &'a Address,
    module: &'a Identifier,
    name: &'a Identifier,
    type_params: &'a [TypeTag],
}

impl Serialize for StructTag {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serde_with::DisplayFromStr::serialize_as(self, serializer)
        } else {
            BinaryStructTagRef {
                address: &self.address,
                module: &self.module,
                name: &self.name,
                type_params: &self.type_params,
            }
            .serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for StructTag {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            serde_with::DisplayFromStr::deserialize_as(deserializer)
        } else {
            // A standalone `StructTag` is the outermost type, so its type parameters sit below its
            // own struct container only.
            StructTagSeed {
                type_param_depth: 1,
            }
            .deserialize(deserializer)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    #[test]
    fn type_tag_fixture() {
        let expected = TypeTag::Struct(Box::new(StructTag {
            address: Address::from_str("0x1").unwrap(),
            module: Identifier::from_static("Foo"),
            name: Identifier::from_static("Bar"),
            type_params: vec![
                TypeTag::Bool,
                TypeTag::U8,
                TypeTag::U64,
                TypeTag::U128,
                TypeTag::Address,
                TypeTag::Signer,
                TypeTag::U16,
                TypeTag::U32,
                TypeTag::U256,
                TypeTag::Vector(Box::new(TypeTag::Address)),
            ],
        }));

        let display = "0x1::Foo::Bar<bool,u8,u64,u128,address,signer,u16,u32,u256,vector<address>>";
        let bcs_fixture: &[u8] = &[
            7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 1, 3, 70, 111, 111, 3, 66, 97, 114, 10, 0, 1, 2, 3, 4, 5, 8, 9, 10, 6, 4,
        ];

        let type_from_string = TypeTag::from_str(display).unwrap();
        assert_eq!(type_from_string, expected);
        let type_from_bcs: TypeTag = bcs::from_bytes(bcs_fixture).unwrap();
        assert_eq!(type_from_bcs, expected);

        assert_eq!(type_from_string, type_from_bcs);
        assert_eq!(bcs_fixture, bcs::to_bytes(&type_from_bcs).unwrap());
        assert_eq!(bcs_fixture, bcs::to_bytes(&type_from_string).unwrap());
        assert_eq!(display, type_from_string.to_string().replace(' ', ""));
    }

    #[test]
    fn identifier_rejects_self_on_deserialize() {
        assert!(serde_json::from_str::<Identifier>("\"<SELF>\"").is_err());

        let bytes = bcs::to_bytes("<SELF>").unwrap();
        assert!(bcs::from_bytes::<Identifier>(&bytes).is_err());

        let tag = StructTag {
            address: Address::from_str("0x2").unwrap(),
            module: Identifier::from_static("iota"),
            name: Identifier::new_unchecked("<SELF>"),
            type_params: vec![],
        };
        let bytes = bcs::to_bytes(&tag).unwrap();
        assert!(bcs::from_bytes::<StructTag>(&bytes).is_err());
    }

    /// `vectors` nested vectors around a `u8`.
    fn nested_vectors(vectors: usize) -> TypeTag {
        let mut type_tag = TypeTag::U8;
        for _ in 0..vectors {
            type_tag = TypeTag::Vector(Box::new(type_tag));
        }
        type_tag
    }

    #[test]
    fn bcs_type_tag_depth_limit() {
        let deepest = nested_vectors(MAX_BCS_TYPE_TAG_DEPTH - 1);
        let bytes = bcs::to_bytes(&deepest).unwrap();
        assert_eq!(bcs::from_bytes::<TypeTag>(&bytes).unwrap(), deepest);

        let too_deep = bcs::to_bytes(&nested_vectors(MAX_BCS_TYPE_TAG_DEPTH)).unwrap();
        let err = bcs::from_bytes::<TypeTag>(&too_deep).unwrap_err();
        assert!(err.to_string().contains("containers deep"), "{err}");

        // A standalone `StructTag` is one container, so its type parameters sit one level down.
        let deepest = struct_tag(nested_vectors(MAX_BCS_TYPE_TAG_DEPTH - 2));
        let bytes = bcs::to_bytes(&deepest).unwrap();
        assert_eq!(bcs::from_bytes::<StructTag>(&bytes).unwrap(), deepest);

        let too_deep = struct_tag(nested_vectors(MAX_BCS_TYPE_TAG_DEPTH - 1));
        let err = bcs::from_bytes::<StructTag>(&bcs::to_bytes(&too_deep).unwrap()).unwrap_err();
        assert!(err.to_string().contains("containers deep"), "{err}");

        // A struct inside a `TypeTag` is two containers: the enum and the struct.
        let deepest = TypeTag::Struct(Box::new(struct_tag(nested_vectors(
            MAX_BCS_TYPE_TAG_DEPTH - 3,
        ))));
        let bytes = bcs::to_bytes(&deepest).unwrap();
        assert_eq!(bcs::from_bytes::<TypeTag>(&bytes).unwrap(), deepest);

        let too_deep = TypeTag::Struct(Box::new(struct_tag(nested_vectors(
            MAX_BCS_TYPE_TAG_DEPTH - 2,
        ))));
        let err = bcs::from_bytes::<TypeTag>(&bcs::to_bytes(&too_deep).unwrap()).unwrap_err();
        assert!(err.to_string().contains("containers deep"), "{err}");

        // So nested structs reach the limit after half as many levels as nested vectors.
        let deepest = nested_structs(MAX_BCS_TYPE_TAG_DEPTH / 2 - 1);
        let bytes = bcs::to_bytes(&deepest).unwrap();
        assert_eq!(bcs::from_bytes::<TypeTag>(&bytes).unwrap(), deepest);

        let too_deep = bcs::to_bytes(&nested_structs(MAX_BCS_TYPE_TAG_DEPTH / 2)).unwrap();
        let err = bcs::from_bytes::<TypeTag>(&too_deep).unwrap_err();
        assert!(err.to_string().contains("containers deep"), "{err}");
    }

    // Formats such as CBOR encode a struct as a map of its field names.
    #[test]
    fn struct_tag_from_map_encoding() {
        let tag = StructTag::from_str("0x2::iota::IOTA").unwrap();
        let mut bytes = Vec::new();
        ciborium::into_writer(&tag, &mut bytes).unwrap();
        assert_eq!(
            ciborium::from_reader::<StructTag, _>(&bytes[..]).unwrap(),
            tag
        );
    }

    fn struct_tag(type_param: TypeTag) -> StructTag {
        StructTag {
            address: Address::from_str("0x1").unwrap(),
            module: Identifier::from_static("M"),
            name: Identifier::from_static("S"),
            type_params: vec![TypeTag::Bool, type_param],
        }
    }

    /// `levels` structs, each taking the next as a type parameter, around a `u8`.
    fn nested_structs(levels: usize) -> TypeTag {
        let mut type_tag = TypeTag::U8;
        for _ in 0..levels {
            type_tag = TypeTag::Struct(Box::new(struct_tag(type_tag)));
        }
        type_tag
    }
}
