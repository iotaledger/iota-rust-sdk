// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2025 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]
#![cfg_attr(doc_cfg, feature(doc_cfg))]

mod tree_display;
pub(crate) use tree_display::{TreeDisplay, TreeWriter, impl_tree_display};

#[cfg(feature = "hash")]
pub mod hash;

mod address;
#[cfg(feature = "serde")]
mod bcs_error;
mod checkpoint;
pub mod crypto;
mod digest;
pub mod effects;
mod events;
mod execution_status;
pub mod framework;
mod gas;
pub mod iota_names;
#[cfg(feature = "unstable")]
pub mod key_proof;
mod move_core;
mod move_package;
mod object;
mod object_id;
mod transaction;
mod u256;
mod validator;
pub mod version;

pub use address::{Address, AddressParseError};
#[cfg(feature = "serde")]
pub use bcs_error::BcsError;
pub use checkpoint::{
    CheckpointCommitment, CheckpointContents, CheckpointContentsV1, CheckpointData,
    CheckpointSequenceNumber, CheckpointSummary, CheckpointTimestamp, CheckpointTransaction,
    CheckpointTransactionInfo, EndOfEpochData, EpochId, ProtocolVersion, SignedCheckpointSummary,
    StakeUnit,
};
#[cfg(feature = "serde")]
pub use crypto::SignatureFromBytesError;
pub use crypto::{
    Base64ParseError, Bls12381PublicKey, Bls12381Signature, Ed25519PublicKey, Ed25519Signature,
    HashingIntentScope, INTENT_PREFIX_LENGTH, Intent, IntentAppId, IntentError, IntentMessage,
    IntentScope, IntentVersion, MoveAuthenticator, MoveAuthenticatorV1,
    MultisigAggregatedSignature, MultisigCommittee, MultisigError, MultisigMember,
    MultisigMemberSignature, PasskeyAuthenticator, PasskeyPublicKey, PersonalMessage, PublicKey,
    PublicKeyError, PublicKeyExt, Secp256k1PublicKey, Secp256k1Signature, Secp256r1PublicKey,
    Secp256r1Signature, SignatureScheme, SignatureSchemeError, SimpleSignature, UserSignature,
};
pub use digest::{
    CertificateDigest, CheckpointContentsDigest, CheckpointDigest, ConsensusCommitDigest, Digest,
    DigestParseError, EffectsAuxDataDigest, MisbehaviorReportDigest, MoveAuthenticatorDigest,
    ObjectDigest, SenderSignedDataDigest, SigningDigest, TransactionDigest,
    TransactionEffectsDigest, TransactionEventsDigest,
};
pub use effects::{
    BalanceChange, ChangedObject, DeriveChangesError, IdOperation, InputSharedObject, ObjectChange,
    ObjectIn, ObjectOut, ObjectRemoveKind, TransactionEffects, TransactionEffectsV1,
    UnchangedSharedKind, UnchangedSharedObject, WriteKind,
};
pub use events::{Event, TransactionEvents};
pub use execution_status::{
    CommandArgumentError, ExecutionError, ExecutionStatus, MoveLocation, PackageUpgradeError,
    TypeArgumentError,
};
pub use framework::{Coin, CoinFromObjectError};
pub use gas::GasCostSummary;
pub use iota_names::error::IotaNamesError;
pub use move_core::{
    Identifier, MAX_IDENTIFIER_LENGTH, MAX_TYPE_TAG_NESTING, StructTag, TypeParseError, TypeTag,
};
pub use move_package::{
    MovePackage, MovePackageData, TypeOrigin, UpgradeInfo, UpgradePolicy, UpgradePolicyError,
};
pub use object::{
    GenesisObject, MoveObjectType, MoveStruct, MoveStructContentsError, Object, ObjectData,
    ObjectReference, ObjectType, ObjectVersion, OwnedObjectReference, Owner,
};
pub use object_id::ObjectId;
#[cfg(feature = "rand")]
#[cfg_attr(doc_cfg, doc(cfg(feature = "rand")))]
pub use rand_core;
#[cfg(feature = "serde")]
pub(crate) use transaction::SignedTransactionWithIntentMessage;
#[cfg(feature = "unstable")]
pub use transaction::{
    AccountClaimKind, ClaimAccountTransaction, DenyRuleSetKind, DenyRuleSetV2, LatestDenyRuleSet,
    SmartAccountClaim, TransactionDenyRulesUpdateV2, TransactionDenyRulesUpdateV2Kind,
    deny_switches,
};
pub use transaction::{
    Argument, CanceledTransaction, ChangeEpoch, ChangeEpochV2, ChangeEpochV3, ChangeEpochV4,
    Command, ConsensusCommitPrologueV1, ConsensusDeterminedVersionAssignments, DenyRuleSet,
    EndOfEpochTransactionKind, GasPayment, GenesisTransaction, Input, MakeMoveVector, MergeCoins,
    MoveCall, ProgrammableTransaction, Publish, RandomnessRound, RandomnessStateUpdate,
    SenderSignedTransaction, SharedObjectReference, SignedTransaction, SplitCoins, SystemPackage,
    Transaction, TransactionDenyRulesUpdate, TransactionExpiration, TransactionKind, TransactionV1,
    TransferObjects, Upgrade, VersionAssignment,
};
pub use u256::{U256, U256ParseError};
#[cfg(feature = "serde")]
pub use validator::SignerBitmapError;
pub use validator::{
    ValidatorAggregatedSignature, ValidatorCommittee, ValidatorCommitteeError,
    ValidatorCommitteeMember, ValidatorSignature,
};
pub use version::{Version, VersionError};

#[cfg(all(test, feature = "serde", feature = "proptest"))]
mod serialization_proptests;

#[cfg(feature = "serde")]
#[doc(hidden)]
pub use _serde::{OptionReadableDisplay, ReadableDisplay, VecReadableDisplay};
#[cfg(feature = "serde")]
pub use bcs_base64::FromBase64Error;

#[cfg(feature = "serde")]
mod bcs_base64 {
    use base64ct::Encoding;

    /// Error returned when decoding a type from a base64-encoded string of its BCS bytes.
    #[derive(Debug, thiserror::Error)]
    #[non_exhaustive]
    pub enum FromBase64Error {
        /// The input is not valid base64.
        #[error("invalid base64")]
        Base64,
        /// The decoded bytes are not a valid BCS encoding of the target type.
        #[error("invalid BCS: {0}")]
        Bcs(String),
    }

    macro_rules! impl_bcs_base64 {
        ($($type:ident),* $(,)?) => {
            $(
            impl crate::$type {
                paste::paste! {
                    #[doc = "Serialize this `" $type "` as a `Vec<u8>` of BCS bytes."]
                    pub fn to_bcs(&self) -> Vec<u8> {
                        bcs::to_bytes(self).expect("bcs serialization failed")
                    }

                    #[doc = "Serialize this `" $type "` as a base64-encoded string of its BCS bytes."]
                    pub fn to_base64(&self) -> String {
                        base64ct::Base64::encode_string(&self.to_bcs())
                    }

                    #[doc = "Deserialize a `" $type "` from BCS bytes."]
                    pub fn from_bcs(bytes: &[u8]) -> Result<Self, crate::BcsError> {
                        bcs::from_bytes::<Self>(bytes).map_err(crate::BcsError::new)
                    }

                    #[doc = "Deserialize a `" $type "` from a base64-encoded string of its BCS bytes."]
                    pub fn from_base64(bytes: &str) -> Result<Self, FromBase64Error> {
                        let decoded = base64ct::Base64::decode_vec(bytes)
                            .map_err(|_| FromBase64Error::Base64)?;
                        Self::from_bcs(&decoded)
                            .map_err(|e| FromBase64Error::Bcs(e.to_string()))
                    }
                }
            }
            )*
        };
    }

    impl_bcs_base64!(
        Object,
        SenderSignedTransaction,
        Transaction,
        TransactionEffects,
        TransactionKind,
        TransactionV1,
    );
}

/// Returns the next array in byte-increasing order.
pub(crate) const fn next_lexicographical_array<const N: usize>(array: &[u8; N]) -> [u8; N] {
    match next_lexicographical_array_opt(array) {
        Some(next) => next,
        None => [0; N],
    }
}

/// Returns the next array in byte-increasing order, or `None` if the result would overflow.
pub(crate) const fn next_lexicographical_array_opt<const N: usize>(
    array: &[u8; N],
) -> Option<[u8; N]> {
    let mut next = *array;
    let mut i = N;

    while i > 0 {
        i -= 1;
        let (new_byte, overflow) = next[i].overflowing_add(1);
        next[i] = new_byte;

        if !overflow {
            return Some(next);
        }
    }

    None
}

macro_rules! def_is {
    ($($variant:ident),* $(,)?) => {
        paste::paste! {$(
        #[doc = "Checks if this is a " $variant:snake " variant."]
        #[inline]
        pub fn [< is_ $variant:snake >](&self) -> bool {
            matches!(self, Self::$variant { .. })
        }
        )*}
    };
}
pub(crate) use def_is;

macro_rules! def_is_as_into_opt {
    (@into $variant:ident ($rename:ident) [Box<$inner:ty>]) => {
        paste::paste! {
        #[doc = "Converts this into a " $rename:snake " if it is a " $variant:snake " variant, or returns `None` otherwise."]
        #[inline]
        pub fn [< into_opt_ $rename >](self) -> Option<$inner> {
            #[allow(irrefutable_let_patterns)]
            if let Self::$variant(inner) = self {
                Some(*inner)
            } else {
                None
            }
        }

        #[doc = "Converts this into a " $rename:snake " if it is a " $variant:snake " variant, or panics otherwise."]
        #[inline]
        pub fn [< into_ $rename >](self) -> $inner {
            self.[< into_opt_ $rename >]().expect(&format!("not a {}", stringify!($rename)))
        }
        }
    };
    (@into $variant:ident ($rename:ident) [$inner:ty]) => {
        paste::paste! {
        #[doc = "Converts this into a " $rename:snake " if it is a " $variant:snake " variant, or returns `None` otherwise."]
        #[inline]
        pub fn [< into_opt_ $rename >](self) -> Option<$inner> {
            #[allow(irrefutable_let_patterns)]
            if let Self::$variant(inner) = self {
                Some(inner)
            } else {
                None
            }
        }

        #[doc = "Converts this into a " $rename:snake " if it is a " $variant:snake " variant, or panics otherwise."]
        #[inline]
        pub fn [< into_ $rename >](self) -> $inner {
            self.[< into_opt_ $rename >]().expect(&format!("not a {}", stringify!($variant)))
        }
        }
    };
    (@impl $variant:ident ($rename:ident) [Box<$inner:ty>]) => {
        paste::paste! {
        #[doc = "Checks if this is a " $rename:snake " variant."]
        #[inline]
        pub fn [< is_ $rename >](&self) -> bool {
            matches!(self, Self::$variant(_))
        }

        #[doc = "Converts this into a " $rename:snake " if it is a " $variant:snake " variant, or panics otherwise."]
        #[inline]
        pub fn [< as_ $rename >](&self) -> &$inner {
            self.[< as_opt_ $rename >]().expect(&format!("not a {}", stringify!($variant)))
        }

        #[doc = "Converts this into a " $rename:snake " if it is a " $variant:snake " variant, or returns `None` otherwise."]
        #[inline]
        pub fn [< as_opt_ $rename >](&self) -> Option<&$inner> {
            #[allow(irrefutable_let_patterns)]
            if let Self::$variant(inner) = self {
                Some(inner)
            } else {
                None
            }
        }
        }

        $crate::def_is_as_into_opt!{@into $variant($rename) [Box<$inner>]}
    };
    (@impl $variant:ident ($rename:ident) [$inner:ty]) => {
        paste::paste! {
        #[doc = "Checks if this is a " $rename:snake " variant."]
        #[inline]
        pub fn [< is_ $rename >](&self) -> bool {
            matches!(self, Self::$variant(_))
        }

        #[doc = "Converts this into a " $rename:snake " if it is a " $variant:snake " variant, or panics otherwise."]
        #[inline]
        pub fn [< as_ $rename >](&self) -> &$inner {
            self.[< as_opt_ $rename >]().expect(&format!("not a {}", stringify!($variant)))
        }

        #[doc = "Converts this into a mut " $rename:snake " if it is a " $variant:snake " variant, or panics otherwise."]
        #[inline]
        pub fn [< as_mut_ $rename >](&mut self) -> &mut $inner {
            self.[< as_opt_mut_ $rename >]().expect(&format!("not a {}", stringify!($variant)))
        }

        #[doc = "Converts this into a " $rename:snake " if it is a " $variant:snake " variant, or returns `None` otherwise."]
        #[inline]
        pub fn [< as_opt_ $rename >](&self) -> Option<&$inner> {
            #[allow(irrefutable_let_patterns)]
            if let Self::$variant(inner) = self {
                Some(inner)
            } else {
                None
            }
        }

        #[doc = "Converts this into a mut " $rename:snake " if it is a " $variant:snake " variant, or returns `None` otherwise."]
        #[inline]
        pub fn [< as_opt_mut_ $rename >](&mut self) -> Option<&mut $inner> {
            #[allow(irrefutable_let_patterns)]
            if let Self::$variant(inner) = self {
                Some(inner)
            } else {
                None
            }
        }
        }

        $crate::def_is_as_into_opt!{@into $variant($rename) [$inner]}
    };
    (@parse $variant:ident ($rename:ident) [$($inner:tt)*]) => {
        $crate::def_is_as_into_opt!{@impl $variant($rename) [$($inner)*]}
    };
    (@parse $variant:ident ($rename:ident)) => {
        $crate::def_is_as_into_opt!{@impl $variant($rename) [$variant]}
    };
    (@parse $variant:ident [$($inner:tt)*]) => {
        paste::paste! { $crate::def_is_as_into_opt!{@impl $variant ([< $variant:snake >]) [$($inner)*]} }
    };
    (@parse $variant:ident) => {
        paste::paste! { $crate::def_is_as_into_opt!{@impl $variant ([< $variant:snake >]) [$variant]} }
    };
    ($($variant:ident $( as $rename:ident)? $(($($inner:tt)*))?),* $(,)?) => {
        $(
        $crate::def_is_as_into_opt!{@parse $variant $(($rename))? $([$($inner)*])?}
        )*
    };
}
pub(crate) use def_is_as_into_opt;

#[cfg(feature = "serde")]
mod _serde {
    use std::borrow::Cow;

    use base64ct::{Base64, Encoding};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use serde_with::{Bytes, DeserializeAs, SerializeAs};

    pub type ReadableDisplay =
        ::serde_with::As<::serde_with::IfIsHumanReadable<::serde_with::DisplayFromStr>>;

    pub type OptionReadableDisplay =
        ::serde_with::As<Option<::serde_with::IfIsHumanReadable<::serde_with::DisplayFromStr>>>;

    pub type VecReadableDisplay =
        ::serde_with::As<Vec<::serde_with::IfIsHumanReadable<::serde_with::DisplayFromStr>>>;

    pub(crate) type ReadableBase64Encoded =
        ::serde_with::As<::serde_with::IfIsHumanReadable<Base64Encoded, ::serde_with::Bytes>>;

    pub(crate) struct Base64Encoded;

    impl<T: AsRef<[u8]>> SerializeAs<T> for Base64Encoded {
        fn serialize_as<S>(source: &T, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            let bytes = source.as_ref();
            let b64 = Base64::encode_string(bytes);
            b64.serialize(serializer)
        }
    }

    impl<'de, T: TryFrom<Vec<u8>>> DeserializeAs<'de, T> for Base64Encoded {
        fn deserialize_as<D>(deserializer: D) -> Result<T, D::Error>
        where
            D: Deserializer<'de>,
        {
            let b64: Cow<'de, str> = Deserialize::deserialize(deserializer)?;
            let bytes = Base64::decode_vec(&b64).map_err(serde::de::Error::custom)?;
            let length = bytes.len();
            T::try_from(bytes).map_err(|_| {
                serde::de::Error::custom(format_args!(
                    "Can't convert a Byte Vector of length {length} to the output type."
                ))
            })
        }
    }

    /// Serializes a bitmap according to the roaring bitmap on-disk standard.
    /// <https://github.com/RoaringBitmap/RoaringFormatSpec>
    pub(crate) struct BinaryRoaringBitmap;

    impl SerializeAs<roaring::RoaringBitmap> for BinaryRoaringBitmap {
        fn serialize_as<S>(
            source: &roaring::RoaringBitmap,
            serializer: S,
        ) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            let mut bytes = vec![];

            source
                .serialize_into(&mut bytes)
                .map_err(serde::ser::Error::custom)?;
            Bytes::serialize_as(&bytes, serializer)
        }
    }

    impl<'de> DeserializeAs<'de, roaring::RoaringBitmap> for BinaryRoaringBitmap {
        fn deserialize_as<D>(deserializer: D) -> Result<roaring::RoaringBitmap, D::Error>
        where
            D: Deserializer<'de>,
        {
            let bytes: Cow<'de, [u8]> = Bytes::deserialize_as(deserializer)?;
            roaring::RoaringBitmap::deserialize_from(&bytes[..]).map_err(serde::de::Error::custom)
        }
    }

    pub(crate) struct Base64RoaringBitmap;

    impl SerializeAs<roaring::RoaringBitmap> for Base64RoaringBitmap {
        fn serialize_as<S>(
            source: &roaring::RoaringBitmap,
            serializer: S,
        ) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            let mut bytes = vec![];

            source
                .serialize_into(&mut bytes)
                .map_err(serde::ser::Error::custom)?;
            let b64 = Base64::encode_string(&bytes);
            b64.serialize(serializer)
        }
    }

    impl<'de> DeserializeAs<'de, roaring::RoaringBitmap> for Base64RoaringBitmap {
        fn deserialize_as<D>(deserializer: D) -> Result<roaring::RoaringBitmap, D::Error>
        where
            D: Deserializer<'de>,
        {
            let b64: Cow<'de, str> = Deserialize::deserialize(deserializer)?;
            let bytes = Base64::decode_vec(&b64).map_err(serde::de::Error::custom)?;
            roaring::RoaringBitmap::deserialize_from(&bytes[..]).map_err(serde::de::Error::custom)
        }
    }

    pub(crate) use super::SignedTransactionWithIntentMessage;
}

#[cfg(test)]
mod test {
    use super::{next_lexicographical_array, next_lexicographical_array_opt};

    #[test]
    fn test_lexical_order() {
        fn array_from_str(s: &str) -> [u8; 32] {
            hex::decode(s).unwrap().try_into().unwrap()
        }
        assert_eq!(
            next_lexicographical_array(&array_from_str(
                "0000000000000000000000000000000000000000000000000000000000000000"
            )),
            array_from_str("0000000000000000000000000000000000000000000000000000000000000001"),
        );
        assert_eq!(
            next_lexicographical_array(&array_from_str(
                "000000000000000000000000000000000000000000000000000000000000ffff"
            )),
            array_from_str("0000000000000000000000000000000000000000000000000000000000010000"),
        );
        assert_eq!(
            next_lexicographical_array(&array_from_str(
                "000000000000000000000000000000000000000000000000000000000001002c"
            )),
            array_from_str("000000000000000000000000000000000000000000000000000000000001002d"),
        );
        assert_eq!(
            next_lexicographical_array(&array_from_str(
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            )),
            array_from_str("0000000000000000000000000000000000000000000000000000000000000000"),
        );
    }

    #[test]
    fn test_lexical_order_opt() {
        fn array_from_str(s: &str) -> [u8; 32] {
            hex::decode(s).unwrap().try_into().unwrap()
        }
        assert_eq!(
            next_lexicographical_array_opt(&array_from_str(
                "0000000000000000000000000000000000000000000000000000000000000000"
            )),
            Some(array_from_str(
                "0000000000000000000000000000000000000000000000000000000000000001"
            )),
        );
        assert_eq!(
            next_lexicographical_array_opt(&array_from_str(
                "000000000000000000000000000000000000000000000000000000000000ffff"
            )),
            Some(array_from_str(
                "0000000000000000000000000000000000000000000000000000000000010000"
            )),
        );
        assert_eq!(
            next_lexicographical_array_opt(&array_from_str(
                "000000000000000000000000000000000000000000000000000000000001002c"
            )),
            Some(array_from_str(
                "000000000000000000000000000000000000000000000000000000000001002d"
            )),
        );
        assert_eq!(
            next_lexicographical_array_opt(&array_from_str(
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            )),
            None,
        );
    }
}
