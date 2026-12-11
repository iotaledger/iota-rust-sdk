// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2025 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_with::{DeserializeAs, SerializeAs};

use crate::{Identifier, ObjectId, ObjectReference};

mod input_argument {
    use super::*;
    #[cfg(feature = "unstable")]
    use crate::TransactionDigest;
    use crate::{
        Version,
        transaction::{Input, SharedObjectReference},
    };

    // Mirrors the default derived serialization of `Input`; the manual impl only exists to keep the
    // BCS form as the `CallArg`/`ObjectArg` protocol encoding below.
    #[derive(serde::Deserialize, serde::Serialize)]
    #[serde(rename = "Input")]
    enum ReadableInput {
        /// A move value serialized as BCS.
        ///
        /// For normal operations this is required to be a move primitive type and not contain
        /// structs or objects.
        Pure(#[serde(with = "crate::_serde::ReadableBase64Encoded")] Vec<u8>),
        /// A move object that is either immutable or address owned
        ImmutableOrOwned(ObjectReference),
        /// A move object whose owner is "Shared"
        Shared(SharedObjectReference),
        /// A move object that is attempted to be received in this transaction.
        Receiving(ObjectReference),
        /// A transaction this transaction depends on.
        #[cfg(feature = "unstable")]
        TransactionDependency(TransactionDigest),
    }

    #[derive(serde::Deserialize, serde::Serialize)]
    #[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
    enum CallArg {
        Pure(#[serde(with = "::serde_with::As::<::serde_with::Bytes>")] Vec<u8>),
        Object(ObjectArg),
        // Keep this variant last while it is gated: BCS tags follow variant order, so a variant
        // after it would get another tag without `unstable`.
        #[cfg(feature = "unstable")]
        TransactionDependency(TransactionDigest),
    }

    #[derive(serde::Deserialize, serde::Serialize)]
    #[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
    enum ObjectArg {
        ImmutableOrOwned(ObjectReference),
        Shared {
            object_id: ObjectId,
            initial_shared_version: Version,
            mutable: bool,
        },
        Receiving(ObjectReference),
    }

    impl Serialize for Input {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            if serializer.is_human_readable() {
                let readable = match self.clone() {
                    Input::Pure(value) => ReadableInput::Pure(value),
                    Input::ImmutableOrOwned(object_ref) => {
                        ReadableInput::ImmutableOrOwned(object_ref)
                    }
                    Input::Shared(shared) => ReadableInput::Shared(shared),
                    Input::Receiving(object_ref) => ReadableInput::Receiving(object_ref),
                    #[cfg(feature = "unstable")]
                    Input::TransactionDependency(digest) => {
                        ReadableInput::TransactionDependency(digest)
                    }
                };
                readable.serialize(serializer)
            } else {
                let binary = match self.clone() {
                    Input::Pure(value) => CallArg::Pure(value),
                    Input::ImmutableOrOwned(object_ref) => {
                        CallArg::Object(ObjectArg::ImmutableOrOwned(object_ref))
                    }
                    Input::Shared(SharedObjectReference {
                        object_id,
                        initial_shared_version,
                        mutable,
                    }) => CallArg::Object(ObjectArg::Shared {
                        object_id,
                        initial_shared_version,
                        mutable,
                    }),
                    Input::Receiving(object_ref) => {
                        CallArg::Object(ObjectArg::Receiving(object_ref))
                    }
                    #[cfg(feature = "unstable")]
                    Input::TransactionDependency(digest) => CallArg::TransactionDependency(digest),
                };
                binary.serialize(serializer)
            }
        }
    }

    impl<'de> Deserialize<'de> for Input {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            if deserializer.is_human_readable() {
                ReadableInput::deserialize(deserializer).map(|readable| match readable {
                    ReadableInput::Pure(value) => Input::Pure(value),
                    ReadableInput::ImmutableOrOwned(object_ref) => {
                        Input::ImmutableOrOwned(object_ref)
                    }
                    ReadableInput::Shared(shared) => Input::Shared(shared),
                    ReadableInput::Receiving(object_ref) => Input::Receiving(object_ref),
                    #[cfg(feature = "unstable")]
                    ReadableInput::TransactionDependency(digest) => {
                        Input::TransactionDependency(digest)
                    }
                })
            } else {
                CallArg::deserialize(deserializer).map(|binary| match binary {
                    CallArg::Pure(value) => Input::Pure(value),
                    CallArg::Object(ObjectArg::ImmutableOrOwned(object_ref)) => {
                        Input::ImmutableOrOwned(object_ref)
                    }
                    CallArg::Object(ObjectArg::Shared {
                        object_id,
                        initial_shared_version,
                        mutable,
                    }) => Input::Shared(SharedObjectReference {
                        object_id,
                        initial_shared_version,
                        mutable,
                    }),
                    CallArg::Object(ObjectArg::Receiving(object_ref)) => {
                        Input::Receiving(object_ref)
                    }
                    #[cfg(feature = "unstable")]
                    CallArg::TransactionDependency(digest) => Input::TransactionDependency(digest),
                })
            }
        }
    }
}

pub(crate) use signed_transaction::SignedTransactionWithIntentMessage;

mod signed_transaction {
    use serde::ser::SerializeSeq;

    use super::*;
    use crate::{
        Intent, UserSignature,
        transaction::{SignedTransaction, Transaction},
    };

    pub(crate) struct SignedTransactionWithIntentMessage;

    #[derive(serde::Serialize)]
    #[serde(rename = "SignedTransaction")]
    struct BinarySignedTransactionWithIntentMessageRef<'a> {
        intent: &'a Intent,
        transaction: &'a Transaction,
        signatures: &'a Vec<UserSignature>,
    }

    #[derive(serde::Deserialize)]
    #[cfg_attr(
        feature = "bcs-schema",
        derive(iota_bcs_schema::BcsSchema),
        bcs_schema(name = "intent-signed-transaction")
    )]
    #[serde(rename = "SignedTransaction")]
    struct BinarySignedTransactionWithIntentMessage {
        intent: Intent,
        transaction: Transaction,
        signatures: Vec<UserSignature>,
    }

    impl SerializeAs<SignedTransaction> for SignedTransactionWithIntentMessage {
        fn serialize_as<S>(
            transaction: &SignedTransaction,
            serializer: S,
        ) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            if serializer.is_human_readable() {
                transaction.serialize(serializer)
            } else {
                let SignedTransaction {
                    transaction,
                    signatures,
                } = transaction;
                let intent = Intent {
                    scope: crate::IntentScope::TransactionData,
                    version: crate::IntentVersion::V0,
                    app_id: crate::IntentAppId::Iota,
                };
                let binary = BinarySignedTransactionWithIntentMessageRef {
                    intent: &intent,
                    transaction,
                    signatures,
                };

                let mut s = serializer.serialize_seq(Some(1))?;
                s.serialize_element(&binary)?;
                s.end()
            }
        }
    }

    impl<'de> DeserializeAs<'de, SignedTransaction> for SignedTransactionWithIntentMessage {
        fn deserialize_as<D>(deserializer: D) -> Result<SignedTransaction, D::Error>
        where
            D: Deserializer<'de>,
        {
            if deserializer.is_human_readable() {
                SignedTransaction::deserialize(deserializer)
            } else {
                struct V;
                impl<'de> serde::de::Visitor<'de> for V {
                    type Value = SignedTransaction;

                    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                        formatter.write_str("expected a sequence with length 1")
                    }

                    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
                    where
                        A: serde::de::SeqAccess<'de>,
                    {
                        if seq.size_hint().is_some_and(|size| size != 1) {
                            return Err(serde::de::Error::custom(
                                "expected a sequence with length 1",
                            ));
                        }

                        let BinarySignedTransactionWithIntentMessage {
                            intent:
                                Intent {
                                    scope: crate::IntentScope::TransactionData,
                                    version: crate::IntentVersion::V0,
                                    app_id: crate::IntentAppId::Iota,
                                },
                            transaction,
                            signatures,
                        } = seq.next_element()?.ok_or_else(|| {
                            serde::de::Error::custom("expected a sequence with length 1")
                        })?
                        else {
                            return Err(serde::de::Error::custom("invalid intent"));
                        };
                        Ok(SignedTransaction {
                            transaction,
                            signatures,
                        })
                    }
                }

                deserializer.deserialize_seq(V)
            }
        }
    }
}

/// Deserialize an `Identifier` without validating that it is a valid Move identifier. This is used
/// for deserializing the module in `MoveCall` commands, where BCS bytes could contain invalid
/// identifiers but we still want to be able to deserialize them and let the move VM handle the
/// validation.
pub(super) fn deserialize_ident_unchecked<'de, D>(d: D) -> Result<Identifier, D::Error>
where
    D: serde::Deserializer<'de>,
{
    if d.is_human_readable() {
        serde::Deserialize::deserialize(d)
    } else {
        let s: String = serde::Deserialize::deserialize(d)?;
        Ok(Identifier::new_unchecked(s))
    }
}

#[cfg(test)]
mod tests {
    use base64ct::{Base64, Encoding};
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use crate::{
        Address, Identifier, ObjectDigest, ObjectId, ObjectReference, Version,
        transaction::{
            Argument, EndOfEpochTransactionKind, Input, MoveCall, SharedObjectReference,
            Transaction, TransactionDenyRulesUpdate, TransactionKind,
        },
    };

    #[test]
    fn move_call_module_is_not_validated_in_bcs() {
        let call = |module: &str, function: &str| MoveCall {
            package: ObjectId::ZERO,
            module: Identifier::new_unchecked(module),
            function: Identifier::new_unchecked(function),
            type_arguments: vec![],
            arguments: vec![],
        };

        for module in ["<SELF>", "1abc", ""] {
            let bytes = bcs::to_bytes(&call(module, "f")).unwrap();
            let decoded: MoveCall = bcs::from_bytes(&bytes).unwrap();
            assert_eq!(decoded.module.as_str(), module);

            let json = serde_json::to_value(call(module, "f")).unwrap();
            assert!(serde_json::from_value::<MoveCall>(json).is_err());
        }

        let bytes = bcs::to_bytes(&call("m", "<SELF>")).unwrap();
        assert!(bcs::from_bytes::<MoveCall>(&bytes).is_err());
    }

    #[test]
    fn argument() {
        let test_cases = [
            (Argument::Gas, serde_json::json!("Gas")),
            (Argument::Input(1), serde_json::json!({"Input": 1})),
            (Argument::Result(2), serde_json::json!({"Result": 2})),
            (
                Argument::NestedResult(3, 4),
                serde_json::json!({"NestedResult": [3, 4]}),
            ),
        ];

        for (case, expected) in test_cases {
            let actual = serde_json::to_value(case).unwrap();
            assert_eq!(actual, expected);
            println!("{actual}");

            let deser = serde_json::from_value(expected).unwrap();
            assert_eq!(case, deser);
        }
    }

    #[test]
    fn input_argument() {
        let object_ref = serde_json::json!({
            "object_id": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "version": "1",
            "digest": "11111111111111111111111111111111"
        });
        let test_cases = [
            (
                Input::Pure(vec![1, 2, 3, 4]),
                serde_json::json!({ "Pure": "AQIDBA==" }),
            ),
            (
                Input::ImmutableOrOwned(ObjectReference::new(
                    ObjectId::ZERO,
                    Version::from_u64(1),
                    ObjectDigest::ZERO,
                )),
                serde_json::json!({ "ImmutableOrOwned": object_ref }),
            ),
            (
                Input::Shared(SharedObjectReference {
                    object_id: ObjectId::ZERO,
                    initial_shared_version: Version::from_u64(1),
                    mutable: true,
                }),
                serde_json::json!({
                  "Shared": {
                    "object_id": "0x0000000000000000000000000000000000000000000000000000000000000000",
                    "initial_shared_version": "1",
                    "mutable": true
                  }
                }),
            ),
            (
                Input::Receiving(ObjectReference::new(
                    ObjectId::ZERO,
                    Version::from_u64(1),
                    ObjectDigest::ZERO,
                )),
                serde_json::json!({ "Receiving": object_ref }),
            ),
        ];

        for (case, expected) in test_cases {
            let actual = serde_json::to_value(&case).unwrap();
            assert_eq!(actual, expected);
            println!("{actual}");

            let deser = serde_json::from_value(expected).unwrap();
            assert_eq!(case, deser);
        }
    }

    #[test]
    fn transaction_fixtures() {
        // Look in the fixtures folder to see how to update them
        const GENESIS_TRANSACTION: &str = include_str!("fixtures/genesis");
        const CONSENSUS_PROLOGUE: &str = include_str!("fixtures/consensus-commit-prologue-v1");
        const EPOCH_CHANGE: &str = include_str!("fixtures/change-epoch-v2");
        const PTB: &str = include_str!("fixtures/ptb");

        for fixture in [GENESIS_TRANSACTION, CONSENSUS_PROLOGUE, EPOCH_CHANGE, PTB] {
            let fixture = Base64::decode_vec(fixture.trim()).unwrap();
            let tx: Transaction = bcs::from_bytes(&fixture).unwrap();
            assert_eq!(bcs::to_bytes(&tx).unwrap(), fixture);

            let json = serde_json::to_string_pretty(&tx).unwrap();
            println!("{json}");
            assert_eq!(tx, serde_json::from_str(&json).unwrap());
        }
    }

    /// Pins the BCS wire format of [`TransactionKind::TransactionDenyRulesUpdate`].
    ///
    /// Runs one sample per switch (one-hot) so swapping any two bool fields changes some expected
    /// byte string; the six delta lists carry distinct contents and lengths for the same reason.
    #[test]
    fn transaction_deny_rules_update_bcs_pin() {
        // Field order: package_publish, package_upgrade, shared_object, user_transaction,
        // receiving_objects, move_authenticator.
        let mut samples: Vec<[bool; 6]> = (0..6)
            .map(|hot| std::array::from_fn(|i| i == hot))
            .collect();
        samples.push([false; 6]);
        samples.push([true; 6]);

        for switches in samples {
            let [
                package_publish_disabled,
                package_upgrade_disabled,
                shared_object_disabled,
                user_transaction_disabled,
                receiving_objects_disabled,
                move_authenticator_disabled,
            ] = switches;
            let kind = TransactionKind::TransactionDenyRulesUpdate(TransactionDenyRulesUpdate {
                epoch: 7,
                round: 11,
                added_addresses: [Address::new([1; 32]), Address::new([2; 32])].into(),
                removed_addresses: [Address::new([3; 32])].into(),
                added_objects: [ObjectId::new([4; 32])].into(),
                removed_objects: [ObjectId::new([5; 32]), ObjectId::new([6; 32])].into(),
                added_packages: [
                    ObjectId::new([7; 32]),
                    ObjectId::new([8; 32]),
                    ObjectId::new([9; 32]),
                ]
                .into(),
                removed_packages: [].into(),
                package_publish_disabled,
                package_upgrade_disabled,
                shared_object_disabled,
                user_transaction_disabled,
                receiving_objects_disabled,
                move_authenticator_disabled,
                deny_rules_obj_initial_shared_version: Version::from_u64(42),
            });

            let mut expected = vec![6]; // TransactionKind variant tag
            expected.extend(7u64.to_le_bytes()); // epoch
            expected.extend(11u64.to_le_bytes()); // round
            expected.push(2); // added_addresses length
            expected.extend([1; 32]);
            expected.extend([2; 32]);
            expected.push(1); // removed_addresses length
            expected.extend([3; 32]);
            expected.push(1); // added_objects length
            expected.extend([4; 32]);
            expected.push(2); // removed_objects length
            expected.extend([5; 32]);
            expected.extend([6; 32]);
            expected.push(3); // added_packages length
            expected.extend([7; 32]);
            expected.extend([8; 32]);
            expected.extend([9; 32]);
            expected.push(0); // removed_packages length
            expected.extend(switches.map(u8::from));
            expected.extend(42u64.to_le_bytes()); // deny_rules_obj_initial_shared_version

            assert_eq!(bcs::to_bytes(&kind).unwrap(), expected);
            assert_eq!(bcs::from_bytes::<TransactionKind>(&expected).unwrap(), kind);
        }
    }

    /// Pins the BCS wire format of [`TransactionKind::TransactionDenyRulesUpdateV2`]: its variant
    /// tag follows `ClaimAccount`'s, the update carries its own version tag, and the switches are
    /// a sorted sequence of names.
    #[cfg(feature = "unstable")]
    #[test]
    fn transaction_deny_rules_update_v2_bcs_pin() {
        use crate::{TransactionDenyRulesUpdateV2, deny_switches};

        let kind =
            TransactionKind::new_transaction_deny_rules_update_v2(TransactionDenyRulesUpdateV2 {
                epoch: 7,
                round: 11,
                added_addresses: [Address::new([1; 32])].into(),
                removed_addresses: [].into(),
                added_objects: [].into(),
                removed_objects: [ObjectId::new([2; 32])].into(),
                added_packages: [].into(),
                removed_packages: [].into(),
                switches: [
                    deny_switches::USER_TRANSACTION_DISABLED.to_owned(),
                    deny_switches::CLAIM_ACCOUNT_DISABLED.to_owned(),
                ]
                .into(),
                deny_rules_obj_initial_shared_version: Version::from_u64(42),
            });

        let mut expected = vec![8]; // TransactionKind variant tag
        expected.push(0); // TransactionDenyRulesUpdateV2Kind variant tag, V2
        expected.extend(7u64.to_le_bytes()); // epoch
        expected.extend(11u64.to_le_bytes()); // round
        expected.push(1); // added_addresses length
        expected.extend([1; 32]);
        expected.push(0); // removed_addresses length
        expected.push(0); // added_objects length
        expected.push(1); // removed_objects length
        expected.extend([2; 32]);
        expected.push(0); // added_packages length
        expected.push(0); // removed_packages length
        expected.push(2); // switches length, in name order
        for name in ["claim_account_disabled", "user_transaction_disabled"] {
            expected.push(name.len() as u8);
            expected.extend(name.as_bytes());
        }
        expected.extend(42u64.to_le_bytes()); // deny_rules_obj_initial_shared_version

        assert_eq!(bcs::to_bytes(&kind).unwrap(), expected);
        assert_eq!(bcs::from_bytes::<TransactionKind>(&expected).unwrap(), kind);
    }

    /// A [`DenyRuleSet`](crate::DenyRuleSet) becomes a [`DenyRuleSetV2`](crate::DenyRuleSetV2)
    /// naming the switches that are on.
    #[cfg(feature = "unstable")]
    #[test]
    fn deny_rule_set_converts_to_v2() {
        use crate::{DenyRuleSet, DenyRuleSetV2, deny_switches};

        for hot in 0..6 {
            let mut on = [false; 6];
            on[hot] = true;
            let [
                package_publish_disabled,
                package_upgrade_disabled,
                shared_object_disabled,
                user_transaction_disabled,
                receiving_objects_disabled,
                move_authenticator_disabled,
            ] = on;
            let v1 = DenyRuleSet {
                denied_addresses: [Address::new([1; 32])].into(),
                denied_objects: [ObjectId::new([2; 32])].into(),
                denied_packages: [ObjectId::new([3; 32])].into(),
                package_publish_disabled,
                package_upgrade_disabled,
                shared_object_disabled,
                user_transaction_disabled,
                receiving_objects_disabled,
                move_authenticator_disabled,
            };
            let v2 = DenyRuleSetV2::from(v1.clone());
            assert_eq!(v2.denied_addresses, v1.denied_addresses);
            assert_eq!(v2.denied_objects, v1.denied_objects);
            assert_eq!(v2.denied_packages, v1.denied_packages);
            assert_eq!(
                v2.switches,
                [deny_switches::V1_SWITCHES[hot].to_owned()].into()
            );
        }
    }

    /// Pins the BCS wire format of [`EndOfEpochTransactionKind::TransactionDenyRulesCreate`].
    #[test]
    fn transaction_deny_rules_create_bcs_pin() {
        let kind = EndOfEpochTransactionKind::TransactionDenyRulesCreate;
        assert_eq!(bcs::to_bytes(&kind).unwrap(), [4]);
        assert_eq!(
            bcs::from_bytes::<EndOfEpochTransactionKind>(&[4]).unwrap(),
            kind
        );

        let tx_kind = TransactionKind::EndOfEpoch(vec![kind]);
        let expected = [4, 1, 4]; // EndOfEpoch tag, list length, create tag
        assert_eq!(bcs::to_bytes(&tx_kind).unwrap(), expected);
        assert_eq!(
            bcs::from_bytes::<TransactionKind>(&expected).unwrap(),
            tx_kind
        );
    }

    #[test]
    fn change_epoch_u64_vectors_serialize_as_strings_in_json() {
        let v3 = EndOfEpochTransactionKind::new_change_epoch_v3(
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            vec![],
            vec![u64::MAX],
        );
        let json = serde_json::to_value(&v3).unwrap();
        assert_eq!(
            json["ChangeEpochV3"]["eligible_active_validators"],
            serde_json::json!(["18446744073709551615"])
        );
        assert_eq!(
            serde_json::from_value::<EndOfEpochTransactionKind>(json).unwrap(),
            v3
        );
        let bcs = bcs::to_bytes(&v3).unwrap();
        let mut tail = vec![1];
        tail.extend(u64::MAX.to_le_bytes());
        assert!(bcs.ends_with(&tail));
        assert_eq!(
            bcs::from_bytes::<EndOfEpochTransactionKind>(&bcs).unwrap(),
            v3
        );

        let v4 = EndOfEpochTransactionKind::new_change_epoch_v4(
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            vec![],
            vec![u64::MAX],
            vec![9007199254740993],
            true,
        );
        let json = serde_json::to_value(&v4).unwrap();
        assert_eq!(
            json["ChangeEpochV4"]["eligible_active_validators"],
            serde_json::json!(["18446744073709551615"])
        );
        assert_eq!(
            json["ChangeEpochV4"]["scores"],
            serde_json::json!(["9007199254740993"])
        );
        assert_eq!(
            serde_json::from_value::<EndOfEpochTransactionKind>(json).unwrap(),
            v4
        );
        let bcs = bcs::to_bytes(&v4).unwrap();
        let mut tail = vec![1];
        tail.extend(u64::MAX.to_le_bytes());
        tail.push(1);
        tail.extend(9007199254740993u64.to_le_bytes());
        tail.push(1);
        assert!(bcs.ends_with(&tail));
        assert_eq!(
            bcs::from_bytes::<EndOfEpochTransactionKind>(&bcs).unwrap(),
            v4
        );
    }
}
