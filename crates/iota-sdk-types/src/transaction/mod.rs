// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2025 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;

use super::{
    Address, CheckpointTimestamp, ConsensusCommitDigest, EpochId, Event, GenesisObject, Identifier,
    Intent, IntentMessage, MoveAuthenticator, ObjectId, ObjectReference, ProtocolVersion,
    TransactionDigest, TypeTag, UserSignature, Version,
};
#[cfg(feature = "unstable")]
use crate::{PublicKey, SignatureScheme, SignatureSchemeError};

mod randomness_round;
pub use randomness_round::RandomnessRound;

#[cfg(feature = "serde")]
mod serialization;
#[cfg(feature = "serde")]
pub(crate) use serialization::SignedTransactionWithIntentMessage;

/// Transaction
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
#[non_exhaustive]
pub enum Transaction {
    V1(TransactionV1),
    // When new variants are introduced, it is important that we check version support in the
    // validity_check function based on the protocol config.
}

impl Transaction {
    crate::def_is_as_into_opt!(V1(TransactionV1));

    /// Wraps a reference to this transaction in the transaction signing intent, producing the
    /// message that user signatures commit to.
    pub fn intent_message(&self) -> IntentMessage<&Self> {
        IntentMessage::new(Intent::iota_transaction(), self)
    }
}

impl From<TransactionV1> for Transaction {
    fn from(v1: TransactionV1) -> Self {
        Transaction::V1(v1)
    }
}

impl crate::TreeDisplay for Transaction {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.enum_name("Transaction");
        match self {
            Self::V1(v1) => v1.fmt_tree(w),
        }
    }
}

/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct TransactionV1 {
    pub kind: TransactionKind,
    pub sender: Address,
    pub gas_payment: GasPayment,
    pub expiration: TransactionExpiration,
}

impl crate::TreeDisplay for TransactionV1 {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Transaction V1")?;
        w.child("Kind", &self.kind, false)?;
        w.leaf("Sender", &self.sender, false)?;
        w.child("Gas Payment", &self.gas_payment, false)?;
        w.leaf("Expiration", &self.expiration, true)
    }
}

/// A [`SignedTransaction`] in its intent-message serialized form.
#[derive(Clone, Debug, derive_more::Deref, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
pub struct SenderSignedTransaction(
    #[cfg_attr(
        feature = "serde",
        serde(with = "::serde_with::As::<crate::_serde::SignedTransactionWithIntentMessage>")
    )]
    SignedTransaction,
);

impl SenderSignedTransaction {
    pub fn new(transaction: Transaction, signatures: Vec<UserSignature>) -> Self {
        Self(SignedTransaction {
            transaction,
            signatures,
        })
    }

    /// The signed transaction carried by this intent message.
    pub fn signed_transaction(&self) -> &SignedTransaction {
        &self.0
    }

    /// Access the signed transaction carried by this intent message mutably.
    pub fn signed_transaction_mut(&mut self) -> &mut SignedTransaction {
        &mut self.0
    }

    /// Consume this intent message and return the signed transaction it carries.
    pub fn into_signed_transaction(self) -> SignedTransaction {
        self.0
    }
}

impl From<SignedTransaction> for SenderSignedTransaction {
    fn from(transaction: SignedTransaction) -> Self {
        Self(transaction)
    }
}

impl std::fmt::Display for SenderSignedTransaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct SignedTransaction {
    pub transaction: Transaction,
    pub signatures: Vec<UserSignature>,
}

impl SignedTransaction {
    pub fn transaction(&self) -> &Transaction {
        &self.transaction
    }

    pub fn signatures(&self) -> &[UserSignature] {
        &self.signatures
    }

    /// Wraps a reference to the transaction in the transaction signing intent, producing the
    /// message that the signatures commit to.
    pub fn intent_message(&self) -> IntentMessage<&Transaction> {
        self.transaction.intent_message()
    }

    /// Returns all [`MoveAuthenticator`] signatures.
    pub fn move_authenticators(&self) -> Vec<&MoveAuthenticator> {
        self.signatures
            .iter()
            .filter_map(|signature| signature.as_opt_move_authenticator())
            .collect()
    }

    /// Returns the sender's [`MoveAuthenticator`], if the sender uses one.
    pub fn sender_move_authenticator(&self) -> Option<&MoveAuthenticator> {
        let Transaction::V1(transaction) = &self.transaction;

        self.move_authenticators()
            .into_iter()
            .find(|authenticator| authenticator.address() == transaction.sender)
    }

    /// Returns the sponsor's [`MoveAuthenticator`], if the transaction is sponsored and the sponsor
    /// uses one.
    pub fn sponsor_move_authenticator(&self) -> Option<&MoveAuthenticator> {
        let Transaction::V1(transaction) = &self.transaction;
        let gas_owner = transaction.gas_payment.owner;

        if gas_owner != transaction.sender {
            self.move_authenticators()
                .into_iter()
                .find(|authenticator| authenticator.address() == gas_owner)
        } else {
            None
        }
    }
}

impl From<SenderSignedTransaction> for SignedTransaction {
    fn from(transaction: SenderSignedTransaction) -> Self {
        transaction.0
    }
}

impl crate::TreeDisplay for SignedTransaction {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Signed Transaction")?;
        w.child("Transaction", &self.transaction, false)?;
        w.children("Signatures", &self.signatures, true)
    }
}

/// A TTL for a transaction
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
#[non_exhaustive]
pub enum TransactionExpiration {
    /// The transaction has no expiration
    #[default]
    None,
    /// Validators won't sign a transaction unless the expiration Epoch is greater than or equal to
    /// the current epoch
    Epoch(
        #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
        #[cfg_attr(feature = "bcs-schema", bcs_schema(as_type = "u64"))]
        EpochId,
    ),
}

impl TransactionExpiration {
    crate::def_is!(None);

    crate::def_is_as_into_opt!(Epoch(EpochId));
}

impl std::fmt::Display for TransactionExpiration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransactionExpiration::None => write!(f, "None"),
            TransactionExpiration::Epoch(id) => write!(f, "Epoch({id})"),
        }
    }
}

/// Payment information for executing a transaction
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct GasPayment {
    pub objects: Vec<ObjectReference>,
    /// Owner of the gas objects, either the transaction sender or a sponsor
    pub owner: Address,
    /// Gas unit price to use when charging for computation
    ///
    /// Must be greater-than-or-equal-to the network's current RGP (reference gas price)
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub price: u64,
    /// Total budget willing to spend for the execution of a transaction
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub budget: u64,
}

impl crate::TreeDisplay for GasPayment {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Gas Payment")?;
        w.children("Objects", &self.objects, false)?;
        w.leaf("Owner", &self.owner, false)?;
        w.leaf("Price", &self.price, false)?;
        w.leaf("Budget", &self.budget, true)
    }
}

/// Randomness update
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, derive_more::Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct RandomnessStateUpdate {
    /// Epoch of the randomness state update transaction
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub epoch: u64,
    /// Randomness round of the update
    pub randomness_round: RandomnessRound,
    /// Updated random bytes
    #[cfg_attr(
        feature = "serde",
        serde(with = "crate::_serde::ReadableBase64Encoded")
    )]
    #[debug("{:?}", <base64ct::Base64 as base64ct::Encoding>::encode_string(random_bytes))]
    pub random_bytes: Vec<u8>,
    /// The initial version of the randomness object that it was shared at.
    pub randomness_obj_initial_shared_version: Version,
}

impl crate::TreeDisplay for RandomnessStateUpdate {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Randomness State Update")?;
        w.leaf("Epoch", &self.epoch, false)?;
        w.leaf("Randomness Round", &self.randomness_round, false)?;
        w.leaf("Random Bytes", &hex::encode(&self.random_bytes), false)?;
        w.leaf(
            "Randomness Obj Initial Shared Version",
            &self.randomness_obj_initial_shared_version,
            true,
        )
    }
}

/// A complete set of transaction deny rules.
///
/// The set-typed deny lists encode in canonical form — ascending order without duplicates — by
/// construction, like BCS map keys. Note that decoding normalizes: a non-canonical sequence
/// encoding (unsorted or duplicated elements) is accepted and sorted/deduplicated into the set, so
/// re-encoding it does not reproduce the original bytes.
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct DenyRuleSet {
    /// Addresses denied as transaction sender or gas sponsor. A denied address can still receive
    /// objects.
    pub denied_addresses: BTreeSet<Address>,
    /// Objects denied as transaction inputs or receiving objects.
    pub denied_objects: BTreeSet<ObjectId>,
    /// Packages denied as a (transitive) dependency of any command; upgrading a denied package is
    /// denied too.
    pub denied_packages: BTreeSet<ObjectId>,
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
    /// Denies transactions whose sender or sponsor signs with a Move authenticator, the built-in
    /// one included.
    pub move_authenticator_disabled: bool,
}

/// Update of the on-chain transaction deny rules.
///
/// Carries an add/remove delta for each deny list plus the absolute switch states. The added and
/// removed sets of a list are disjoint by producer contract (validators compute them as a diff); a
/// delta too large for one transaction arrives split across several update transactions in the same
/// commit. Set-typed fields decode normalizing, like [`DenyRuleSet`]'s.
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct TransactionDenyRulesUpdate {
    /// Epoch of the deny-rules update transaction
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub epoch: u64,
    /// Consensus round of the update
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub round: u64,
    /// Addresses added to the sender-or-sponsor deny list.
    pub added_addresses: BTreeSet<Address>,
    /// Addresses removed from the sender-or-sponsor deny list.
    pub removed_addresses: BTreeSet<Address>,
    /// Objects added to the input-or-receiving deny list.
    pub added_objects: BTreeSet<ObjectId>,
    /// Objects removed from the input-or-receiving deny list.
    pub removed_objects: BTreeSet<ObjectId>,
    /// Packages added to the dependency deny list.
    pub added_packages: BTreeSet<ObjectId>,
    /// Packages removed from the dependency deny list.
    pub removed_packages: BTreeSet<ObjectId>,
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
    /// Denies transactions whose sender or sponsor signs with a Move authenticator, the built-in
    /// one included.
    pub move_authenticator_disabled: bool,
    /// The initial version of the deny-rules object that it was shared at.
    pub deny_rules_obj_initial_shared_version: Version,
}

impl crate::TreeDisplay for DenyRuleSet {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Deny Rule Set")?;
        w.leaves("Denied Addresses", &self.denied_addresses, false)?;
        w.leaves("Denied Objects", &self.denied_objects, false)?;
        w.leaves("Denied Packages", &self.denied_packages, false)?;
        w.leaf(
            "Package Publish Disabled",
            &self.package_publish_disabled,
            false,
        )?;
        w.leaf(
            "Package Upgrade Disabled",
            &self.package_upgrade_disabled,
            false,
        )?;
        w.leaf(
            "Shared Object Disabled",
            &self.shared_object_disabled,
            false,
        )?;
        w.leaf(
            "User Transaction Disabled",
            &self.user_transaction_disabled,
            false,
        )?;
        w.leaf(
            "Receiving Objects Disabled",
            &self.receiving_objects_disabled,
            false,
        )?;
        w.leaf(
            "Move Authenticator Disabled",
            &self.move_authenticator_disabled,
            true,
        )
    }
}

impl crate::TreeDisplay for TransactionDenyRulesUpdate {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Transaction Deny Rules Update")?;
        w.leaf("Epoch", &self.epoch, false)?;
        w.leaf("Round", &self.round, false)?;
        w.leaves("Added Addresses", &self.added_addresses, false)?;
        w.leaves("Removed Addresses", &self.removed_addresses, false)?;
        w.leaves("Added Objects", &self.added_objects, false)?;
        w.leaves("Removed Objects", &self.removed_objects, false)?;
        w.leaves("Added Packages", &self.added_packages, false)?;
        w.leaves("Removed Packages", &self.removed_packages, false)?;
        w.leaf(
            "Package Publish Disabled",
            &self.package_publish_disabled,
            false,
        )?;
        w.leaf(
            "Package Upgrade Disabled",
            &self.package_upgrade_disabled,
            false,
        )?;
        w.leaf(
            "Shared Object Disabled",
            &self.shared_object_disabled,
            false,
        )?;
        w.leaf(
            "User Transaction Disabled",
            &self.user_transaction_disabled,
            false,
        )?;
        w.leaf(
            "Receiving Objects Disabled",
            &self.receiving_objects_disabled,
            false,
        )?;
        w.leaf(
            "Move Authenticator Disabled",
            &self.move_authenticator_disabled,
            false,
        )?;
        w.leaf(
            "Deny Rules Obj Initial Shared Version",
            &self.deny_rules_obj_initial_shared_version,
            true,
        )
    }
}

/// The names of the transaction deny switches, as carried by [`DenyRuleSetV2::switches`] and
/// [`TransactionDenyRulesUpdateV2::switches`].
///
/// Which names a network accepts is set by its protocol version.
#[cfg(feature = "unstable")]
pub mod deny_switches {
    /// Denies all package publishing.
    pub const PACKAGE_PUBLISH_DISABLED: &str = "package_publish_disabled";
    /// Denies all package upgrades.
    pub const PACKAGE_UPGRADE_DISABLED: &str = "package_upgrade_disabled";
    /// Denies transactions that use shared objects as inputs.
    pub const SHARED_OBJECT_DISABLED: &str = "shared_object_disabled";
    /// Denies all user transactions (kill switch).
    pub const USER_TRANSACTION_DISABLED: &str = "user_transaction_disabled";
    /// Denies transactions that contain receiving objects.
    pub const RECEIVING_OBJECTS_DISABLED: &str = "receiving_objects_disabled";
    /// Denies transactions whose sender or sponsor signs with a Move authenticator, the built-in
    /// one included.
    pub const MOVE_AUTHENTICATOR_DISABLED: &str = "move_authenticator_disabled";
    /// Denies every `ClaimAccount` transaction. Addresses already claimed keep working.
    pub const CLAIM_ACCOUNT_DISABLED: &str = "claim_account_disabled";
    /// Denies transactions whose sender or sponsor signs with a Move authenticator through an
    /// account that uses the built-in authenticator function. Accounts with a custom
    /// authenticator keep working.
    pub const BUILTIN_AUTHENTICATOR_DISABLED: &str = "builtin_authenticator_disabled";

    /// The switches a [`DenyRuleSet`](super::DenyRuleSet) holds as fields, in field order.
    pub const V1_SWITCHES: [&str; 6] = [
        PACKAGE_PUBLISH_DISABLED,
        PACKAGE_UPGRADE_DISABLED,
        SHARED_OBJECT_DISABLED,
        USER_TRANSACTION_DISABLED,
        RECEIVING_OBJECTS_DISABLED,
        MOVE_AUTHENTICATOR_DISABLED,
    ];

    /// The switches of [`V1_SWITCHES`] followed by those added with
    /// [`DenyRuleSetV2`](super::DenyRuleSetV2).
    pub const V2_SWITCHES: [&str; 8] = [
        PACKAGE_PUBLISH_DISABLED,
        PACKAGE_UPGRADE_DISABLED,
        SHARED_OBJECT_DISABLED,
        USER_TRANSACTION_DISABLED,
        RECEIVING_OBJECTS_DISABLED,
        MOVE_AUTHENTICATOR_DISABLED,
        CLAIM_ACCOUNT_DISABLED,
        BUILTIN_AUTHENTICATOR_DISABLED,
    ];
}

/// A complete set of transaction deny rules, with the switches that are on named in one set.
///
/// A new switch needs no new version of this type: it is a new name in
/// [`switches`](Self::switches). The names are those of [`deny_switches`].
///
/// The sets encode in canonical form, ascending and without duplicates, and decode normalizing,
/// like [`DenyRuleSet`]'s.
#[cfg(feature = "unstable")]
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct DenyRuleSetV2 {
    /// Addresses denied as transaction sender or gas sponsor. A denied address can still receive
    /// objects.
    pub denied_addresses: BTreeSet<Address>,
    /// Objects denied as transaction inputs or receiving objects.
    pub denied_objects: BTreeSet<ObjectId>,
    /// Packages denied as a (transitive) dependency of any command; upgrading a denied package is
    /// denied too.
    pub denied_packages: BTreeSet<ObjectId>,
    /// The names of the switches that are on. A switch that is not named is off.
    pub switches: BTreeSet<String>,
}

#[cfg(feature = "unstable")]
impl From<DenyRuleSet> for DenyRuleSetV2 {
    /// Names each switch that is on in `rules`.
    fn from(rules: DenyRuleSet) -> Self {
        let on = [
            rules.package_publish_disabled,
            rules.package_upgrade_disabled,
            rules.shared_object_disabled,
            rules.user_transaction_disabled,
            rules.receiving_objects_disabled,
            rules.move_authenticator_disabled,
        ];
        Self {
            denied_addresses: rules.denied_addresses,
            denied_objects: rules.denied_objects,
            denied_packages: rules.denied_packages,
            switches: deny_switches::V1_SWITCHES
                .into_iter()
                .zip(on)
                .filter(|(_, on)| *on)
                .map(|(name, _)| name.to_owned())
                .collect(),
        }
    }
}

/// The latest version of the transaction deny rule set: what
/// [`DenyRuleSetKind::into_latest`] converts every version to.
#[cfg(feature = "unstable")]
pub type LatestDenyRuleSet = DenyRuleSetV2;

/// A complete set of transaction deny rules, at one of its versions.
///
/// A new version of the rule set is a new variant here, so the types that hold a rule set keep
/// their version.
#[cfg(feature = "unstable")]
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
#[non_exhaustive]
pub enum DenyRuleSetKind {
    V2(DenyRuleSetV2),
    // When new variants are introduced, it is important that we consciously gate version support
    // (e.g. where validators accept a rule set from each other, based on the protocol config), as
    // is done for `Transaction`.
}

#[cfg(feature = "unstable")]
impl DenyRuleSetKind {
    crate::def_is_as_into_opt!(V2(DenyRuleSetV2));

    /// Addresses denied as transaction sender or gas sponsor.
    pub fn denied_addresses(&self) -> &BTreeSet<Address> {
        match self {
            Self::V2(rules) => &rules.denied_addresses,
        }
    }

    /// Objects denied as transaction inputs or receiving objects.
    pub fn denied_objects(&self) -> &BTreeSet<ObjectId> {
        match self {
            Self::V2(rules) => &rules.denied_objects,
        }
    }

    /// Packages denied as a (transitive) dependency of any command.
    pub fn denied_packages(&self) -> &BTreeSet<ObjectId> {
        match self {
            Self::V2(rules) => &rules.denied_packages,
        }
    }

    /// The names of the switches that are on. A switch that is not named is off.
    pub fn switches(&self) -> &BTreeSet<String> {
        match self {
            Self::V2(rules) => &rules.switches,
        }
    }

    /// The rules in the layout of the latest version, converting an older version.
    pub fn into_latest(self) -> LatestDenyRuleSet {
        match self {
            Self::V2(rules) => rules,
        }
    }
}

#[cfg(feature = "unstable")]
impl Default for DenyRuleSetKind {
    /// A rule set that denies nothing, at the latest version.
    fn default() -> Self {
        LatestDenyRuleSet::default().into()
    }
}

#[cfg(feature = "unstable")]
impl From<DenyRuleSetV2> for DenyRuleSetKind {
    fn from(rules: DenyRuleSetV2) -> Self {
        Self::V2(rules)
    }
}

#[cfg(feature = "unstable")]
impl From<DenyRuleSet> for DenyRuleSetKind {
    fn from(rules: DenyRuleSet) -> Self {
        Self::V2(rules.into())
    }
}

#[cfg(feature = "unstable")]
impl crate::TreeDisplay for DenyRuleSetKind {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.enum_name("Deny Rule Set Kind");
        match self {
            Self::V2(v2) => v2.fmt_tree(w),
        }
    }
}

/// Update of the on-chain transaction deny rules, with the switches that are on named in one set.
///
/// Carries an add/remove delta for each deny list, like [`TransactionDenyRulesUpdate`], and the
/// full set of switches that are on after the update. The names are those of [`deny_switches`].
#[cfg(feature = "unstable")]
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct TransactionDenyRulesUpdateV2 {
    /// Epoch of the deny-rules update transaction
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub epoch: u64,
    /// Consensus round of the update
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub round: u64,
    /// Addresses added to the sender-or-sponsor deny list.
    pub added_addresses: BTreeSet<Address>,
    /// Addresses removed from the sender-or-sponsor deny list.
    pub removed_addresses: BTreeSet<Address>,
    /// Objects added to the input-or-receiving deny list.
    pub added_objects: BTreeSet<ObjectId>,
    /// Objects removed from the input-or-receiving deny list.
    pub removed_objects: BTreeSet<ObjectId>,
    /// Packages added to the dependency deny list.
    pub added_packages: BTreeSet<ObjectId>,
    /// Packages removed from the dependency deny list.
    pub removed_packages: BTreeSet<ObjectId>,
    /// The names of the switches that are on after the update. A switch that is not named is
    /// off.
    pub switches: BTreeSet<String>,
    /// The initial version of the deny-rules object that it was shared at.
    pub deny_rules_obj_initial_shared_version: Version,
}

/// Update of the on-chain transaction deny rules, at one of its versions.
///
/// A new version of the update is a new variant here, not a new [`TransactionKind`].
#[cfg(feature = "unstable")]
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
#[non_exhaustive]
pub enum TransactionDenyRulesUpdateV2Kind {
    V2(Box<TransactionDenyRulesUpdateV2>),
    // When new variants are introduced, it is important that we consciously gate version support
    // (e.g. in transaction validity checks based on the protocol config), as is done for
    // `Transaction`.
}

#[cfg(feature = "unstable")]
impl TransactionDenyRulesUpdateV2Kind {
    crate::def_is_as_into_opt!(V2(Box<TransactionDenyRulesUpdateV2>));
}

#[cfg(feature = "unstable")]
impl From<TransactionDenyRulesUpdateV2> for TransactionDenyRulesUpdateV2Kind {
    fn from(update: TransactionDenyRulesUpdateV2) -> Self {
        Self::V2(Box::new(update))
    }
}

#[cfg(feature = "unstable")]
impl crate::TreeDisplay for TransactionDenyRulesUpdateV2Kind {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.enum_name("Transaction Deny Rules Update V2 Kind");
        match self {
            Self::V2(v2) => v2.fmt_tree(w),
        }
    }
}

#[cfg(feature = "unstable")]
impl crate::TreeDisplay for DenyRuleSetV2 {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Deny Rule Set V2")?;
        w.leaves("Denied Addresses", &self.denied_addresses, false)?;
        w.leaves("Denied Objects", &self.denied_objects, false)?;
        w.leaves("Denied Packages", &self.denied_packages, false)?;
        w.leaves("Switches", &self.switches, true)
    }
}

#[cfg(feature = "unstable")]
impl crate::TreeDisplay for TransactionDenyRulesUpdateV2 {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Transaction Deny Rules Update V2")?;
        w.leaf("Epoch", &self.epoch, false)?;
        w.leaf("Round", &self.round, false)?;
        w.leaves("Added Addresses", &self.added_addresses, false)?;
        w.leaves("Removed Addresses", &self.removed_addresses, false)?;
        w.leaves("Added Objects", &self.added_objects, false)?;
        w.leaves("Removed Objects", &self.removed_objects, false)?;
        w.leaves("Added Packages", &self.added_packages, false)?;
        w.leaves("Removed Packages", &self.removed_packages, false)?;
        w.leaves("Switches", &self.switches, false)?;
        w.leaf(
            "Deny Rules Obj Initial Shared Version",
            &self.deny_rules_obj_initial_shared_version,
            true,
        )
    }
}

/// Transaction type
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
#[non_exhaustive]
pub enum TransactionKind {
    /// A user transaction comprised of a list of native commands and move calls
    Programmable(ProgrammableTransaction),
    /// Transaction used to initialize the chain state.
    ///
    /// Only valid if in the genesis checkpoint (0) and if this is the very first transaction ever
    /// executed on the chain.
    Genesis(GenesisTransaction),
    /// V1 consensus commit update
    ConsensusCommitPrologueV1(ConsensusCommitPrologueV1),
    /// Update set of valid JWKs used for zklogin - Deprecated
    AuthenticatorStateUpdateV1Deprecated,
    /// Set of operations to run at the end of the epoch to close out the current epoch and start
    /// the next one.
    EndOfEpoch(Vec<EndOfEpochTransactionKind>),
    /// Randomness update
    RandomnessStateUpdate(RandomnessStateUpdate),
    /// Update of the on-chain transaction deny rules
    TransactionDenyRulesUpdate(TransactionDenyRulesUpdate),
    /// User transaction claiming the sender's address as an account object.
    #[cfg(feature = "unstable")]
    ClaimAccount(ClaimAccountTransaction),
    /// Update of the on-chain transaction deny rules, with the switches named in one set
    #[cfg(feature = "unstable")]
    TransactionDenyRulesUpdateV2(TransactionDenyRulesUpdateV2Kind),
}

impl TransactionKind {
    crate::def_is_as_into_opt! {
        ConsensusCommitPrologueV1,
        RandomnessStateUpdate,
        TransactionDenyRulesUpdate,
    }

    crate::def_is_as_into_opt! {
        Programmable(ProgrammableTransaction),
        Genesis(GenesisTransaction),
        EndOfEpoch(Vec<EndOfEpochTransactionKind>),
    }

    /// Create a [`TransactionKind::Programmable`].
    pub fn new_programmable(transaction: ProgrammableTransaction) -> Self {
        Self::Programmable(transaction)
    }

    /// Create a [`TransactionKind::Genesis`].
    pub fn new_genesis(transaction: GenesisTransaction) -> Self {
        Self::Genesis(transaction)
    }

    /// Create a [`TransactionKind::ConsensusCommitPrologueV1`].
    pub fn new_consensus_commit_prologue_v1(transaction: ConsensusCommitPrologueV1) -> Self {
        Self::ConsensusCommitPrologueV1(transaction)
    }

    /// Create a [`TransactionKind::EndOfEpoch`].
    pub fn new_end_of_epoch(transaction: Vec<EndOfEpochTransactionKind>) -> Self {
        Self::EndOfEpoch(transaction)
    }

    /// Create a [`TransactionKind::RandomnessStateUpdate`].
    pub fn new_randomness_state_update(transaction: RandomnessStateUpdate) -> Self {
        Self::RandomnessStateUpdate(transaction)
    }

    /// Create a [`TransactionKind::TransactionDenyRulesUpdate`].
    pub fn new_transaction_deny_rules_update(transaction: TransactionDenyRulesUpdate) -> Self {
        Self::TransactionDenyRulesUpdate(transaction)
    }

    /// Returns `true` if this is a system transaction.
    pub fn is_system(&self) -> bool {
        match self {
            TransactionKind::Genesis(_)
            | TransactionKind::ConsensusCommitPrologueV1(_)
            | TransactionKind::AuthenticatorStateUpdateV1Deprecated
            | TransactionKind::RandomnessStateUpdate(_)
            | TransactionKind::TransactionDenyRulesUpdate(_)
            | TransactionKind::EndOfEpoch(_) => true,
            TransactionKind::Programmable(_) => false,
            #[cfg(feature = "unstable")]
            TransactionKind::ClaimAccount(_) => false,
            #[cfg(feature = "unstable")]
            TransactionKind::TransactionDenyRulesUpdateV2(_) => true,
        }
    }

    /// Returns the number of commands, or 0 if it is a system transaction.
    pub fn num_commands(&self) -> usize {
        match self {
            TransactionKind::Programmable(pt) => pt.commands.len(),
            _ => 0,
        }
    }

    /// Returns the number of transactions, or 1 if it is a system transaction.
    pub fn num_transactions(&self) -> usize {
        match self {
            TransactionKind::Programmable(pt) => pt.commands.len(),
            _ => 1,
        }
    }
}

#[cfg(feature = "unstable")]
impl TransactionKind {
    crate::def_is_as_into_opt!(ClaimAccount(ClaimAccountTransaction));

    /// Create a [`TransactionKind::ClaimAccount`].
    pub fn new_claim_account(tx: ClaimAccountTransaction) -> Self {
        Self::ClaimAccount(tx)
    }

    crate::def_is_as_into_opt!(TransactionDenyRulesUpdateV2(
        TransactionDenyRulesUpdateV2Kind
    ));

    /// Create a [`TransactionKind::TransactionDenyRulesUpdateV2`].
    pub fn new_transaction_deny_rules_update_v2(
        transaction: impl Into<TransactionDenyRulesUpdateV2Kind>,
    ) -> Self {
        Self::TransactionDenyRulesUpdateV2(transaction.into())
    }
}

impl crate::TreeDisplay for TransactionKind {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.enum_name("Transaction Kind");
        match self {
            Self::Programmable(pt) => pt.fmt_tree(w),
            Self::Genesis(v) => v.fmt_tree(w),
            Self::ConsensusCommitPrologueV1(v) => v.fmt_tree(w),
            Self::AuthenticatorStateUpdateV1Deprecated => {
                w.header("Authenticator State Update V1 (Deprecated)")
            }
            Self::EndOfEpoch(items) => {
                w.header("End of Epoch")?;
                w.children("Transactions", items, true)
            }
            Self::RandomnessStateUpdate(v) => v.fmt_tree(w),
            Self::TransactionDenyRulesUpdate(v) => v.fmt_tree(w),
            #[cfg(feature = "unstable")]
            Self::ClaimAccount(v) => v.fmt_tree(w),
            #[cfg(feature = "unstable")]
            Self::TransactionDenyRulesUpdateV2(v) => v.fmt_tree(w),
        }
    }
}

/// Operation run at the end of an epoch
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
#[non_exhaustive]
pub enum EndOfEpochTransactionKind {
    /// End the epoch and start the next one
    ChangeEpoch(ChangeEpoch),
    /// End the epoch and start the next one
    ChangeEpochV2(ChangeEpochV2),
    /// End the epoch and start the next one
    ChangeEpochV3(ChangeEpochV3),
    /// End the epoch and start the next one
    ChangeEpochV4(ChangeEpochV4),
    /// Create and share the transaction deny rules object
    TransactionDenyRulesCreate,
}

impl EndOfEpochTransactionKind {
    crate::def_is_as_into_opt!(ChangeEpoch, ChangeEpochV2, ChangeEpochV3, ChangeEpochV4,);

    crate::def_is!(TransactionDenyRulesCreate);

    /// Creates a [`ChangeEpoch`] end-of-epoch transaction kind.
    #[expect(clippy::too_many_arguments)]
    pub fn new_change_epoch(
        next_epoch: EpochId,
        protocol_version: ProtocolVersion,
        storage_charge: u64,
        computation_charge: u64,
        storage_rebate: u64,
        non_refundable_storage_fee: u64,
        epoch_start_timestamp_ms: u64,
        system_packages: Vec<SystemPackage>,
    ) -> Self {
        Self::ChangeEpoch(ChangeEpoch {
            epoch: next_epoch,
            protocol_version,
            storage_charge,
            computation_charge,
            storage_rebate,
            non_refundable_storage_fee,
            epoch_start_timestamp_ms,
            system_packages,
        })
    }

    /// Creates a [`ChangeEpochV2`] end-of-epoch transaction kind.
    #[expect(clippy::too_many_arguments)]
    pub fn new_change_epoch_v2(
        next_epoch: EpochId,
        protocol_version: ProtocolVersion,
        storage_charge: u64,
        computation_charge: u64,
        computation_charge_burned: u64,
        storage_rebate: u64,
        non_refundable_storage_fee: u64,
        epoch_start_timestamp_ms: u64,
        system_packages: Vec<SystemPackage>,
    ) -> Self {
        Self::ChangeEpochV2(ChangeEpochV2 {
            epoch: next_epoch,
            protocol_version,
            storage_charge,
            computation_charge,
            computation_charge_burned,
            storage_rebate,
            non_refundable_storage_fee,
            epoch_start_timestamp_ms,
            system_packages,
        })
    }

    /// Creates a [`ChangeEpochV3`] end-of-epoch transaction kind.
    #[expect(clippy::too_many_arguments)]
    pub fn new_change_epoch_v3(
        next_epoch: EpochId,
        protocol_version: ProtocolVersion,
        storage_charge: u64,
        computation_charge: u64,
        computation_charge_burned: u64,
        storage_rebate: u64,
        non_refundable_storage_fee: u64,
        epoch_start_timestamp_ms: u64,
        system_packages: Vec<SystemPackage>,
        eligible_active_validators: Vec<u64>,
    ) -> Self {
        Self::ChangeEpochV3(ChangeEpochV3 {
            epoch: next_epoch,
            protocol_version,
            storage_charge,
            computation_charge,
            computation_charge_burned,
            storage_rebate,
            non_refundable_storage_fee,
            epoch_start_timestamp_ms,
            system_packages,
            eligible_active_validators,
        })
    }

    /// Creates a [`ChangeEpochV4`] end-of-epoch transaction kind.
    #[expect(clippy::too_many_arguments)]
    pub fn new_change_epoch_v4(
        next_epoch: EpochId,
        protocol_version: ProtocolVersion,
        storage_charge: u64,
        computation_charge: u64,
        computation_charge_burned: u64,
        storage_rebate: u64,
        non_refundable_storage_fee: u64,
        epoch_start_timestamp_ms: u64,
        system_packages: Vec<SystemPackage>,
        eligible_active_validators: Vec<u64>,
        scores: Vec<u64>,
        adjust_rewards_by_score: bool,
    ) -> Self {
        Self::ChangeEpochV4(ChangeEpochV4 {
            epoch: next_epoch,
            protocol_version,
            storage_charge,
            computation_charge,
            computation_charge_burned,
            storage_rebate,
            non_refundable_storage_fee,
            epoch_start_timestamp_ms,
            system_packages,
            eligible_active_validators,
            scores,
            adjust_rewards_by_score,
        })
    }

    /// Creates a [`Self::TransactionDenyRulesCreate`] end-of-epoch transaction kind.
    pub fn new_transaction_deny_rules_create() -> Self {
        Self::TransactionDenyRulesCreate
    }

    /// Returns an iterator over the shared input objects required by this transaction kind.
    pub fn shared_input_objects(&self) -> impl Iterator<Item = SharedObjectReference> + '_ {
        match self {
            Self::ChangeEpoch(_)
            | Self::ChangeEpochV2(_)
            | Self::ChangeEpochV3(_)
            | Self::ChangeEpochV4(_) => {
                vec![SharedObjectReference::IOTA_SYSTEM_STATE_OBJ_MUTABLE].into_iter()
            }
            // The deny-rules object is created by this transaction, so there is no shared input to
            // reference yet.
            Self::TransactionDenyRulesCreate => vec![].into_iter(),
        }
    }
}

impl crate::TreeDisplay for EndOfEpochTransactionKind {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.enum_name("End of Epoch Transaction Kind");
        match self {
            Self::ChangeEpoch(v) => v.fmt_tree(w),
            Self::ChangeEpochV2(v) => v.fmt_tree(w),
            Self::ChangeEpochV3(v) => v.fmt_tree(w),
            Self::ChangeEpochV4(v) => v.fmt_tree(w),
            Self::TransactionDenyRulesCreate => w.header("Transaction Deny Rules Create"),
        }
    }
}

/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
#[non_exhaustive]
pub enum ConsensusDeterminedVersionAssignments {
    /// Canceled transaction version assignment.
    CanceledTransactions {
        #[cfg_attr(feature = "proptest", any(proptest::collection::size_range(0..=2).lift()))]
        canceled_transactions: Vec<CanceledTransaction>,
    },
}

impl ConsensusDeterminedVersionAssignments {
    crate::def_is!(CanceledTransactions);

    pub fn as_canceled_transactions(&self) -> &[CanceledTransaction] {
        let Self::CanceledTransactions {
            canceled_transactions,
        } = self;
        canceled_transactions
    }
}

impl crate::TreeDisplay for ConsensusDeterminedVersionAssignments {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.enum_name("Consensus Determined Version Assignments");
        match self {
            ConsensusDeterminedVersionAssignments::CanceledTransactions {
                canceled_transactions,
            } => {
                w.header("Canceled Transactions")?;
                w.children("Transactions", canceled_transactions, true)
            }
        }
    }
}

/// A transaction that was canceled
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct CanceledTransaction {
    pub digest: TransactionDigest,
    #[cfg_attr(feature = "proptest", any(proptest::collection::size_range(0..=2).lift()))]
    pub version_assignments: Vec<VersionAssignment>,
}

impl crate::TreeDisplay for CanceledTransaction {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Canceled Transaction")?;
        w.leaf("Digest", &self.digest, false)?;
        w.children("Version Assignments", &self.version_assignments, true)
    }
}

/// Object version assignment from consensus
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct VersionAssignment {
    pub object_id: ObjectId,
    pub version: Version,
}

impl VersionAssignment {
    /// Creates a [`VersionAssignment`].
    pub fn new(object_id: ObjectId, version: Version) -> Self {
        Self { object_id, version }
    }
}

impl crate::TreeDisplay for VersionAssignment {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Version Assignment")?;
        w.leaf("Object ID", &self.object_id, false)?;
        w.leaf("Version", &self.version, true)
    }
}

/// V1 of the consensus commit prologue system transaction
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct ConsensusCommitPrologueV1 {
    /// Epoch of the commit prologue transaction
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub epoch: u64,
    /// Consensus round of the commit
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub round: u64,
    /// The sub DAG index of the consensus commit. This field will be populated if there are
    /// multiple consensus commits per round.
    #[cfg_attr(
        feature = "serde",
        serde(with = "crate::_serde::OptionReadableDisplay")
    )]
    pub sub_dag_index: Option<u64>,
    /// Unix timestamp from consensus
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    #[cfg_attr(feature = "bcs-schema", bcs_schema(as_type = "u64"))]
    pub commit_timestamp_ms: CheckpointTimestamp,
    /// Digest of consensus output
    pub consensus_commit_digest: ConsensusCommitDigest,
    /// Stores consensus handler determined shared object version assignments.
    pub consensus_determined_version_assignments: ConsensusDeterminedVersionAssignments,
}

impl crate::TreeDisplay for ConsensusCommitPrologueV1 {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Consensus Commit Prologue V1")?;
        w.leaf("Epoch", &self.epoch, false)?;
        w.leaf("Round", &self.round, false)?;
        w.option_leaf("Sub DAG Index", &self.sub_dag_index, false)?;
        w.leaf("Commit Timestamp Ms", &self.commit_timestamp_ms, false)?;
        w.leaf(
            "Consensus Commit Digest",
            &self.consensus_commit_digest,
            false,
        )?;
        w.child(
            "Consensus Determined Version Assignments",
            &self.consensus_determined_version_assignments,
            true,
        )
    }
}

/// System transaction used to change the epoch
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct ChangeEpoch {
    /// The next (to become) epoch ID.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    #[cfg_attr(feature = "bcs-schema", bcs_schema(as_type = "u64"))]
    pub epoch: EpochId,
    /// The protocol version in effect in the new epoch.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    #[cfg_attr(feature = "bcs-schema", bcs_schema(as_type = "u64"))]
    pub protocol_version: ProtocolVersion,
    /// The total amount of gas charged for storage during the epoch.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub storage_charge: u64,
    /// The total amount of gas charged for computation during the epoch.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub computation_charge: u64,
    /// The amount of storage rebate refunded to the txn senders.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub storage_rebate: u64,
    /// The non-refundable storage fee.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub non_refundable_storage_fee: u64,
    /// Unix timestamp when epoch started
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub epoch_start_timestamp_ms: u64,
    /// System packages (specifically framework and move stdlib) that are written before the new
    /// epoch starts. This tracks framework upgrades on chain. When executing the ChangeEpoch txn,
    /// the validator must write out the modules below.  Modules are provided with the version they
    /// will be upgraded to, their modules in serialized form (which include their package ID), and
    /// a list of their transitive dependencies.
    #[cfg_attr(feature = "proptest", any(proptest::collection::size_range(0..=2).lift()))]
    pub system_packages: Vec<SystemPackage>,
}

impl crate::TreeDisplay for ChangeEpoch {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Change Epoch")?;
        w.leaf("Epoch", &self.epoch, false)?;
        w.leaf("Protocol Version", &self.protocol_version, false)?;
        w.leaf("Storage Charge", &self.storage_charge, false)?;
        w.leaf("Computation Charge", &self.computation_charge, false)?;
        w.leaf("Storage Rebate", &self.storage_rebate, false)?;
        w.leaf(
            "Non-Refundable Storage Fee",
            &self.non_refundable_storage_fee,
            false,
        )?;
        w.leaf(
            "Epoch Start Timestamp Ms",
            &self.epoch_start_timestamp_ms,
            false,
        )?;
        w.children("System Packages", &self.system_packages, true)
    }
}

/// System transaction used to change the epoch
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct ChangeEpochV2 {
    /// The next (to become) epoch ID.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    #[cfg_attr(feature = "bcs-schema", bcs_schema(as_type = "u64"))]
    pub epoch: EpochId,
    /// The protocol version in effect in the new epoch.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    #[cfg_attr(feature = "bcs-schema", bcs_schema(as_type = "u64"))]
    pub protocol_version: ProtocolVersion,
    /// The total amount of gas charged for storage during the epoch.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub storage_charge: u64,
    /// The total amount of gas charged for computation during the epoch.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub computation_charge: u64,
    /// The total amount of gas burned for computation during the epoch.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub computation_charge_burned: u64,
    /// The amount of storage rebate refunded to the txn senders.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub storage_rebate: u64,
    /// The non-refundable storage fee.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub non_refundable_storage_fee: u64,
    /// Unix timestamp when epoch started
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub epoch_start_timestamp_ms: u64,
    /// System packages (specifically framework and move stdlib) that are written before the new
    /// epoch starts. This tracks framework upgrades on chain. When executing the ChangeEpoch txn,
    /// the validator must write out the modules below.  Modules are provided with the version they
    /// will be upgraded to, their modules in serialized form (which include their package ID), and
    /// a list of their transitive dependencies.
    #[cfg_attr(feature = "proptest", any(proptest::collection::size_range(0..=2).lift()))]
    pub system_packages: Vec<SystemPackage>,
}

impl crate::TreeDisplay for ChangeEpochV2 {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Change Epoch V2")?;
        w.leaf("Epoch", &self.epoch, false)?;
        w.leaf("Protocol Version", &self.protocol_version, false)?;
        w.leaf("Storage Charge", &self.storage_charge, false)?;
        w.leaf("Computation Charge", &self.computation_charge, false)?;
        w.leaf(
            "Computation Charge Burned",
            &self.computation_charge_burned,
            false,
        )?;
        w.leaf("Storage Rebate", &self.storage_rebate, false)?;
        w.leaf(
            "Non-Refundable Storage Fee",
            &self.non_refundable_storage_fee,
            false,
        )?;
        w.leaf(
            "Epoch Start Timestamp Ms",
            &self.epoch_start_timestamp_ms,
            false,
        )?;
        w.children("System Packages", &self.system_packages, true)
    }
}

/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct ChangeEpochV3 {
    /// The next (to become) epoch ID.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    #[cfg_attr(feature = "bcs-schema", bcs_schema(as_type = "u64"))]
    pub epoch: EpochId,
    /// The protocol version in effect in the new epoch.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    #[cfg_attr(feature = "bcs-schema", bcs_schema(as_type = "u64"))]
    pub protocol_version: ProtocolVersion,
    /// The total amount of gas charged for storage during the epoch.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub storage_charge: u64,
    /// The total amount of gas charged for computation during the epoch.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub computation_charge: u64,
    /// The total amount of gas burned for computation during the epoch.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub computation_charge_burned: u64,
    /// The amount of storage rebate refunded to the txn senders.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub storage_rebate: u64,
    /// The non-refundable storage fee.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub non_refundable_storage_fee: u64,
    /// Unix timestamp when epoch started
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub epoch_start_timestamp_ms: u64,
    /// System packages (specifically framework and move stdlib) that are written before the new
    /// epoch starts. This tracks framework upgrades on chain. When executing the ChangeEpoch txn,
    /// the validator must write out the modules below.  Modules are provided with the version they
    /// will be upgraded to, their modules in serialized form (which include their package ID), and
    /// a list of their transitive dependencies.
    #[cfg_attr(feature = "proptest", any(proptest::collection::size_range(0..=2).lift()))]
    pub system_packages: Vec<SystemPackage>,
    /// Vector of active validator indices eligible to take part in committee selection because
    /// they support the new, target protocol version.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::VecReadableDisplay"))]
    pub eligible_active_validators: Vec<u64>,
}

impl crate::TreeDisplay for ChangeEpochV3 {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Change Epoch V3")?;
        w.leaf("Epoch", &self.epoch, false)?;
        w.leaf("Protocol Version", &self.protocol_version, false)?;
        w.leaf("Storage Charge", &self.storage_charge, false)?;
        w.leaf("Computation Charge", &self.computation_charge, false)?;
        w.leaf(
            "Computation Charge Burned",
            &self.computation_charge_burned,
            false,
        )?;
        w.leaf("Storage Rebate", &self.storage_rebate, false)?;
        w.leaf(
            "Non-Refundable Storage Fee",
            &self.non_refundable_storage_fee,
            false,
        )?;
        w.leaf(
            "Epoch Start Timestamp Ms",
            &self.epoch_start_timestamp_ms,
            false,
        )?;
        w.children("System Packages", &self.system_packages, false)?;
        w.leaves(
            "Eligible Active Validators",
            &self.eligible_active_validators,
            true,
        )
    }
}

/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct ChangeEpochV4 {
    /// The next (to become) epoch ID.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    #[cfg_attr(feature = "bcs-schema", bcs_schema(as_type = "u64"))]
    pub epoch: EpochId,
    /// The protocol version in effect in the new epoch.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    #[cfg_attr(feature = "bcs-schema", bcs_schema(as_type = "u64"))]
    pub protocol_version: ProtocolVersion,
    /// The total amount of gas charged for storage during the epoch.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub storage_charge: u64,
    /// The total amount of gas charged for computation during the epoch.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub computation_charge: u64,
    /// The total amount of gas burned for computation during the epoch.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub computation_charge_burned: u64,
    /// The amount of storage rebate refunded to the txn senders.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub storage_rebate: u64,
    /// The non-refundable storage fee.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub non_refundable_storage_fee: u64,
    /// Unix timestamp when epoch started
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::ReadableDisplay"))]
    pub epoch_start_timestamp_ms: u64,
    /// System packages (specifically framework and move stdlib) that are written before the new
    /// epoch starts. This tracks framework upgrades on chain. When executing the ChangeEpoch txn,
    /// the validator must write out the modules below.  Modules are provided with the version they
    /// will be upgraded to, their modules in serialized form (which include their package ID), and
    /// a list of their transitive dependencies.
    #[cfg_attr(feature = "proptest", any(proptest::collection::size_range(0..=2).lift()))]
    pub system_packages: Vec<SystemPackage>,
    /// Vector of active validator indices eligible to take part in committee selection because
    /// they support the new, target protocol version.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::VecReadableDisplay"))]
    pub eligible_active_validators: Vec<u64>,
    /// Vector of scores relative to the past epoch performance of each validator, ordered by the
    /// past epoch's validator index.
    #[cfg_attr(feature = "serde", serde(with = "crate::_serde::VecReadableDisplay"))]
    pub scores: Vec<u64>,
    /// Whether to adjust validator rewards based on score.
    pub adjust_rewards_by_score: bool,
}

impl crate::TreeDisplay for ChangeEpochV4 {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Change Epoch V4")?;
        w.leaf("Epoch", &self.epoch, false)?;
        w.leaf("Protocol Version", &self.protocol_version, false)?;
        w.leaf("Storage Charge", &self.storage_charge, false)?;
        w.leaf("Computation Charge", &self.computation_charge, false)?;
        w.leaf(
            "Computation Charge Burned",
            &self.computation_charge_burned,
            false,
        )?;
        w.leaf("Storage Rebate", &self.storage_rebate, false)?;
        w.leaf(
            "Non-Refundable Storage Fee",
            &self.non_refundable_storage_fee,
            false,
        )?;
        w.leaf(
            "Epoch Start Timestamp Ms",
            &self.epoch_start_timestamp_ms,
            false,
        )?;
        w.children("System Packages", &self.system_packages, false)?;
        w.leaves(
            "Eligible Active Validators",
            &self.eligible_active_validators,
            false,
        )?;
        w.leaves("Scores", &self.scores, false)?;
        w.leaf(
            "Adjust Rewards By Score",
            &self.adjust_rewards_by_score,
            true,
        )
    }
}

/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, derive_more::Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct SystemPackage {
    pub version: Version,
    #[cfg_attr(
        feature = "serde",
        serde(
            with = "::serde_with::As::<Vec<::serde_with::IfIsHumanReadable<crate::_serde::Base64Encoded, ::serde_with::Bytes>>>"
        )
    )]
    #[cfg_attr(feature = "proptest", any(proptest::collection::size_range(0..=2).lift()))]
    #[debug(
        "{:?}",
        modules
            .iter()
            .map(|m| <base64ct::Base64 as base64ct::Encoding>::encode_string(m))
            .collect::<Vec<_>>()
    )]
    pub modules: Vec<Vec<u8>>,
    pub dependencies: Vec<ObjectId>,
}

impl crate::TreeDisplay for SystemPackage {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("System Package")?;
        w.leaf("Version", &self.version, false)?;
        w.base64_leaves("Modules", &self.modules, false)?;
        w.leaves("Dependencies", &self.dependencies, true)
    }
}

/// The genesis transaction
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct GenesisTransaction {
    #[cfg_attr(feature = "proptest", any(proptest::collection::size_range(0..=2).lift()))]
    pub objects: Vec<GenesisObject>,
    #[cfg_attr(feature = "proptest", any(proptest::collection::size_range(0..=10).lift()))]
    pub events: Vec<Event>,
}

impl crate::TreeDisplay for GenesisTransaction {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Genesis Transaction")?;
        w.children("Objects", &self.objects, false)?;
        w.children("Events", &self.events, true)
    }
}

/// A user transaction
///
/// Contains a series of native commands and move calls where the results of one command can be used
/// in future commands.
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct ProgrammableTransaction {
    /// Input objects or primitive values
    #[cfg_attr(feature = "proptest", any(proptest::collection::size_range(0..=10).lift()))]
    pub inputs: Vec<Input>,
    /// The commands to be executed sequentially. A failure in any command will result in the
    /// failure of the entire transaction.
    #[cfg_attr(feature = "proptest", any(proptest::collection::size_range(0..=10).lift()))]
    pub commands: Vec<Command>,
}

impl crate::TreeDisplay for ProgrammableTransaction {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Programmable Transaction")?;
        w.children("Inputs", &self.inputs, false)?;
        w.children("Commands", &self.commands, true)
    }
}
/// An input to a user transaction
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, derive_more::Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(
    feature = "bcs-schema",
    derive(iota_bcs_schema::BcsSchema),
    bcs_schema(definition = "call-arg")
)]
#[non_exhaustive]
pub enum Input {
    /// A move value serialized as BCS.
    ///
    /// For normal operations this is required to be a move primitive type and not contain structs
    /// or objects.
    Pure(#[debug("{:?}", <base64ct::Base64 as base64ct::Encoding>::encode_string(_0))] Vec<u8>),
    /// A move object that is either immutable or address owned
    ImmutableOrOwned(ObjectReference),
    /// A move object whose owner is "Shared"
    Shared(SharedObjectReference),
    /// A move object that is attempted to be received in this transaction.
    // TODO add discussion around what receiving is
    Receiving(ObjectReference),
    /// A transaction this transaction depends on.
    ///
    /// The transaction is valid only once the named transaction executed successfully, in the
    /// current epoch, and no command may use this input.
    ///
    /// A validator authenticates a transaction against its current state. A transaction whose Move
    /// authenticator reads state that the named transaction writes is therefore admitted only once
    /// the named transaction has executed on that validator; until then it is rejected with a
    /// retriable error.
    #[cfg(feature = "unstable")]
    TransactionDependency(TransactionDigest),
}

impl Input {
    /// Shared `Input` for the IOTA system state object.
    pub const IOTA_SYSTEM_MUTABLE: Self = Self::Shared(SharedObjectReference {
        object_id: ObjectId::SYSTEM_STATE,
        initial_shared_version: Version::INITIAL_SHARED_VERSION,
        mutable: true,
    });

    /// Shared `Input` for the clock object.
    pub const CLOCK_IMMUTABLE: Self = Self::Shared(SharedObjectReference {
        object_id: ObjectId::CLOCK,
        initial_shared_version: Version::INITIAL_SHARED_VERSION,
        mutable: false,
    });

    /// Shared `Input` for the clock object.
    pub const CLOCK_MUTABLE: Self = Self::Shared(SharedObjectReference {
        object_id: ObjectId::CLOCK,
        initial_shared_version: Version::INITIAL_SHARED_VERSION,
        mutable: true,
    });

    crate::def_is_as_into_opt!(
        Pure(Vec<u8>),
        ImmutableOrOwned(ObjectReference),
        Shared(SharedObjectReference),
        Receiving(ObjectReference)
    );

    /// Create a `Pure` input from a BCS-serializable value.
    #[cfg(feature = "serde")]
    pub fn pure<T: serde::Serialize>(value: &T) -> Self {
        Self::Pure(bcs::to_bytes(value).expect("value should be serializable"))
    }

    /// Returns the object id referenced by this input, if any.
    ///
    /// Returns `None` for `Pure` and `TransactionDependency` inputs.
    pub fn opt_object_id(&self) -> Option<&ObjectId> {
        match self {
            Self::Pure { .. } => None,
            #[cfg(feature = "unstable")]
            Self::TransactionDependency(_) => None,
            Self::ImmutableOrOwned(obj_ref) | Self::Receiving(obj_ref) => Some(&obj_ref.object_id),
            Self::Shared(SharedObjectReference { object_id, .. }) => Some(object_id),
        }
    }

    /// Returns `true` if this input references a mutable shared object.
    pub fn is_mutable_shared(&self) -> bool {
        matches!(
            self,
            Self::Shared(SharedObjectReference { mutable: true, .. })
        )
    }

    /// Returns the [`ObjectReference`] if this is an `ImmutableOrOwned` or `Receiving` input.
    pub fn as_opt_object_ref(&self) -> Option<&ObjectReference> {
        match self {
            Self::ImmutableOrOwned(obj_ref) | Self::Receiving(obj_ref) => Some(obj_ref),
            _ => None,
        }
    }
}

#[cfg(feature = "unstable")]
impl Input {
    crate::def_is_as_into_opt!(TransactionDependency(TransactionDigest));
}

impl crate::TreeDisplay for Input {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.enum_name("Input");
        match self {
            Self::Pure(value) => {
                w.header("Pure")?;
                w.leaf("Value", &hex::encode(value), true)
            }
            Self::ImmutableOrOwned(obj_ref) => {
                w.header("Immutable Or Owned")?;
                w.inline_child(obj_ref)
            }
            Self::Shared(shared) => {
                w.header("Shared")?;
                w.inline_child(shared)
            }
            Self::Receiving(obj_ref) => {
                w.header("Receiving")?;
                w.inline_child(obj_ref)
            }
            #[cfg(feature = "unstable")]
            Self::TransactionDependency(digest) => {
                w.header("Transaction Dependency")?;
                w.leaf("Digest", digest, true)
            }
        }
    }
}

/// A shared object input to a programmable transaction
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
pub struct SharedObjectReference {
    pub object_id: ObjectId,
    pub initial_shared_version: Version,
    /// Controls whether the caller asks for a mutable reference to the shared object.
    pub mutable: bool,
}

impl SharedObjectReference {
    pub const IOTA_SYSTEM_STATE_OBJ_MUTABLE: Self = Self {
        object_id: ObjectId::SYSTEM_STATE,
        initial_shared_version: Version::INITIAL_SHARED_VERSION,
        mutable: true,
    };

    /// Creates a new shared object reference from the object's id, initial shared version, and
    /// mutability.
    pub const fn new(object_id: ObjectId, initial_shared_version: Version, mutable: bool) -> Self {
        Self {
            object_id,
            initial_shared_version,
            mutable,
        }
    }
}

impl crate::TreeDisplay for SharedObjectReference {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Shared Object Reference")?;
        w.leaf("Object ID", &self.object_id, false)?;
        w.leaf(
            "Initial Shared Version",
            &self.initial_shared_version,
            false,
        )?;
        w.leaf("Mutable", &self.mutable, true)
    }
}

/// A single command in a programmable transaction.
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
#[non_exhaustive]
pub enum Command {
    /// A call to either an entry or a public Move function
    MoveCall(MoveCall),
    /// `(Vec<forall T:key+store. T>, address)`
    /// It sends n-objects to the specified address. These objects must have store (public transfer)
    /// and either the previous owner must be an address or the object must be newly created.
    TransferObjects(TransferObjects),
    /// `(&mut Coin<T>, Vec<u64>)` -> `Vec<Coin<T>>`
    /// It splits off some amounts into a new coins with those amounts
    SplitCoins(SplitCoins),
    /// `(&mut Coin<T>, Vec<Coin<T>>)`
    /// It merges n-coins into the first coin
    MergeCoins(MergeCoins),
    /// Publishes a Move package. It takes the package bytes and a list of the package's transitive
    /// dependencies to link against on-chain.
    Publish(Publish),
    /// `forall T: Vec<T> -> vector<T>`
    /// Given n-values of the same type, it constructs a vector. For non objects or an empty vector,
    /// the type tag must be specified.
    MakeMoveVector(MakeMoveVector),
    /// Upgrades a Move package
    /// Takes (in order):
    /// 1. A vector of serialized modules for the package.
    /// 2. A vector of object ids for the transitive dependencies of the new package.
    /// 3. The object ID of the package being upgraded.
    /// 4. An argument holding the `UpgradeTicket` that must have been produced from an earlier
    ///    command in the same programmable transaction.
    Upgrade(Upgrade),
}

impl Command {
    crate::def_is_as_into_opt!(
        MoveCall,
        TransferObjects,
        SplitCoins,
        MergeCoins,
        Publish,
        MakeMoveVector,
        Upgrade,
    );

    /// Create a command to call a Move function.
    pub fn new_move_call(
        package: ObjectId,
        module: Identifier,
        function: Identifier,
        type_arguments: Vec<TypeTag>,
        arguments: Vec<Argument>,
    ) -> Self {
        Command::MoveCall(MoveCall {
            package,
            module,
            function,
            type_arguments,
            arguments,
        })
    }

    /// Create a command to transfer objects to an address.
    pub fn new_transfer_objects(objects: Vec<Argument>, address: Argument) -> Self {
        Command::TransferObjects(TransferObjects { objects, address })
    }

    /// Create a command to split a coin into multiple coins by amounts.
    pub fn new_split_coins(coin: Argument, amounts: Vec<Argument>) -> Self {
        Command::SplitCoins(SplitCoins { coin, amounts })
    }

    /// Create a command to merge multiple coins into one.
    pub fn new_merge_coins(coin: Argument, coins_to_merge: Vec<Argument>) -> Self {
        Command::MergeCoins(MergeCoins {
            coin,
            coins_to_merge,
        })
    }

    /// Create a command to publish a new Move package.
    pub fn new_publish(modules: Vec<Vec<u8>>, dependencies: Vec<ObjectId>) -> Self {
        Command::Publish(Publish {
            modules,
            dependencies,
        })
    }

    /// Create a command to construct a Move vector from elements.
    pub fn new_make_move_vector(type_tag: Option<TypeTag>, elements: Vec<Argument>) -> Self {
        Command::MakeMoveVector(MakeMoveVector { type_tag, elements })
    }

    /// Create a command to upgrade an existing Move package.
    pub fn new_upgrade(
        modules: Vec<Vec<u8>>,
        dependencies: Vec<ObjectId>,
        package: ObjectId,
        ticket: Argument,
    ) -> Self {
        Command::Upgrade(Upgrade {
            modules,
            dependencies,
            package,
            ticket,
        })
    }
}

impl crate::TreeDisplay for Command {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.enum_name("Command");
        match self {
            Self::MoveCall(v) => v.fmt_tree(w),
            Self::TransferObjects(v) => v.fmt_tree(w),
            Self::SplitCoins(v) => v.fmt_tree(w),
            Self::MergeCoins(v) => v.fmt_tree(w),
            Self::Publish(v) => v.fmt_tree(w),
            Self::MakeMoveVector(v) => v.fmt_tree(w),
            Self::Upgrade(v) => v.fmt_tree(w),
        }
    }
}

/// Command to transfer ownership of a set of objects to an address
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct TransferObjects {
    /// Set of objects to transfer
    #[cfg_attr(feature = "proptest", any(proptest::collection::size_range(0..=2).lift()))]
    pub objects: Vec<Argument>,
    /// The address to transfer ownership to
    pub address: Argument,
}

impl crate::TreeDisplay for TransferObjects {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Transfer Objects")?;
        w.leaves("Objects", &self.objects, false)?;
        w.leaf("Address", &self.address, true)
    }
}

/// Command to split a single coin object into multiple coins
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct SplitCoins {
    /// The coin to split
    pub coin: Argument,
    /// The amounts to split off
    #[cfg_attr(feature = "proptest", any(proptest::collection::size_range(0..=2).lift()))]
    pub amounts: Vec<Argument>,
}

impl crate::TreeDisplay for SplitCoins {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Split Coins")?;
        w.leaf("Coin", &self.coin, false)?;
        w.leaves("Amounts", &self.amounts, true)
    }
}

/// Command to merge multiple coins of the same type into a single coin
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct MergeCoins {
    /// Coin to merge coins into
    pub coin: Argument,
    /// Set of coins to merge into `coin`
    ///
    /// All listed coins must be of the same type and be the same type as `coin`
    #[cfg_attr(feature = "proptest", any(proptest::collection::size_range(0..=2).lift()))]
    pub coins_to_merge: Vec<Argument>,
}

impl crate::TreeDisplay for MergeCoins {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Merge Coins")?;
        w.leaf("Coin", &self.coin, false)?;
        w.leaves("Coins To Merge", &self.coins_to_merge, true)
    }
}

/// Command to publish a new move package
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, derive_more::Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct Publish {
    /// The serialized move modules
    #[cfg_attr(
        feature = "serde",
        serde(
            with = "::serde_with::As::<Vec<::serde_with::IfIsHumanReadable<crate::_serde::Base64Encoded, ::serde_with::Bytes>>>"
        )
    )]
    #[debug(
        "{:?}",
        modules
            .iter()
            .map(|m| <base64ct::Base64 as base64ct::Encoding>::encode_string(m))
            .collect::<Vec<_>>()
    )]
    pub modules: Vec<Vec<u8>>,
    /// Set of packages that the to-be published package depends on
    pub dependencies: Vec<ObjectId>,
}

impl crate::TreeDisplay for Publish {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Publish")?;
        w.base64_leaves("Modules", &self.modules, false)?;
        w.leaves("Dependencies", &self.dependencies, true)
    }
}

/// Command to build a move vector out of a set of individual elements
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct MakeMoveVector {
    /// Type of the individual elements
    ///
    /// This is required to be set when the type can't be inferred, for example when the set of
    /// provided arguments are all pure input values.
    #[cfg_attr(feature = "serde", serde(rename = "type"))]
    pub type_tag: Option<TypeTag>,
    /// The set individual elements to build the vector with
    #[cfg_attr(feature = "proptest", any(proptest::collection::size_range(0..=2).lift()))]
    pub elements: Vec<Argument>,
}

impl crate::TreeDisplay for MakeMoveVector {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Make Move Vector")?;
        w.option_leaf("Type Tag", &self.type_tag, false)?;
        w.leaves("Elements", &self.elements, true)
    }
}

/// Command to upgrade an already published package
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, derive_more::Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct Upgrade {
    /// The serialized move modules
    #[cfg_attr(
        feature = "serde",
        serde(
            with = "::serde_with::As::<Vec<::serde_with::IfIsHumanReadable<crate::_serde::Base64Encoded, ::serde_with::Bytes>>>"
        )
    )]
    #[debug(
        "{:?}",
        modules
            .iter()
            .map(|m| <base64ct::Base64 as base64ct::Encoding>::encode_string(m))
            .collect::<Vec<_>>()
    )]
    pub modules: Vec<Vec<u8>>,
    /// Set of packages that the to-be published package depends on
    pub dependencies: Vec<ObjectId>,
    /// Package id of the package to upgrade
    pub package: ObjectId,
    /// Ticket authorizing the upgrade
    pub ticket: Argument,
}

impl crate::TreeDisplay for Upgrade {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Upgrade")?;
        w.base64_leaves("Modules", &self.modules, false)?;
        w.leaves("Dependencies", &self.dependencies, false)?;
        w.leaf("Package", &self.package, false)?;
        w.leaf("Ticket", &self.ticket, true)
    }
}

/// An argument to a programmable transaction command
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
#[non_exhaustive]
pub enum Argument {
    /// The gas coin. The gas coin can only be used by-ref, except for with `TransferObjects`, which
    /// can use it by-value.
    Gas,
    /// One of the input objects or primitive values (from `ProgrammableTransaction` inputs)
    Input(u16),
    /// The result of another command (from `ProgrammableTransaction` commands)
    Result(u16),
    /// Like a `Result` but it accesses a nested result. Currently, the only usage of this is to
    /// access a value from a Move call with multiple return values.
    // (command index, subresult index)
    NestedResult(u16, u16),
}

impl std::fmt::Display for Argument {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Argument::Gas => write!(f, "Gas"),
            Argument::Input(i) => write!(f, "Input({i})"),
            Argument::Result(i) => write!(f, "Result({i})"),
            Argument::NestedResult(i, j) => write!(f, "NestedResult({i}, {j})"),
        }
    }
}

impl Argument {
    crate::def_is!(Gas, Input, Result, NestedResult);

    pub fn as_opt_input(&self) -> Option<u16> {
        if let Self::Input(idx) = self {
            Some(*idx)
        } else {
            None
        }
    }

    pub fn as_input(&self) -> u16 {
        self.as_opt_input().expect("not an input")
    }

    pub fn as_opt_result(&self) -> Option<u16> {
        if let Self::Result(idx) = self {
            Some(*idx)
        } else {
            None
        }
    }

    pub fn as_result(&self) -> u16 {
        self.as_opt_result().expect("not a result")
    }

    pub fn as_opt_nested_result(&self) -> Option<(u16, u16)> {
        if let Self::NestedResult(idx0, idx1) = self {
            Some((*idx0, *idx1))
        } else {
            None
        }
    }

    pub fn as_nested_result(&self) -> (u16, u16) {
        self.as_opt_nested_result().expect("not a nested result")
    }

    /// Get the nested result for this result at the given index. Returns None if this is not a
    /// Result.
    pub fn nested_result(&self, ix: u16) -> Option<Argument> {
        match self {
            Argument::Result(i) => Some(Argument::NestedResult(*i, ix)),
            _ => None,
        }
    }
}

/// Command to call a move function
///
/// Functions that can be called by a `MoveCall` command are those that have a function signature
/// that is either `entry` or `public` (which don't have a reference return type).
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct MoveCall {
    /// The package containing the module and function.
    pub package: ObjectId,
    /// The specific module in the package containing the function.
    ///
    /// This name is not validated when the command is deserialized from BCS, so it may not be a
    /// valid Move identifier.
    #[cfg_attr(
        feature = "serde",
        serde(deserialize_with = "serialization::deserialize_ident_unchecked")
    )]
    pub module: Identifier,
    /// The function to be called.
    pub function: Identifier,
    /// The type arguments to the function.
    #[cfg_attr(feature = "proptest", any(proptest::collection::size_range(0..=2).lift()))]
    pub type_arguments: Vec<TypeTag>,
    /// The arguments to the function.
    #[cfg_attr(feature = "proptest", any(proptest::collection::size_range(0..=2).lift()))]
    pub arguments: Vec<Argument>,
}

impl crate::TreeDisplay for MoveCall {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Move Call")?;
        w.leaf("Package", &self.package, false)?;
        w.leaf("Module", &self.module, false)?;
        w.leaf("Function", &self.function, false)?;
        w.leaves("Type Arguments", &self.type_arguments, false)?;
        w.leaves("Arguments", &self.arguments, true)
    }
}

/// A transaction that claims the sender's address, creating an account object whose id is that
/// address.
///
/// The address must be derivable from the public key in the claim, and can be claimed only once.
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[cfg(feature = "unstable")]
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct ClaimAccountTransaction {
    /// The type of account to create, and the parameters it is created with.
    pub kind: AccountClaimKind,
}

#[cfg(feature = "unstable")]
impl ClaimAccountTransaction {
    /// Creates a [`ClaimAccountTransaction`] that claims a `SmartAccount`.
    pub fn new_smart_account(claim: SmartAccountClaim) -> Self {
        Self {
            kind: AccountClaimKind::SmartAccount(claim),
        }
    }
}

/// The type of account created by a [`ClaimAccountTransaction`].
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[cfg(feature = "unstable")]
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
#[non_exhaustive]
pub enum AccountClaimKind {
    /// Create an `iota::smart_account::SmartAccount` for the claimed address.
    SmartAccount(SmartAccountClaim),
}

#[cfg(feature = "unstable")]
impl AccountClaimKind {
    crate::def_is_as_into_opt!(SmartAccount(SmartAccountClaim));
}

/// Parameters for claiming an `iota::smart_account::SmartAccount`.
///
/// The account is authenticated by the built-in authenticator for the claimed key's signature
/// scheme, so its owner keeps signing transactions with the same key after the claim.
///
/// The key is carried as a scheme flag plus raw bytes rather than as a [`PublicKey`], so that every
/// scheme the framework accepts can be expressed, including `MultiSig`. Both are validated on
/// chain.
///
/// # BCS
///
/// The BCS serialized form of this type is specified in
/// [`bcs-schema.abnf`](https://github.com/iotaledger/iota-rust-sdk/blob/develop/crates/iota-sdk-types/bcs-schema.abnf).
#[cfg(feature = "unstable")]
#[derive(Clone, derive_more::Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "proptest", derive(test_strategy::Arbitrary))]
#[cfg_attr(feature = "bcs-schema", derive(iota_bcs_schema::BcsSchema))]
pub struct SmartAccountClaim {
    /// Signature-scheme flag of the public key for the address being claimed: `0x00` Ed25519,
    /// `0x01` Secp256k1, `0x02` Secp256r1, `0x03` MultiSig or `0x06` Passkey.
    pub public_key_scheme: u8,
    /// Raw public key bytes, without the scheme flag prefix. For `MultiSig` this is a BCS-encoded
    /// multisig committee.
    ///
    /// The transaction is rejected unless the scheme and these bytes derive the transaction
    /// sender's address.
    #[cfg_attr(
        feature = "serde",
        serde(with = "crate::_serde::ReadableBase64Encoded")
    )]
    #[debug("{:?}", <base64ct::Base64 as base64ct::Encoding>::encode_string(public_key_raw_bytes))]
    pub public_key_raw_bytes: Vec<u8>,
}

#[cfg(feature = "unstable")]
impl SmartAccountClaim {
    /// Creates a claim of the address derived from `public_key`, which is the address a transaction
    /// signed by the corresponding private key is sent from.
    pub fn new(public_key: &PublicKey) -> Self {
        Self::new_unchecked(public_key.scheme(), public_key.as_ref().to_vec())
    }

    /// Creates a claim of the address derived from `committee`, which is the address a transaction
    /// signed by that committee is sent from.
    ///
    /// The committee is carried BCS encoded, the form the chain decodes it from.
    #[cfg(feature = "serde")]
    pub fn new_multisig(committee: &crate::MultisigCommittee) -> Self {
        Self::new_unchecked(
            SignatureScheme::Multisig,
            bcs::to_bytes(committee).expect("bcs serialization failed"),
        )
    }

    /// Creates a claim of the address derived from the public key described by `scheme` and
    /// `public_key_raw_bytes`, without checking that the two describe a key at all.
    fn new_unchecked(scheme: SignatureScheme, public_key_raw_bytes: Vec<u8>) -> Self {
        Self {
            public_key_scheme: scheme.to_u8(),
            public_key_raw_bytes,
        }
    }

    /// The signature scheme of the claimed public key.
    ///
    /// Returns an error if [`Self::public_key_scheme`] is not a known scheme flag, which is
    /// possible for a claim that was deserialized rather than built through one of the
    /// constructors.
    pub fn signature_scheme(&self) -> Result<SignatureScheme, SignatureSchemeError> {
        SignatureScheme::from_byte(self.public_key_scheme)
    }
}

#[cfg(feature = "unstable")]
impl crate::TreeDisplay for ClaimAccountTransaction {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Claim Account Transaction")?;
        w.child("Kind", &self.kind, true)
    }
}

#[cfg(feature = "unstable")]
impl crate::TreeDisplay for AccountClaimKind {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.enum_name("Account Claim Kind");
        match self {
            Self::SmartAccount(claim) => {
                w.header("Smart Account")?;
                w.inline_child(claim)
            }
        }
    }
}

#[cfg(feature = "unstable")]
impl crate::TreeDisplay for SmartAccountClaim {
    fn fmt_tree(&self, w: &mut crate::TreeWriter<'_, '_>) -> std::fmt::Result {
        w.header("Smart Account Claim")?;
        w.leaf("Public Key Scheme", &self.public_key_scheme, false)?;
        w.leaf(
            "Public Key Raw Bytes",
            &hex::encode(&self.public_key_raw_bytes),
            true,
        )
    }
}

crate::impl_tree_display!(
    Transaction,
    DenyRuleSet,
    TransactionDenyRulesUpdate,
    TransactionV1,
    SignedTransaction,
    GasPayment,
    RandomnessStateUpdate,
    TransactionKind,
    EndOfEpochTransactionKind,
    ConsensusDeterminedVersionAssignments,
    CanceledTransaction,
    VersionAssignment,
    ConsensusCommitPrologueV1,
    ChangeEpoch,
    ChangeEpochV2,
    ChangeEpochV3,
    ChangeEpochV4,
    SystemPackage,
    GenesisTransaction,
    ProgrammableTransaction,
    SharedObjectReference,
    Input,
    Command,
    TransferObjects,
    SplitCoins,
    MergeCoins,
    Publish,
    MakeMoveVector,
    Upgrade,
    MoveCall,
);

#[cfg(feature = "unstable")]
crate::impl_tree_display!(
    ClaimAccountTransaction,
    AccountClaimKind,
    SmartAccountClaim,
    DenyRuleSetKind,
    DenyRuleSetV2,
    TransactionDenyRulesUpdateV2,
    TransactionDenyRulesUpdateV2Kind,
);

#[cfg(all(test, feature = "unstable"))]
mod tests {
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;
    use crate::{Ed25519PublicKey, PasskeyPublicKey, Secp256r1PublicKey};

    /// The default rule set denies nothing and is at the latest version.
    #[test]
    fn deny_rule_set_kind_default_is_empty_latest() {
        assert_eq!(
            DenyRuleSetKind::default(),
            DenyRuleSetKind::V2(LatestDenyRuleSet::default())
        );
    }

    #[test]
    fn new_from_ed25519_public_key() {
        let public_key = Ed25519PublicKey::new([1; Ed25519PublicKey::LENGTH]);
        let claim = SmartAccountClaim::new(&PublicKey::Ed25519(public_key));

        assert_eq!(claim.public_key_scheme, 0x00);
        assert_eq!(claim.public_key_raw_bytes, public_key.bytes().as_slice());
        assert_eq!(claim.signature_scheme().unwrap(), SignatureScheme::Ed25519);
    }

    #[test]
    fn new_from_passkey_public_key() {
        let secp256r1 = Secp256r1PublicKey::new([2; Secp256r1PublicKey::LENGTH]);
        let claim = SmartAccountClaim::new(&PublicKey::Passkey(PasskeyPublicKey::new(secp256r1)));

        // A passkey is claimed by the secp256r1 key it wraps, under the passkey scheme flag,
        // matching `PasskeyPublicKey::derive_address`.
        assert_eq!(claim.public_key_scheme, 0x06);
        assert_eq!(claim.public_key_raw_bytes, secp256r1.bytes().as_slice());
        assert_eq!(
            claim.signature_scheme().unwrap(),
            SignatureScheme::PasskeyAuthenticator
        );
    }

    #[test]
    fn signature_scheme_rejects_unknown_flag() {
        let claim = SmartAccountClaim {
            // `0x05` is the flag of the removed zklogin authenticator.
            public_key_scheme: 0x05,
            public_key_raw_bytes: vec![0; 32],
        };

        assert!(claim.signature_scheme().is_err());
    }

    #[cfg(feature = "serde")]
    #[test]
    fn new_multisig_encodes_committee() {
        use crate::{MultisigCommittee, MultisigMember};

        let committee = MultisigCommittee::new(
            vec![MultisigMember::new(
                Ed25519PublicKey::new([3; Ed25519PublicKey::LENGTH]),
                1,
            )],
            1,
        )
        .unwrap();
        let claim = SmartAccountClaim::new_multisig(&committee);

        assert_eq!(claim.public_key_scheme, 0x03);
        assert_eq!(claim.signature_scheme().unwrap(), SignatureScheme::Multisig);
        // The chain decodes the raw bytes as a multisig committee.
        let decoded = bcs::from_bytes::<MultisigCommittee>(&claim.public_key_raw_bytes).unwrap();
        assert_eq!(decoded.threshold(), committee.threshold());
        assert_eq!(decoded.members().len(), committee.members().len());
    }
}
