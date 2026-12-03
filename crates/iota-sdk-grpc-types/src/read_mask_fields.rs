// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Typed read mask field paths and per-endpoint mask types.
//!
//! Each endpoint has a typed namespace (e.g. [`ObjectField`]) whose associated constants identify
//! the fields the server can return, and a matching per-endpoint mask type (e.g.
//! [`ObjectReadMask`]) that the client's `read_mask` setter accepts. Without the setter the
//! endpoint's default mask is used; otherwise build a mask from a single field, a slice, an array,
//! or an owned vec of the matching kind, and conversion happens automatically:
//!
//! ```ignore
//! use iota_sdk_grpc_types::read_mask_fields::ObjectField;
//!
//! // Default mask.
//! client.objects([id]).await?;
//!
//! // A single field.
//! client.objects([id]).read_mask(ObjectField::BCS).await?;
//!
//! // Multiple fields.
//! client
//!     .objects([id])
//!     .read_mask([ObjectField::REFERENCE, ObjectField::BCS])
//!     .await?;
//! ```
//!
//! Mixing the wrong field type with the wrong endpoint is a compile error.
//!
//! # Server-rendered fields
//!
//! The server-rendered fields (`json`, `display`, `json_name`, `json_contents`, and command-output
//! `json`) require Move type-layout resolution on the node (and `display` a display-index lookup),
//! so they are populated **only when named explicitly by their leaf path**. A parent path, an `ALL`
//! wildcard, or the `*` wildcard does **not** include them.
//!
//! A leaf may be requested on its own or alongside a parent — both are kept, so `[OUTPUT_OBJECTS,
//! OUTPUT_OBJECTS_JSON]` selects every output-object field *and* the rendered `json`. (The leaf is
//! preserved by [`field_mask_normalize`] /
//! [`field::SERVER_RENDERED_FIELD_NAMES`](crate::field::SERVER_RENDERED_FIELD_NAMES) rather than
//! being collapsed into the parent.)

use std::borrow::Cow;

use crate::{
    field_mask_normalize,
    read_masks::{
        EXECUTE_TRANSACTIONS_READ_MASK, GET_CHECKPOINT_READ_MASK, GET_EPOCH_READ_MASK,
        GET_OBJECTS_READ_MASK, GET_SERVICE_INFO_READ_MASK, GET_TRANSACTIONS_READ_MASK,
        LIST_DYNAMIC_FIELDS_READ_MASK, LIST_OWNED_OBJECTS_READ_MASK,
        SIMULATE_TRANSACTIONS_READ_MASK, VIEW_FUNCTION_CALLS_READ_MASK,
    },
};

/// Conversion into an endpoint-scoped read mask.
///
/// This is the bound used by the client's `read_mask` setters. It is implemented for everything
/// convertible into the endpoint's mask type: the mask itself (e.g. `ObjectReadMask::default()` for
/// the endpoint default), a field constant of the matching field namespace (e.g.
/// [`ObjectField::BCS`]), arrays/slices/`Vec`s of such fields, and raw `&'static str`/`String`
/// field paths.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a valid read mask for this endpoint",
    label = "expected a value convertible into `{M}`",
    note = "accepted: `{M}` itself (e.g. `{M}::default()` for the endpoint default), \
            a field constant of the matching field namespace, an array/slice/`Vec` \
            of such fields, or a `&str`/`String` field path"
)]
pub trait IntoReadMask<M> {
    /// Convert `self` into the endpoint's read mask type.
    fn into_read_mask(self) -> M;
}

// =============================================================================
// Macros
// =============================================================================

macro_rules! define_field_paths {
    (
        $(#[$attr:meta])*
        pub struct $name:ident {
            $(
                $(#[$variant_attr:meta])*
                $variant:ident = $path:expr
            ),* $(,)?
        }
    ) => {
        $(#[$attr])*
        #[derive(Clone, Debug, Eq, Hash, PartialEq)]
        pub struct $name(Cow<'static, str>);

        impl $name {
            $(
                $(#[$variant_attr])*
                pub const $variant: Self = Self(Cow::Borrowed($path));
            )*

            /// Construct from a custom field path (escape hatch for paths not covered by the named
            /// constants).
            pub fn custom(path: impl Into<Cow<'static, str>>) -> Self {
                Self(path.into())
            }

            /// The underlying field path string.
            pub const fn as_str(&self) -> &str {
                match &self.0 {
                    Cow::Borrowed(s) => s,
                    Cow::Owned(s) => s.as_str(),
                }
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl PartialEq<str> for $name {
            fn eq(&self, other: &str) -> bool {
                self.0 == other
            }
        }

        impl PartialEq<&str> for $name {
            fn eq(&self, other: &&str) -> bool {
                self.0 == *other
            }
        }
    };
}

macro_rules! define_scoped_read_mask {
    (
        $(#[$attr:meta])*
        pub struct $mask:ident from $field:ident default $default:expr;
    ) => {
        $(#[$attr])*
        #[derive(Clone, Debug, Eq, Hash, PartialEq)]
        pub struct $mask(Cow<'static, str>);

        impl $mask {
            /// The underlying comma-separated field mask string.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl Default for $mask {
            fn default() -> Self {
                Self::from($default)
            }
        }

        impl AsRef<str> for $mask {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl From<$field> for $mask {
            fn from(field: $field) -> Self {
                Self(field.0)
            }
        }

        impl From<&'static str> for $mask {
            /// Escape hatch — build the mask from a raw comma-separated path string (e.g. one of
            /// the pre-computed [`read_masks`](crate::read_masks) constants). Prefer passing typed
            /// field constants when possible.
            fn from(s: &'static str) -> Self {
                Self(Cow::Borrowed(s))
            }
        }

        impl From<String> for $mask {
            /// Escape hatch — build the mask from a raw comma-separated path string. Prefer passing
            /// typed field constants when possible.
            fn from(s: String) -> Self {
                Self(Cow::Owned(s))
            }
        }

        impl From<&$field> for $mask {
            fn from(field: &$field) -> Self {
                Self(field.0.clone())
            }
        }

        impl From<&[$field]> for $mask {
            fn from(fields: &[$field]) -> Self {
                let joined = fields
                    .iter()
                    .map(|f| f.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                Self(Cow::Owned(field_mask_normalize(&joined)))
            }
        }

        impl<const N: usize> From<&[$field; N]> for $mask {
            fn from(fields: &[$field; N]) -> Self {
                Self::from(fields.as_slice())
            }
        }

        impl<const N: usize> From<[$field; N]> for $mask {
            fn from(fields: [$field; N]) -> Self {
                Self::from(fields.as_slice())
            }
        }

        impl From<Vec<$field>> for $mask {
            fn from(fields: Vec<$field>) -> Self {
                Self::from(fields.as_slice())
            }
        }

        impl From<$mask> for ::prost_types::FieldMask {
            fn from(mask: $mask) -> Self {
                use crate::field::FieldMaskUtil;
                ::prost_types::FieldMask::from_str(mask.as_str())
            }
        }

        // `IntoReadMask` impls are enumerated (instead of blanket-implemented over `Into<$mask>`)
        // so that an invalid argument has *no* candidate impl, which lets the trait's
        // `on_unimplemented` diagnostic fire.
        impl_into_read_mask!($mask: $mask, $field, &$field, &[$field], Vec<$field>, &'static str, String);

        impl<const N: usize> IntoReadMask<$mask> for [$field; N] {
            fn into_read_mask(self) -> $mask {
                self.into()
            }
        }

        impl<const N: usize> IntoReadMask<$mask> for &[$field; N] {
            fn into_read_mask(self) -> $mask {
                self.into()
            }
        }

        impl PartialEq<str> for $mask {
            fn eq(&self, other: &str) -> bool {
                self.0 == other
            }
        }

        impl PartialEq<&str> for $mask {
            fn eq(&self, other: &&str) -> bool {
                self.0 == *other
            }
        }
    };
}

macro_rules! impl_into_read_mask {
    ($mask:ident: $($ty:ty),* $(,)?) => {
        $(
            impl IntoReadMask<$mask> for $ty {
                fn into_read_mask(self) -> $mask {
                    self.into()
                }
            }
        )*
    };
}

// =============================================================================
// get_objects
// =============================================================================

define_field_paths! {
    /// Field paths for `get_objects`.
    pub struct ObjectField {
        /// Wildcard — request all object fields except the server-rendered `json`/`display`, which
        /// must be named explicitly (see the module docs).
        ALL = "*",
        /// Object reference (object_id, version, digest).
        REFERENCE = "reference",
        /// The object ID.
        REFERENCE_OBJECT_ID = "reference.object_id",
        /// The object version.
        REFERENCE_VERSION = "reference.version",
        /// The object content digest.
        REFERENCE_DIGEST = "reference.digest",
        /// The full BCS-encoded object.
        BCS = "bcs",
        /// JSON rendering of the object's Move contents.
        JSON = "json",
        /// Rendering of the object's on-chain Display template.
        DISPLAY = "display",
    }
}

define_scoped_read_mask! {
    /// Scoped read mask for `objects` / `objects_with_versions`.
    pub struct ObjectReadMask from ObjectField default GET_OBJECTS_READ_MASK;
}

// =============================================================================
// list_owned_objects
// =============================================================================

define_field_paths! {
    /// Field paths for `list_owned_objects`, `list_smart_accounts_by_key` and `coins`.
    pub struct OwnedObjectField {
        /// Wildcard — request all fields except the server-rendered ones this message has, which
        /// must be named explicitly (see the module docs).
        ALL = "*",
        /// Object reference (object_id, version, digest).
        REFERENCE = "reference",
        /// The object ID.
        REFERENCE_OBJECT_ID = "reference.object_id",
        /// The object version.
        REFERENCE_VERSION = "reference.version",
        /// The object content digest.
        REFERENCE_DIGEST = "reference.digest",
        /// The full BCS-encoded object.
        BCS = "bcs",
        /// JSON rendering of the object's Move contents.
        JSON = "json",
        /// Rendering of the object's on-chain Display template.
        DISPLAY = "display",
    }
}

define_scoped_read_mask! {
    /// Scoped read mask for `list_owned_objects`, `list_smart_accounts_by_key` and `coins`.
    pub struct OwnedObjectReadMask from OwnedObjectField default LIST_OWNED_OBJECTS_READ_MASK;
}

// =============================================================================
// get_transactions / execute_transaction
// =============================================================================

define_field_paths! {
    /// Field paths for `get_transactions` and `execute_transaction(s)`.
    pub struct TransactionField {
        /// Wildcard — request all fields except the server-rendered ones this message has, which
        /// must be named explicitly (see the module docs).
        ALL = "*",
        /// Transaction data (all sub-fields).
        TRANSACTION = "transaction",
        /// The transaction digest.
        TRANSACTION_DIGEST = "transaction.digest",
        /// The full BCS-encoded transaction.
        TRANSACTION_BCS = "transaction.bcs",
        /// User signatures (all sub-fields).
        SIGNATURES = "signatures",
        /// The full BCS-encoded signatures.
        SIGNATURES_BCS = "signatures.bcs",
        /// Transaction effects (all sub-fields).
        EFFECTS = "effects",
        /// The effects digest.
        EFFECTS_DIGEST = "effects.digest",
        /// The full BCS-encoded effects.
        EFFECTS_BCS = "effects.bcs",
        /// Transaction events (all sub-fields except the server-rendered `json_contents`).
        EVENTS = "events",
        /// The events digest.
        EVENTS_DIGEST = "events.digest",
        /// Individual events (all sub-fields except the server-rendered `json_contents`).
        EVENTS_EVENTS = "events.events",
        /// Full BCS-encoded event.
        EVENTS_EVENTS_BCS = "events.events.bcs",
        /// The ID of the package that emitted the event.
        EVENTS_EVENTS_PACKAGE_ID = "events.events.package_id",
        /// The module that emitted the event.
        EVENTS_EVENTS_MODULE = "events.events.module",
        /// The sender that triggered the event.
        EVENTS_EVENTS_SENDER = "events.events.sender",
        /// The type of the event.
        EVENTS_EVENTS_EVENT_TYPE = "events.events.event_type",
        /// The full BCS-encoded contents of the event.
        EVENTS_EVENTS_BCS_CONTENTS = "events.events.bcs_contents",
        /// The JSON-encoded contents of the event.
        EVENTS_EVENTS_JSON_CONTENTS = "events.events.json_contents",
        /// Checkpoint sequence number that included the transaction.
        CHECKPOINT = "checkpoint",
        /// Timestamp of the checkpoint that included the transaction.
        TIMESTAMP = "timestamp",
        /// Input objects (all sub-fields except the server-rendered `json`/`display`).
        INPUT_OBJECTS = "input_objects",
        /// Input object reference (object_id, version, digest).
        INPUT_OBJECTS_REFERENCE = "input_objects.reference",
        /// Input object ID.
        INPUT_OBJECTS_REFERENCE_OBJECT_ID = "input_objects.reference.object_id",
        /// Input object version.
        INPUT_OBJECTS_REFERENCE_VERSION = "input_objects.reference.version",
        /// Input object digest.
        INPUT_OBJECTS_REFERENCE_DIGEST = "input_objects.reference.digest",
        /// The full BCS-encoded input object.
        INPUT_OBJECTS_BCS = "input_objects.bcs",
        /// JSON rendering of the input object's Move contents.
        INPUT_OBJECTS_JSON = "input_objects.json",
        /// Rendering of the input object's on-chain Display template.
        INPUT_OBJECTS_DISPLAY = "input_objects.display",
        /// Output objects (all sub-fields except the server-rendered `json`/`display`).
        OUTPUT_OBJECTS = "output_objects",
        /// Output object reference (object_id, version, digest).
        OUTPUT_OBJECTS_REFERENCE = "output_objects.reference",
        /// Output object ID.
        OUTPUT_OBJECTS_REFERENCE_OBJECT_ID = "output_objects.reference.object_id",
        /// Output object version.
        OUTPUT_OBJECTS_REFERENCE_VERSION = "output_objects.reference.version",
        /// Output object digest.
        OUTPUT_OBJECTS_REFERENCE_DIGEST = "output_objects.reference.digest",
        /// The full BCS-encoded output object.
        OUTPUT_OBJECTS_BCS = "output_objects.bcs",
        /// JSON rendering of the output object's Move contents.
        OUTPUT_OBJECTS_JSON = "output_objects.json",
        /// Rendering of the output object's on-chain Display template.
        OUTPUT_OBJECTS_DISPLAY = "output_objects.display",
        /// Balance changes (all sub-fields).
        BALANCE_CHANGES = "balance_changes",
        /// The owner whose balance changed.
        BALANCE_CHANGES_OWNER = "balance_changes.owner",
        /// The coin type of the balance change.
        BALANCE_CHANGES_COIN_TYPE = "balance_changes.coin_type",
        /// The signed amount of the balance change.
        BALANCE_CHANGES_AMOUNT = "balance_changes.amount",
        /// Object changes (all sub-fields).
        OBJECT_CHANGES = "object_changes",
        /// Published-package object changes.
        OBJECT_CHANGES_PUBLISHED = "object_changes.published",
        /// Mutated-object changes.
        OBJECT_CHANGES_MUTATED = "object_changes.mutated",
        /// Deleted-object changes.
        OBJECT_CHANGES_DELETED = "object_changes.deleted",
        /// Wrapped-object changes.
        OBJECT_CHANGES_WRAPPED = "object_changes.wrapped",
        /// Unwrapped-object changes.
        OBJECT_CHANGES_UNWRAPPED = "object_changes.unwrapped",
        /// Created-object changes.
        OBJECT_CHANGES_CREATED = "object_changes.created",
    }
}

define_scoped_read_mask! {
    /// Scoped read mask for `get_transactions`.
    pub struct TransactionReadMask from TransactionField default GET_TRANSACTIONS_READ_MASK;
}

define_scoped_read_mask! {
    /// Scoped read mask for `execute_transaction(s)`.
    ///
    /// Its `default()` is [`EXECUTE_TRANSACTIONS_READ_MASK`], matching the server-side fallback:
    /// the transaction digest, `effects`, `events` and the input/output objects.
    pub struct ExecuteTransactionReadMask from TransactionField default EXECUTE_TRANSACTIONS_READ_MASK;
}

// =============================================================================
// get_service_info
// =============================================================================

define_field_paths! {
    /// Field paths for `get_service_info`.
    pub struct ServiceInfoField {
        /// Wildcard — request all fields except the server-rendered ones this message has, which
        /// must be named explicitly (see the module docs).
        ALL = "*",
        /// The chain ID (network identifier).
        CHAIN_ID = "chain_id",
        /// The chain identifier string.
        CHAIN = "chain",
        /// The current epoch.
        EPOCH = "epoch",
        /// Height of the last executed checkpoint.
        EXECUTED_CHECKPOINT_HEIGHT = "executed_checkpoint_height",
        /// Timestamp of the last executed checkpoint.
        EXECUTED_CHECKPOINT_TIMESTAMP = "executed_checkpoint_timestamp",
        /// Lowest available checkpoint for transaction/checkpoint data.
        LOWEST_AVAILABLE_CHECKPOINT = "lowest_available_checkpoint",
        /// Lowest available checkpoint for object data.
        LOWEST_AVAILABLE_CHECKPOINT_OBJECTS = "lowest_available_checkpoint_objects",
        /// The server version.
        SERVER = "server",
    }
}

define_scoped_read_mask! {
    /// Scoped read mask for `get_service_info`.
    pub struct ServiceInfoReadMask from ServiceInfoField default GET_SERVICE_INFO_READ_MASK;
}

// =============================================================================
// get_epoch
// =============================================================================

define_field_paths! {
    /// Field paths for `get_epoch`.
    ///
    /// Use [`EpochField::feature_flag`] and [`EpochField::attribute`] for individual
    /// protocol-config map entries.
    pub struct EpochField {
        /// Wildcard — request all fields except the server-rendered ones this message has, which
        /// must be named explicitly (see the module docs).
        ALL = "*",
        /// The epoch number.
        EPOCH = "epoch",
        /// The validator committee for this epoch.
        COMMITTEE = "committee",
        /// The BCS-encoded system state.
        BCS_SYSTEM_STATE = "bcs_system_state",
        /// The first checkpoint in the epoch.
        FIRST_CHECKPOINT = "first_checkpoint",
        /// The last checkpoint in the epoch.
        LAST_CHECKPOINT = "last_checkpoint",
        /// The start timestamp of the epoch.
        START = "start",
        /// The end timestamp of the epoch.
        END = "end",
        /// The reference gas price during the epoch (in NANOS).
        REFERENCE_GAS_PRICE = "reference_gas_price",
        /// All protocol configuration fields except the feature flags and attributes, which are
        /// returned only when requested explicitly.
        PROTOCOL_CONFIG = "protocol_config",
        /// The protocol version.
        PROTOCOL_CONFIG_PROTOCOL_VERSION = "protocol_config.protocol_version",
        /// All feature flags.
        PROTOCOL_CONFIG_FEATURE_FLAGS = "protocol_config.feature_flags",
        /// All protocol attributes.
        PROTOCOL_CONFIG_ATTRIBUTES = "protocol_config.attributes",
        /// All epoch-close-proof fields.
        EPOCH_CLOSE_PROOF = "epoch_close_proof",
        /// The certified checkpoint that closed the epoch.
        EPOCH_CLOSE_PROOF_CHECKPOINT = "epoch_close_proof.checkpoint",
        /// Effects of the epoch-change transaction.
        EPOCH_CLOSE_PROOF_END_OF_EPOCH_TRANSACTION_EFFECTS =
            "epoch_close_proof.end_of_epoch_transaction_effects",
        /// Events emitted by the epoch-change transaction.
        EPOCH_CLOSE_PROOF_END_OF_EPOCH_TRANSACTION_EVENTS =
            "epoch_close_proof.end_of_epoch_transaction_events",
        /// Raw BCS of the next epoch's start-of-epoch system-state objects.
        EPOCH_CLOSE_PROOF_BCS_NEXT_EPOCH_SYSTEM_STATE_OBJECTS =
            "epoch_close_proof.bcs_next_epoch_system_state_objects",
    }
}

impl EpochField {
    /// Field path for a specific feature flag by key.
    ///
    /// # Example
    ///
    /// ```
    /// use iota_sdk_grpc_types::read_mask_fields::EpochField;
    ///
    /// assert_eq!(
    ///     EpochField::feature_flag("enable_vdf").as_str(),
    ///     "protocol_config.feature_flags.enable_vdf",
    /// );
    /// ```
    pub fn feature_flag(key: &str) -> Self {
        Self::custom(format!("protocol_config.feature_flags.{key}"))
    }

    /// Field path for a specific protocol attribute by key.
    ///
    /// # Example
    ///
    /// ```
    /// use iota_sdk_grpc_types::read_mask_fields::EpochField;
    ///
    /// assert_eq!(
    ///     EpochField::attribute("max_tx_gas").as_str(),
    ///     "protocol_config.attributes.max_tx_gas",
    /// );
    /// ```
    pub fn attribute(key: &str) -> Self {
        Self::custom(format!("protocol_config.attributes.{key}"))
    }
}

define_scoped_read_mask! {
    /// Scoped read mask for `get_epoch`.
    pub struct EpochReadMask from EpochField default GET_EPOCH_READ_MASK;
}

// =============================================================================
// Checkpoint responses (get_checkpoint_*, stream_checkpoints*)
// =============================================================================

define_field_paths! {
    /// Field paths for checkpoint responses.
    pub struct CheckpointResponseField {
        /// Wildcard — request all fields except the server-rendered ones this message has, which
        /// must be named explicitly (see the module docs).
        ALL = "*",
        /// All checkpoint data fields.
        CHECKPOINT = "checkpoint",
        /// The checkpoint sequence number.
        CHECKPOINT_SEQUENCE_NUMBER = "checkpoint.sequence_number",
        /// Checkpoint summary (all sub-fields).
        CHECKPOINT_SUMMARY = "checkpoint.summary",
        /// The checkpoint summary digest.
        CHECKPOINT_SUMMARY_DIGEST = "checkpoint.summary.digest",
        /// The full BCS-encoded checkpoint summary.
        CHECKPOINT_SUMMARY_BCS = "checkpoint.summary.bcs",
        /// Checkpoint contents (all sub-fields).
        CHECKPOINT_CONTENTS = "checkpoint.contents",
        /// The checkpoint contents digest.
        CHECKPOINT_CONTENTS_DIGEST = "checkpoint.contents.digest",
        /// The full BCS-encoded checkpoint contents.
        CHECKPOINT_CONTENTS_BCS = "checkpoint.contents.bcs",
        /// The validator aggregated signature.
        CHECKPOINT_SIGNATURE = "checkpoint.signature",
        /// All transactions in the checkpoint.
        TRANSACTIONS = "transactions",
        /// Transaction data of a checkpoint transaction (all sub-fields).
        TRANSACTIONS_TRANSACTION = "transactions.transaction",
        /// The transaction digest.
        TRANSACTIONS_TRANSACTION_DIGEST = "transactions.transaction.digest",
        /// The full BCS-encoded transaction.
        TRANSACTIONS_TRANSACTION_BCS = "transactions.transaction.bcs",
        /// User signatures (all sub-fields).
        TRANSACTIONS_SIGNATURES = "transactions.signatures",
        /// The full BCS-encoded signatures.
        TRANSACTIONS_SIGNATURES_BCS = "transactions.signatures.bcs",
        /// Transaction effects (all sub-fields).
        TRANSACTIONS_EFFECTS = "transactions.effects",
        /// The effects digest.
        TRANSACTIONS_EFFECTS_DIGEST = "transactions.effects.digest",
        /// The full BCS-encoded effects.
        TRANSACTIONS_EFFECTS_BCS = "transactions.effects.bcs",
        /// Transaction events (all sub-fields except the server-rendered `json_contents`).
        TRANSACTIONS_EVENTS = "transactions.events",
        /// The events digest.
        TRANSACTIONS_EVENTS_DIGEST = "transactions.events.digest",
        /// Individual events — full BCS-encoded.
        TRANSACTIONS_EVENTS_EVENTS_BCS = "transactions.events.events.bcs",
        /// The JSON-encoded contents of the event.
        TRANSACTIONS_EVENTS_EVENTS_JSON_CONTENTS = "transactions.events.events.json_contents",
        /// Checkpoint sequence number of the transaction.
        TRANSACTIONS_CHECKPOINT = "transactions.checkpoint",
        /// Timestamp of the transaction.
        TRANSACTIONS_TIMESTAMP = "transactions.timestamp",
        /// Input objects (all sub-fields except the server-rendered `json`/`display`).
        TRANSACTIONS_INPUT_OBJECTS = "transactions.input_objects",
        /// The full BCS-encoded input object.
        TRANSACTIONS_INPUT_OBJECTS_BCS = "transactions.input_objects.bcs",
        /// JSON rendering of the input object's Move contents.
        TRANSACTIONS_INPUT_OBJECTS_JSON = "transactions.input_objects.json",
        /// Rendering of the input object's on-chain Display template.
        TRANSACTIONS_INPUT_OBJECTS_DISPLAY = "transactions.input_objects.display",
        /// Output objects (all sub-fields except the server-rendered `json`/`display`).
        TRANSACTIONS_OUTPUT_OBJECTS = "transactions.output_objects",
        /// The full BCS-encoded output object.
        TRANSACTIONS_OUTPUT_OBJECTS_BCS = "transactions.output_objects.bcs",
        /// JSON rendering of the output object's Move contents.
        TRANSACTIONS_OUTPUT_OBJECTS_JSON = "transactions.output_objects.json",
        /// Rendering of the output object's on-chain Display template.
        TRANSACTIONS_OUTPUT_OBJECTS_DISPLAY = "transactions.output_objects.display",
        /// Balance changes (all sub-fields).
        TRANSACTIONS_BALANCE_CHANGES = "transactions.balance_changes",
        /// Object changes (all sub-fields).
        TRANSACTIONS_OBJECT_CHANGES = "transactions.object_changes",
        /// All events in the checkpoint.
        EVENTS = "events",
        /// Full BCS-encoded event.
        EVENTS_BCS = "events.bcs",
        /// The ID of the package that emitted the event.
        EVENTS_PACKAGE_ID = "events.package_id",
        /// The module that emitted the event.
        EVENTS_MODULE = "events.module",
        /// The sender that triggered the event.
        EVENTS_SENDER = "events.sender",
        /// The type of the event.
        EVENTS_EVENT_TYPE = "events.event_type",
        /// The full BCS-encoded contents of the event.
        EVENTS_BCS_CONTENTS = "events.bcs_contents",
        /// The JSON-encoded contents of the event.
        EVENTS_JSON_CONTENTS = "events.json_contents",
    }
}

define_scoped_read_mask! {
    /// Scoped read mask for checkpoint queries (`get_checkpoint_*`, `stream_checkpoints`,
    /// `checkpoints_stream_filtered`).
    pub struct CheckpointResponseReadMask from CheckpointResponseField default GET_CHECKPOINT_READ_MASK;
}

// =============================================================================
// simulate_transaction
// =============================================================================

define_field_paths! {
    /// Field paths for `simulate_transaction(s)`.
    pub struct SimulateField {
        /// Wildcard — request all fields except the server-rendered ones this message has, which
        /// must be named explicitly (see the module docs).
        ALL = "*",
        /// The simulated executed transaction (all sub-fields).
        EXECUTED_TRANSACTION = "executed_transaction",
        /// Transaction data of the executed transaction (all sub-fields).
        EXECUTED_TRANSACTION_TRANSACTION = "executed_transaction.transaction",
        /// The transaction digest.
        EXECUTED_TRANSACTION_TRANSACTION_DIGEST = "executed_transaction.transaction.digest",
        /// The full BCS-encoded transaction.
        EXECUTED_TRANSACTION_TRANSACTION_BCS = "executed_transaction.transaction.bcs",
        /// User signatures (all sub-fields).
        EXECUTED_TRANSACTION_SIGNATURES = "executed_transaction.signatures",
        /// The full BCS-encoded signatures.
        EXECUTED_TRANSACTION_SIGNATURES_BCS = "executed_transaction.signatures.bcs",
        /// Transaction effects (all sub-fields).
        EXECUTED_TRANSACTION_EFFECTS = "executed_transaction.effects",
        /// The effects digest.
        EXECUTED_TRANSACTION_EFFECTS_DIGEST = "executed_transaction.effects.digest",
        /// The full BCS-encoded effects.
        EXECUTED_TRANSACTION_EFFECTS_BCS = "executed_transaction.effects.bcs",
        /// Transaction events (all sub-fields except the server-rendered `json_contents`).
        EXECUTED_TRANSACTION_EVENTS = "executed_transaction.events",
        /// The events digest.
        EXECUTED_TRANSACTION_EVENTS_DIGEST = "executed_transaction.events.digest",
        /// Individual events — full BCS-encoded.
        EXECUTED_TRANSACTION_EVENTS_EVENTS_BCS = "executed_transaction.events.events.bcs",
        /// The JSON-encoded contents of the event.
        EXECUTED_TRANSACTION_EVENTS_EVENTS_JSON_CONTENTS =
            "executed_transaction.events.events.json_contents",
        /// Checkpoint sequence number that included the transaction.
        EXECUTED_TRANSACTION_CHECKPOINT = "executed_transaction.checkpoint",
        /// Timestamp of the transaction.
        EXECUTED_TRANSACTION_TIMESTAMP = "executed_transaction.timestamp",
        /// Input objects (all sub-fields except the server-rendered `json`/`display`).
        EXECUTED_TRANSACTION_INPUT_OBJECTS = "executed_transaction.input_objects",
        /// The full BCS-encoded input object.
        EXECUTED_TRANSACTION_INPUT_OBJECTS_BCS = "executed_transaction.input_objects.bcs",
        /// JSON rendering of the input object's Move contents.
        EXECUTED_TRANSACTION_INPUT_OBJECTS_JSON = "executed_transaction.input_objects.json",
        /// Rendering of the input object's on-chain Display template.
        EXECUTED_TRANSACTION_INPUT_OBJECTS_DISPLAY = "executed_transaction.input_objects.display",
        /// Output objects (all sub-fields except the server-rendered `json`/`display`).
        EXECUTED_TRANSACTION_OUTPUT_OBJECTS = "executed_transaction.output_objects",
        /// The full BCS-encoded output object.
        EXECUTED_TRANSACTION_OUTPUT_OBJECTS_BCS = "executed_transaction.output_objects.bcs",
        /// JSON rendering of the output object's Move contents.
        EXECUTED_TRANSACTION_OUTPUT_OBJECTS_JSON = "executed_transaction.output_objects.json",
        /// Rendering of the output object's on-chain Display template.
        EXECUTED_TRANSACTION_OUTPUT_OBJECTS_DISPLAY = "executed_transaction.output_objects.display",
        /// Balance changes (all sub-fields).
        EXECUTED_TRANSACTION_BALANCE_CHANGES = "executed_transaction.balance_changes",
        /// Object changes (all sub-fields).
        EXECUTED_TRANSACTION_OBJECT_CHANGES = "executed_transaction.object_changes",
        /// The suggested gas price (in NANOS).
        SUGGESTED_GAS_PRICE = "suggested_gas_price",
        /// Execution result (all sub-fields except the server-rendered command-output `json`).
        EXECUTION_RESULT = "execution_result",
        /// Per-command results (on success, all sub-fields except the server-rendered
        /// command-output `json`).
        EXECUTION_RESULT_COMMAND_RESULTS = "execution_result.command_results",
        /// Objects mutated by reference.
        EXECUTION_RESULT_COMMAND_RESULTS_MUTATED_BY_REF =
            "execution_result.command_results.mutated_by_ref",
        /// Objects mutated by reference, rendered as JSON.
        EXECUTION_RESULT_COMMAND_RESULTS_MUTATED_BY_REF_JSON =
            "execution_result.command_results.mutated_by_ref.json",
        /// Return values from the command.
        EXECUTION_RESULT_COMMAND_RESULTS_RETURN_VALUES =
            "execution_result.command_results.return_values",
        /// Return values from the command, rendered as JSON.
        EXECUTION_RESULT_COMMAND_RESULTS_RETURN_VALUES_JSON =
            "execution_result.command_results.return_values.json",
        /// Execution error details (on failure, all sub-fields).
        EXECUTION_RESULT_EXECUTION_ERROR = "execution_result.execution_error",
        /// The BCS-encoded error kind.
        EXECUTION_RESULT_EXECUTION_ERROR_BCS_KIND = "execution_result.execution_error.bcs_kind",
        /// The error source description.
        EXECUTION_RESULT_EXECUTION_ERROR_SOURCE = "execution_result.execution_error.source",
        /// The index of the command that failed.
        EXECUTION_RESULT_EXECUTION_ERROR_COMMAND_INDEX =
            "execution_result.execution_error.command_index",
    }
}

define_scoped_read_mask! {
    /// Scoped read mask for `simulate_transaction(s)`.
    pub struct SimulateReadMask from SimulateField default SIMULATE_TRANSACTIONS_READ_MASK;
}

// =============================================================================
// view_function_call
// =============================================================================

define_field_paths! {
    /// Field paths for `view_function_call(s)`.
    pub struct ViewFunctionCallField {
        /// Wildcard — request all fields except the server-rendered ones this message has, which
        /// must be named explicitly (see the module docs).
        ALL = "*",
        /// Execution result (all sub-fields except the server-rendered command-output `json`).
        EXECUTION_RESULT = "execution_result",
        /// Return values of the call (all sub-fields).
        EXECUTION_RESULT_RETURN_VALUES = "execution_result.return_values",
        /// The argument each return value came from.
        EXECUTION_RESULT_RETURN_VALUES_ARGUMENT = "execution_result.return_values.argument",
        /// The Move type of each return value.
        EXECUTION_RESULT_RETURN_VALUES_TYPE_TAG = "execution_result.return_values.type_tag",
        /// The BCS-encoded return values.
        EXECUTION_RESULT_RETURN_VALUES_BCS = "execution_result.return_values.bcs",
        /// The return values rendered as JSON.
        EXECUTION_RESULT_RETURN_VALUES_JSON = "execution_result.return_values.json",
        /// Execution error details (on failure, all sub-fields).
        EXECUTION_RESULT_EXECUTION_ERROR = "execution_result.execution_error",
        /// The BCS-encoded error kind.
        EXECUTION_RESULT_EXECUTION_ERROR_BCS_KIND = "execution_result.execution_error.bcs_kind",
        /// The error source description.
        EXECUTION_RESULT_EXECUTION_ERROR_SOURCE = "execution_result.execution_error.source",
        /// The index of the command that failed.
        EXECUTION_RESULT_EXECUTION_ERROR_COMMAND_INDEX =
            "execution_result.execution_error.command_index",
    }
}

define_scoped_read_mask! {
    /// Scoped read mask for `view_function_call(s)`.
    pub struct ViewFunctionCallReadMask from ViewFunctionCallField default VIEW_FUNCTION_CALLS_READ_MASK;
}

// =============================================================================
// list_dynamic_fields
// =============================================================================

define_field_paths! {
    /// Field paths for `list_dynamic_fields`.
    pub struct DynamicFieldField {
        /// Wildcard — request all fields except the server-rendered ones this message has, which
        /// must be named explicitly (see the module docs).
        ALL = "*",
        /// The kind of dynamic field (field or object).
        KIND = "kind",
        /// The parent object ID.
        PARENT = "parent",
        /// The field object ID.
        FIELD_ID = "field_id",
        /// The child object ID (for dynamic object fields).
        CHILD_ID = "child_id",
        /// BCS-encoded field name.
        NAME = "name",
        /// BCS-encoded field value.
        VALUE = "value",
        /// The Move type of the value.
        VALUE_TYPE = "value_type",
        /// The full field object (all sub-fields except the server-rendered `json`/`display`;
        /// sub-fields match `get_objects`).
        FIELD_OBJECT = "field_object",
        /// The full BCS-encoded field object.
        FIELD_OBJECT_BCS = "field_object.bcs",
        /// JSON rendering of the field object's Move contents.
        FIELD_OBJECT_JSON = "field_object.json",
        /// Rendering of the field object's on-chain Display template.
        FIELD_OBJECT_DISPLAY = "field_object.display",
        /// The full child object (all sub-fields except the server-rendered `json`/`display`;
        /// sub-fields match `get_objects`).
        CHILD_OBJECT = "child_object",
        /// The full BCS-encoded child object.
        CHILD_OBJECT_BCS = "child_object.bcs",
        /// JSON rendering of the child object's Move contents.
        CHILD_OBJECT_JSON = "child_object.json",
        /// Rendering of the child object's on-chain Display template.
        CHILD_OBJECT_DISPLAY = "child_object.display",
        /// JSON rendering of the field name.
        JSON_NAME = "json_name",
    }
}

define_scoped_read_mask! {
    /// Scoped read mask for `list_dynamic_fields`.
    pub struct DynamicFieldReadMask from DynamicFieldField default LIST_DYNAMIC_FIELDS_READ_MASK;
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_field_paths() {
        assert_eq!(ObjectField::ALL, "*");
        assert_eq!(ObjectField::REFERENCE, "reference");
        assert_eq!(ObjectField::REFERENCE_OBJECT_ID, "reference.object_id");
        assert_eq!(ObjectField::BCS, "bcs");
        assert_eq!(ObjectField::JSON, "json");
        assert_eq!(ObjectField::DISPLAY, "display");
    }

    #[test]
    fn transaction_field_paths() {
        assert_eq!(TransactionField::ALL, "*");
        assert_eq!(TransactionField::TRANSACTION_DIGEST, "transaction.digest");
        assert_eq!(TransactionField::EFFECTS_BCS, "effects.bcs");
        assert_eq!(TransactionField::EVENTS, "events");
        assert_eq!(TransactionField::EVENTS_EVENTS_BCS, "events.events.bcs");
        assert_eq!(TransactionField::CHECKPOINT, "checkpoint");
        assert_eq!(TransactionField::INPUT_OBJECTS_BCS, "input_objects.bcs");
        assert_eq!(TransactionField::INPUT_OBJECTS_JSON, "input_objects.json");
        assert_eq!(
            TransactionField::OUTPUT_OBJECTS_DISPLAY,
            "output_objects.display"
        );
        assert_eq!(TransactionField::OUTPUT_OBJECTS_BCS, "output_objects.bcs");
        assert_eq!(TransactionField::BALANCE_CHANGES, "balance_changes");
        assert_eq!(
            TransactionField::BALANCE_CHANGES_AMOUNT,
            "balance_changes.amount"
        );
        assert_eq!(TransactionField::OBJECT_CHANGES, "object_changes");
        assert_eq!(
            TransactionField::OBJECT_CHANGES_CREATED,
            "object_changes.created"
        );
    }

    #[test]
    fn service_info_field_paths() {
        assert_eq!(ServiceInfoField::ALL, "*");
        assert_eq!(ServiceInfoField::CHAIN_ID, "chain_id");
        assert_eq!(ServiceInfoField::SERVER, "server");
    }

    #[test]
    fn epoch_field_paths() {
        assert_eq!(EpochField::ALL, "*");
        assert_eq!(EpochField::EPOCH, "epoch");
        assert_eq!(EpochField::REFERENCE_GAS_PRICE, "reference_gas_price");
        assert_eq!(
            EpochField::PROTOCOL_CONFIG_PROTOCOL_VERSION,
            "protocol_config.protocol_version"
        );
        assert_eq!(
            EpochField::PROTOCOL_CONFIG_FEATURE_FLAGS,
            "protocol_config.feature_flags"
        );
        assert_eq!(EpochField::EPOCH_CLOSE_PROOF, "epoch_close_proof");
        assert_eq!(
            EpochField::EPOCH_CLOSE_PROOF_CHECKPOINT,
            "epoch_close_proof.checkpoint"
        );
        assert_eq!(
            EpochField::EPOCH_CLOSE_PROOF_END_OF_EPOCH_TRANSACTION_EFFECTS,
            "epoch_close_proof.end_of_epoch_transaction_effects"
        );
        assert_eq!(
            EpochField::EPOCH_CLOSE_PROOF_END_OF_EPOCH_TRANSACTION_EVENTS,
            "epoch_close_proof.end_of_epoch_transaction_events"
        );
        assert_eq!(
            EpochField::EPOCH_CLOSE_PROOF_BCS_NEXT_EPOCH_SYSTEM_STATE_OBJECTS,
            "epoch_close_proof.bcs_next_epoch_system_state_objects"
        );
    }

    #[test]
    fn epoch_dynamic_paths() {
        assert_eq!(
            EpochField::feature_flag("enable_vdf"),
            "protocol_config.feature_flags.enable_vdf"
        );
        assert_eq!(
            EpochField::attribute("max_tx_gas"),
            "protocol_config.attributes.max_tx_gas"
        );
    }

    #[test]
    fn checkpoint_response_field_paths() {
        assert_eq!(CheckpointResponseField::ALL, "*");
        assert_eq!(CheckpointResponseField::CHECKPOINT, "checkpoint");
        assert_eq!(
            CheckpointResponseField::CHECKPOINT_SUMMARY_BCS,
            "checkpoint.summary.bcs"
        );
        assert_eq!(CheckpointResponseField::TRANSACTIONS, "transactions");
        assert_eq!(
            CheckpointResponseField::TRANSACTIONS_TRANSACTION_DIGEST,
            "transactions.transaction.digest"
        );
        assert_eq!(
            CheckpointResponseField::TRANSACTIONS_EFFECTS_BCS,
            "transactions.effects.bcs"
        );
        assert_eq!(
            CheckpointResponseField::TRANSACTIONS_OBJECT_CHANGES,
            "transactions.object_changes"
        );
        assert_eq!(
            CheckpointResponseField::TRANSACTIONS_EVENTS_EVENTS_JSON_CONTENTS,
            "transactions.events.events.json_contents"
        );
        assert_eq!(CheckpointResponseField::EVENTS, "events");
        assert_eq!(CheckpointResponseField::EVENTS_BCS, "events.bcs");
        assert_eq!(
            CheckpointResponseField::EVENTS_PACKAGE_ID,
            "events.package_id"
        );
    }

    #[test]
    fn simulate_field_paths() {
        assert_eq!(SimulateField::ALL, "*");
        assert_eq!(SimulateField::SUGGESTED_GAS_PRICE, "suggested_gas_price");
        assert_eq!(
            SimulateField::EXECUTION_RESULT_COMMAND_RESULTS,
            "execution_result.command_results"
        );
        assert_eq!(
            SimulateField::EXECUTION_RESULT_EXECUTION_ERROR_BCS_KIND,
            "execution_result.execution_error.bcs_kind"
        );
        assert_eq!(SimulateField::EXECUTED_TRANSACTION, "executed_transaction");
        assert_eq!(
            SimulateField::EXECUTED_TRANSACTION_EFFECTS_BCS,
            "executed_transaction.effects.bcs"
        );
        assert_eq!(
            SimulateField::EXECUTED_TRANSACTION_EVENTS_EVENTS_BCS,
            "executed_transaction.events.events.bcs"
        );
        assert_eq!(
            SimulateField::EXECUTED_TRANSACTION_EVENTS_EVENTS_JSON_CONTENTS,
            "executed_transaction.events.events.json_contents"
        );
        assert_eq!(
            SimulateField::EXECUTION_RESULT_COMMAND_RESULTS_MUTATED_BY_REF_JSON,
            "execution_result.command_results.mutated_by_ref.json"
        );
        assert_eq!(
            SimulateField::EXECUTION_RESULT_COMMAND_RESULTS_RETURN_VALUES_JSON,
            "execution_result.command_results.return_values.json"
        );
        assert_eq!(
            SimulateField::EXECUTED_TRANSACTION_OBJECT_CHANGES,
            "executed_transaction.object_changes"
        );
    }

    #[test]
    fn dynamic_field_field_paths() {
        assert_eq!(DynamicFieldField::ALL, "*");
        assert_eq!(DynamicFieldField::KIND, "kind");
        assert_eq!(DynamicFieldField::NAME, "name");
        assert_eq!(DynamicFieldField::FIELD_OBJECT, "field_object");
        assert_eq!(DynamicFieldField::FIELD_OBJECT_JSON, "field_object.json");
        assert_eq!(
            DynamicFieldField::FIELD_OBJECT_DISPLAY,
            "field_object.display"
        );
        assert_eq!(DynamicFieldField::CHILD_OBJECT, "child_object");
        assert_eq!(DynamicFieldField::CHILD_OBJECT_JSON, "child_object.json");
        assert_eq!(
            DynamicFieldField::CHILD_OBJECT_DISPLAY,
            "child_object.display"
        );
        assert_eq!(DynamicFieldField::JSON_NAME, "json_name");
    }

    #[test]
    fn scoped_read_mask_from_single_field() {
        let mask: ObjectReadMask = ObjectField::BCS.into();
        assert_eq!(mask, "bcs");
    }

    #[test]
    fn scoped_read_mask_from_slice_normalizes() {
        // BCS subsumes nothing, REFERENCE subsumes REFERENCE_OBJECT_ID
        let mask: ObjectReadMask = [
            ObjectField::REFERENCE,
            ObjectField::REFERENCE_OBJECT_ID,
            ObjectField::BCS,
        ]
        .into();
        assert_eq!(mask, "bcs,reference");
    }

    #[test]
    fn scoped_read_mask_from_array_ref() {
        let fields = [ObjectField::REFERENCE, ObjectField::BCS];
        let mask: ObjectReadMask = (&fields).into();
        assert_eq!(mask, "bcs,reference");
    }

    /// Every path a caller can name must be one the server can resolve against the message the mask
    /// is applied to, otherwise the field is silently dropped instead of rejected.
    #[test]
    fn view_function_call_field_paths_resolve_against_the_outputs_message() {
        use crate::{
            field::{FieldMask, FieldMaskUtil},
            v1::transaction_execution_service::ViewFunctionCallOutputs,
        };

        for path in [
            ViewFunctionCallField::ALL,
            ViewFunctionCallField::EXECUTION_RESULT,
            ViewFunctionCallField::EXECUTION_RESULT_RETURN_VALUES,
            ViewFunctionCallField::EXECUTION_RESULT_RETURN_VALUES_ARGUMENT,
            ViewFunctionCallField::EXECUTION_RESULT_RETURN_VALUES_TYPE_TAG,
            ViewFunctionCallField::EXECUTION_RESULT_RETURN_VALUES_BCS,
            ViewFunctionCallField::EXECUTION_RESULT_RETURN_VALUES_JSON,
            ViewFunctionCallField::EXECUTION_RESULT_EXECUTION_ERROR,
            ViewFunctionCallField::EXECUTION_RESULT_EXECUTION_ERROR_BCS_KIND,
            ViewFunctionCallField::EXECUTION_RESULT_EXECUTION_ERROR_SOURCE,
            ViewFunctionCallField::EXECUTION_RESULT_EXECUTION_ERROR_COMMAND_INDEX,
        ] {
            let mask = FieldMask::from_str(path.as_str());
            assert_eq!(
                mask.validate::<ViewFunctionCallOutputs>(),
                Ok(()),
                "{path} does not resolve against ViewFunctionCallOutputs"
            );
        }

        // The response-level field name is *not* a valid path: the mask applies per item, so naming
        // it selects nothing.
        assert!(
            FieldMask::from_str("view_function_call_results")
                .validate::<ViewFunctionCallOutputs>()
                .is_err()
        );
    }

    #[test]
    fn view_function_call_default_mask_resolves_and_covers_both_outcomes() {
        use crate::{
            field::{FieldMask, FieldMaskTree, FieldMaskUtil},
            v1::transaction_execution_service::ViewFunctionCallOutputs,
        };

        let mask = ViewFunctionCallReadMask::default();
        assert_eq!(mask, VIEW_FUNCTION_CALLS_READ_MASK);
        assert_eq!(
            FieldMask::from_str(mask.as_str()).validate::<ViewFunctionCallOutputs>(),
            Ok(())
        );

        // The default names the oneof, so both arms come back — a caller that does not set a mask
        // still sees a failing call's error.
        let tree = FieldMaskTree::from_field_mask(&FieldMask::from_str(mask.as_str()));
        assert!(tree.contains(ViewFunctionCallField::EXECUTION_RESULT_RETURN_VALUES.as_str()));
        assert!(tree.contains(ViewFunctionCallField::EXECUTION_RESULT_EXECUTION_ERROR.as_str()));
    }

    /// The server-rendered fields are explicit-only, so a caller must be able to name them; these
    /// paths must resolve, or the field is silently dropped instead of rendered.
    #[test]
    fn simulate_field_paths_resolve_against_the_simulated_transaction_message() {
        use crate::{
            field::{FieldMask, FieldMaskUtil},
            v1::transaction_execution_service::SimulatedTransaction,
        };

        for path in [
            SimulateField::EXECUTED_TRANSACTION_EVENTS_EVENTS_JSON_CONTENTS,
            SimulateField::EXECUTED_TRANSACTION_INPUT_OBJECTS_JSON,
            SimulateField::EXECUTED_TRANSACTION_OUTPUT_OBJECTS_DISPLAY,
            SimulateField::EXECUTION_RESULT_COMMAND_RESULTS_MUTATED_BY_REF_JSON,
            SimulateField::EXECUTION_RESULT_COMMAND_RESULTS_RETURN_VALUES_JSON,
        ] {
            assert_eq!(
                FieldMask::from_str(path.as_str()).validate::<SimulatedTransaction>(),
                Ok(()),
                "{path} does not resolve against SimulatedTransaction"
            );
        }
    }

    // Checkpoint read masks name the per-transaction fields under `transactions` (the field is
    // `executed_transactions` on the message), so they are checked by the endpoint's own path
    // validator rather than `MessageFields`. The event sub-path is the same one proven against
    // `ExecutedTransaction` above via `SimulatedTransaction`; here we pin the string the server
    // expects.
    #[test]
    fn checkpoint_response_transaction_event_json_contents_path() {
        assert_eq!(
            CheckpointResponseField::TRANSACTIONS_EVENTS_EVENTS_JSON_CONTENTS,
            "transactions.events.events.json_contents"
        );
    }

    #[test]
    fn dynamic_field_field_paths_resolve_against_the_dynamic_field_message() {
        use crate::{
            field::{FieldMask, FieldMaskUtil},
            v1::dynamic_field::DynamicField,
        };

        for path in [
            DynamicFieldField::JSON_NAME,
            DynamicFieldField::FIELD_OBJECT_BCS,
            DynamicFieldField::FIELD_OBJECT_JSON,
            DynamicFieldField::FIELD_OBJECT_DISPLAY,
            DynamicFieldField::CHILD_OBJECT_BCS,
            DynamicFieldField::CHILD_OBJECT_JSON,
            DynamicFieldField::CHILD_OBJECT_DISPLAY,
        ] {
            assert_eq!(
                FieldMask::from_str(path.as_str()).validate::<DynamicField>(),
                Ok(()),
                "{path} does not resolve against DynamicField"
            );
        }
    }

    #[test]
    fn execute_default_mask_includes_effects() {
        let mask = ExecuteTransactionReadMask::default();
        assert_eq!(mask, EXECUTE_TRANSACTIONS_READ_MASK);
        assert!(mask.as_str().split(',').any(|path| path == "effects"));
        // The `get_transactions` default does not, so the two endpoints must not share a mask type.
        assert!(
            !TransactionReadMask::default()
                .as_str()
                .split(',')
                .any(|path| path == "effects")
        );
    }
}
