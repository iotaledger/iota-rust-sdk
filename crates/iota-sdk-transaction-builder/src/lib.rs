// Copyright (c) 2025 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! # IOTA Transaction Builder
//!
//! This crate contains the [TransactionBuilder], which allows for simple construction of
//! Programmable Transactions which can be executed on the IOTA network.
//!
//! The builder is designed to allow for a lot of flexibility while also reducing the necessary
//! boilerplate code. It uses a type-state pattern to ensure the proper flow through the various
//! functions. It is chainable via mutable references.
//!
//! ## Online vs. Offline Builder
//!
//! The Transaction Builder can be used with or without a client implementing
//! [TransactionBuilderLedgerClient]. When one is provided via the
//! [with_client](TransactionBuilder::with_client) method, the resulting builder will use it to find
//! and validate provided IDs. A ledger-only client can build transactions with an explicit gas
//! budget via [finish_with_budget](TransactionBuilder::finish_with_budget). Clients that also
//! implement [TransactionBuilderSimulationClient] enable [dry_run](TransactionBuilder::dry_run) and
//! [finish](TransactionBuilder::finish) with automatic gas budget estimation; clients that
//! additionally implement [TransactionBuilderExecutionClient] enable
//! [execute](TransactionBuilder::execute).
//!
//! ### Example with Client Resolution
//!
//! ```
//! # use std::str::FromStr;
//! # use iota_sdk_transaction_builder::TestClient;
//! use iota_sdk_transaction_builder::TransactionBuilder;
//! use iota_types::{Address, ObjectId, Transaction};
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> eyre::Result<()> {
//!
//! let sender =
//!     Address::from_str("0xda1820edf693ee32b5729907b9b2ec8e64980ee8c008c17e89cfb4e5ecd72151")?;
//! let to_address =
//!     Address::from_str("0x0000a4984bd495d4346fa208ddff4f5d5e5ad48c21dec631ddebc99809f16900")?;
//!
//! # let client = TestClient;
//! let mut builder = TransactionBuilder::new(sender).with_client(client);
//!
//! let coin =
//!     ObjectId::from_str("0xe0e45ecb12ddca5f0d5192d2ee9e7f711959aa98614f9905e1e25c612ffd99a2")?;
//!
//! builder.send_coins([coin], to_address, 50000000000u64);
//!
//! let txn: Transaction = builder.finish().await?;
//! # Ok(())
//! # }
//! ```
//!
//! ### Example without Client Resolution
//!
//! ```
//! # use std::str::FromStr;
//! use iota_sdk_transaction_builder::TransactionBuilder;
//! use iota_types::{Address, ObjectDigest, ObjectId, ObjectReference, Transaction, Version};
//!
//! let sender =
//!     Address::from_str("0xda1820edf693ee32b5729907b9b2ec8e64980ee8c008c17e89cfb4e5ecd72151")?;
//! let to_address =
//!     Address::from_str("0x0000a4984bd495d4346fa208ddff4f5d5e5ad48c21dec631ddebc99809f16900")?;
//!
//! let mut builder = TransactionBuilder::new(sender);
//!
//! let coin = ObjectReference {
//!     object_id: ObjectId::from_str(
//!         "0xe0e45ecb12ddca5f0d5192d2ee9e7f711959aa98614f9905e1e25c612ffd99a2",
//!     )?,
//!     digest: ObjectDigest::from_str("hSAGU3ZwDwxptd17ZK1QPDdJLhvPMfpSxe1p892GFVn")?,
//!     version: Version::from_u64(545110774),
//! };
//! let gas_coin = ObjectReference {
//!     object_id: ObjectId::from_str(
//!         "0x65beb18e282d1f33a39bffa84ff92ec4d2fec0350ba6f7e5a568afff72d651db",
//!     )?,
//!     digest: ObjectDigest::from_str("8ahH5RXFnK1jttQEWTypYX7MRzLuQDEXk7fhMHCyZekX")?,
//!     version: Version::from_u64(473053810),
//! };
//!
//! builder
//!     .send_coins([coin], to_address, 50000000000u64)
//!     .gas([gas_coin])
//!     .gas_budget(1000000000)
//!     .gas_price(100);
//!
//! let txn: Transaction = builder.finish()?;
//! # Result::<_, eyre::Error>::Ok(())
//! ```
//!
//! NOTE: It is possible to provide an [ObjectId](iota_types::ObjectId) to an offline client
//! builder, but this will cause the builder to fail when calling `finish`.
//!
//! ## Methods
//!
//! There are three kinds of methods available:
//!
//! ### Commands
//!
//! Each command method adds one or more commands to the final transaction. Some commands have
//! optional follow-up methods. All command results can be assigned a name via
//! [assign](TransactionBuilder::assign). Assigning a name to a command allows them to be used later
//! in the transaction via the [assigned] method.
//!
//! - [move_call](TransactionBuilder::move_call): Call a move function.
//!     - `arguments`: Add arguments to the move call.
//!     - `generics`: Add generic types to the move call using types that implement
//!       [MoveType](types::MoveType).
//!     - `type_tags`: Add generic types directly using the [TypeTag](iota_types::TypeTag).
//! - [send_iota](TransactionBuilder::send_iota): Send IOTA coins to a recipient address.
//! - [send_coins](TransactionBuilder::send_coins): Send coins of any type to a recipient address.
//! - [pay](TransactionBuilder::pay): Send coins of any type to several recipients, each paired with
//!   the amount to send.
//! - [pay_iota](TransactionBuilder::pay_iota): Send IOTA coins from the gas coin to several
//!   recipients.
//! - [merge_coins](TransactionBuilder::merge_coins): Merge a list of coins into a single primary
//!   coin.
//! - [split_coins](TransactionBuilder::split_coins): Split a coin into coins of various amounts.
//! - [transfer_objects](TransactionBuilder::transfer_objects): Send objects to a recipient address.
//! - [publish_package](TransactionBuilder::publish_package): Publish a move package.
//!     - `package_id`: Name the package ID returned by the publish call.
//! - [upgrade](TransactionBuilder::upgrade): Upgrade a move package.
//! - [make_move_vec](TransactionBuilder::make_move_vec): Create a move `vector`.
//!
//! ### Metadata
//!
//! These methods set various metadata which may be needed for the execution.
//!
//! - [gas](TransactionBuilder::gas): Add gas coins to pay for the execution.
//! - [gas_refs](TransactionBuilder::gas_refs): Add gas coins that the caller has already resolved
//!   to references.
//! - [gas_budget](TransactionBuilder::gas_budget): Set the maximum gas budget to spend.
//! - [gas_price](TransactionBuilder::gas_price): Set the gas price.
//! - [sponsor](TransactionBuilder::sponsor): Set the gas sponsor address.
//! - [expiration](TransactionBuilder::expiration): Set the transaction expiration epoch.
//!
//! ### Other
//!
//! Many other methods exist, either to get data or allow for development on top of the builder.
//! Typically, these methods should not be needed, but they are made available for special
//! circumstances.
//!
//! - [apply_argument](TransactionBuilder::apply_argument)
//! - [apply_arguments](TransactionBuilder::apply_arguments)
//! - [input](TransactionBuilder::input)
//! - [pure_bytes](TransactionBuilder::pure_bytes)
//! - [pure](TransactionBuilder::pure)
//! - [command](TransactionBuilder::command)
//! - [assigned_command](TransactionBuilder::assigned_command)
//!
//! ## Finalization and Execution
//!
//! There are several ways to finish the builder. First, the [finish](TransactionBuilder::finish)
//! method can be used to return the resulting [Transaction](iota_types::Transaction), which can be
//! manually serialized, executed, etc. On a client without simulation support, use
//! [finish_with_budget](TransactionBuilder::finish_with_budget) instead and provide the gas budget
//! explicitly.
//!
//! Additionally, when a client is provided, the builder can directly
//! [dry_run](TransactionBuilder::dry_run) or [execute](TransactionBuilder::execute) the
//! transaction.
//!
//! When the gas payment is decided elsewhere, [finish_kind](TransactionBuilder::finish_kind)
//! returns just the [TransactionKind](iota_types::TransactionKind): the inputs are resolved with
//! the client, but no gas coins are selected, no budget is estimated and no gas price is fetched.
//!
//! When the transaction is resolved, the builder will try to ensure a valid state by de-duplicating
//! and converting appropriate inputs into references to the gas coin. This means that the same
//! input can be passed multiple times and the final transaction will only contain one instance.
//! However, in some cases an invalid state can still be reached. For instance, if a coin is used
//! both for gas and as part of a group of coins, i.e. when transferring objects, the transaction
//! can not possibly be valid.
//!
//! ### Defaults
//!
//! When a client is provided, the builder can set some values by default. The following are the
//! default behaviors for each metadata value.
//!
//! - Gas: One page of coins owned by the sender.
//! - Gas Budget: A dry run will be used to estimate.
//! - Gas Price: The current reference gas price.
//!
//! ## Gas Sponsorship
//!
//! A transaction's gas can be paid by someone other than its sender, in two ways depending on who
//! holds the sponsor's key.
//!
//! When you hold it, set the sponsor's address with [sponsor](TransactionBuilder::sponsor) — the
//! gas coins are drawn from it — and call
//! [execute_with_sponsor_signer](TransactionBuilder::execute_with_sponsor_signer), which signs as
//! both parties and submits through the client.
//!
//! When a service holds it, pass a [GasSponsor] to
//! [execute_with_gas_sponsor](TransactionBuilder::execute_with_gas_sponsor). It supplies the whole
//! gas payment and submits the transaction itself, so the sender's own coins are never looked up;
//! setting gas coins or a [sponsor](TransactionBuilder::sponsor) address on the same builder is
//! rejected.
//!
//! [GasStation] implements [GasSponsor] for the [IOTA gas
//! station](https://github.com/iotaledger/gas-station) and is enabled by the `gas-station` feature.
//! A station is configured once — with its URL and, typically, an authorization header — and reused
//! for any number of transactions:
//!
//! ```no_run
//! # use iota_sdk_transaction_builder::GasStation;
//! use iota_sdk_transaction_builder::{HeaderValue, header::AUTHORIZATION};
//!
//! # fn main() -> eyre::Result<()> {
//! let station = GasStation::builder("http://0.0.0.0:9527".parse()?)
//!     .header(AUTHORIZATION, HeaderValue::from_static("Bearer token"))
//!     .build();
//! # Ok(())
//! # }
//! ```
//!
//! Pass [http_client](GasStationBuilder::http_client) to control timeouts, proxies or TLS roots;
//! otherwise [build](GasStationBuilder::build) creates a client from the TLS features below, and
//! [try_build](GasStationBuilder::try_build) returns an error instead of panicking when that client
//! cannot be built. Requests carry `Content-Type: application/json` unless a header overrides it.
//!
//! ### TLS
//!
//! The features below configure the gas station's default HTTP client and are
//! all off by default, so on its own [GasStation] reaches only `http`
//! addresses. `iota-sdk-graphql-client` enables the matching feature here for
//! each of its own `tls-*` features.
//!
//! | Feature            | Effect |
//! | ------------------ | ------ |
//! | `tls-ring`         | `ring` as the `rustls` crypto provider |
//! | `tls-aws-lc`       | `aws-lc-rs` instead; `tls-ring` wins if both are on |
//! | `tls-native-roots` | trust the platform store; its effect is to merge rather than replace when `tls-webpki-roots` is also on |
//! | `tls-webpki-roots` | add the bundled Mozilla roots, merged into the platform store when `tls-native-roots` is also on. Android cannot merge them, so it uses the bundled set alone |
//!
//! If another crate in the build enables `reqwest`'s `rustls-no-provider` feature, the default
//! client needs a crypto provider: enable `tls-ring` or `tls-aws-lc`, install one for the process
//! before calling [build](GasStationBuilder::build) or [try_build](GasStationBuilder::try_build),
//! or pass your own client. Otherwise `reqwest` panics while building the client, and
//! [try_build](GasStationBuilder::try_build) panics with it rather than returning an error.
//!
//! Implement [GasSponsor] yourself to sponsor through a service this crate does not ship.
//!
//! ## Traits and Helpers
//!
//! This crate provides several traits which enable the functionality of the builder. Often, when
//! providing arguments, functions will accept either a single [PTBArgument] or a [PTBArgumentList].
//!
//! [PTBArgument] is implemented for any type implementing [MoveArg](types::MoveArg) as well as:
//! - [unresolved::Argument]: Arguments returned by various builder functions. Distinct from
//!   [iota_types::Argument], which cannot be used.
//! - [Input](iota_types::Input): A resolved input.
//! - [ObjectId](iota_types::ObjectId): An object's ID. Can only be used when a client is provided.
//!   This will be assumed immutable or owned.
//! - [ObjectReference](iota_types::ObjectReference): An object's reference. This will be assumed
//!   immutable or owned.
//! - [Assigned]: A reference to the result of a previous assigned command, set with
//!   [assign](TransactionBuilder::assign).
//! - [Shared]: Allows specifying shared immutable move objects.
//! - [SharedMut]: Allows specifying shared mutable move objects.
//! - [Receiving]: Allows specifying receiving move objects.
//!
//! [PTBArgumentList] is implemented for collection types, and represents a set of arguments. For
//! move calls, this enables tuples of rust values to represent the parameters defined in the smart
//! contract. For calls like [merge_coins](TransactionBuilder::merge_coins), this can represent a
//! list of coins.
//!
//! [MoveArg](types::MoveArg) represents types that can be serialized and provided to the
//! transaction as pure bytes.
//!
//! [MoveType](types::MoveType) defines the type tag for a rust type, so that it can be used for
//! generic arguments.
//!
//! ### Example
//!
//! The following function is defined in move in `vec_map`:
//!
//! ```ignore
//! public fun from_keys_values<K: copy, V>(mut keys: vector<K>, mut values: vector<V>): VecMap<K, V>
//! ```
//!
//! ```ignore
//! builder
//!     .move_call(Address::TWO, "vec_map", "from_keys_values")
//!     .generics::<(Address, u64)>()
//!     .arguments(([address1, address2], [10000000u64, 20000000u64]));
//! ```
//!
//! ### Custom Type
//!
//! In order to use a custom type, implement [MoveType](types::MoveType) and
//! [MoveArg](types::MoveArg).
//!
//! ```
//! # use std::str::FromStr;
//! # use iota_sdk_transaction_builder::types::{MoveArg, MoveType, PureBytes};
//! # use iota_types::TypeTag;
//! #[derive(serde::Serialize)]
//! struct MyStruct {
//!     val1: String,
//!     val2: u64,
//! }
//!
//! impl MoveType for MyStruct {
//!     fn type_tag() -> TypeTag {
//!         TypeTag::from_str("0x0::my_module::MyStruct").unwrap()
//!     }
//! }
//!
//! impl MoveArg for MyStruct {
//!     fn pure_bytes(self) -> PureBytes {
//!         PureBytes(bcs::to_bytes(&self).unwrap())
//!     }
//! }
//! ```

#![cfg_attr(doc_cfg, feature(doc_cfg))]
#![warn(missing_docs)]
#![deny(unreachable_pub)]

mod builder;
pub mod error;
#[cfg(all(test, feature = "test-client"))]
mod test_utils;
pub mod types;
#[allow(missing_docs)]
pub mod unresolved;

pub use iota_types;
// Re-exported so that configuring a gas station does not require depending on reqwest
// directly.
#[cfg(feature = "gas-station")]
pub use reqwest::{
    Url, header,
    header::{HeaderMap, HeaderName, HeaderValue},
};

#[cfg(feature = "test-client")]
pub use self::builder::client::test_client::{RecordingClient, TestClient, TestClientError};
#[cfg(feature = "gas-station")]
pub use self::builder::gas_station::{
    GasStation, GasStationBuilder, GasStationError, GasStationVersion, VersionParsingError,
};
pub use self::{
    builder::{
        TransactionBuildData, TransactionBuilder,
        assigned_results::{AssignedResult, AssignedResults},
        client::{
            ObjectsPage, ProtocolConfig, TransactionBuilderClient, TransactionBuilderClientBase,
            TransactionBuilderExecutionClient, TransactionBuilderLedgerClient,
            TransactionBuilderSimulationClient, WaitForTransaction,
        },
        gas_sponsor::{GasSponsor, SponsoredGas},
        move_authenticator::MoveAuthenticatorBuilder,
        ptb_arguments::{
            Assigned, PTBArgument, PTBArgumentList, Receiving, Shared, SharedMut, assigned,
        },
        signer::TransactionSigner,
    },
    error::{LookupError, TransactionBuilderError},
    types::PureBytes,
};

#[cfg(test)]
mod tests {
    use iota_types::{Address, ObjectReference, Transaction, Version};

    use crate::TransactionBuilder;

    /// A builder with one send_coins command, shared by the client tests.
    #[cfg(feature = "test-client")]
    fn builder_with<C>(client: C) -> TransactionBuilder<C> {
        let sender = "0xc574ea804d9c1a27c886312e96c0e2c9cfd71923ebaeb3000d04b5e65fca2793"
            .parse()
            .unwrap();
        let recipient = "0x0000a4984bd495d4346fa208ddff4f5d5e5ad48c21dec631ddebc99809f16900"
            .parse()
            .unwrap();
        let coin: iota_types::ObjectId =
            "0x19406ea4d9609cd9422b85e6bf2486908f790b778c757aff805241f3f609f9b4"
                .parse()
                .unwrap();
        let mut builder = TransactionBuilder::new(sender).with_client(client);
        builder.send_coins([coin], recipient, 1000u64);
        builder
    }

    #[cfg(feature = "test-client")]
    mod ledger_client {
        use iota_types::{Object, ObjectId, StructTag, Version};

        use crate::{
            ObjectsPage, ProtocolConfig, TestClient, TestClientError, TransactionBuilderClientBase,
            TransactionBuilderLedgerClient,
        };

        /// Implements only [`TransactionBuilderLedgerClient`] by forwarding to [`TestClient`], to
        /// verify that building a transaction with an explicit budget requires neither simulation
        /// nor execution support.
        struct LedgerOnlyClient(TestClient);

        impl TransactionBuilderClientBase for LedgerOnlyClient {
            type Error = TestClientError;
        }

        impl TransactionBuilderLedgerClient for LedgerOnlyClient {
            async fn object(
                &self,
                object_id: ObjectId,
                version: impl Into<Option<Version>>,
            ) -> Result<Option<Object>, Self::Error> {
                self.0.object(object_id, version).await
            }

            async fn objects(
                &self,
                struct_tag: Option<StructTag>,
                owner: iota_types::Address,
                cursor: Option<Vec<u8>>,
                limit: Option<usize>,
            ) -> Result<ObjectsPage, Self::Error> {
                self.0.objects(struct_tag, owner, cursor, limit).await
            }

            async fn reference_gas_price(
                &self,
                epoch: impl Into<Option<u64>>,
            ) -> Result<Option<u64>, Self::Error> {
                self.0.reference_gas_price(epoch).await
            }

            async fn protocol_config(&self) -> Result<ProtocolConfig, Self::Error> {
                self.0.protocol_config().await
            }
        }

        #[tokio::test]
        async fn finish_with_budget_requires_only_the_ledger_client() {
            let builder = super::builder_with(LedgerOnlyClient(TestClient));
            let txn = builder.finish_with_budget(123_456_789).await.unwrap();
            let iota_types::Transaction::V1(txn) = txn else {
                panic!("expected a V1 transaction");
            };
            assert_eq!(txn.gas_payment.budget, 123_456_789);
        }

        #[tokio::test]
        async fn finish_with_budget_overrides_the_setter_and_skips_the_clamp() {
            // 1 is below the network minimum (price * 1000), so a clamp would have changed it.
            let mut builder = super::builder_with(LedgerOnlyClient(TestClient));
            builder.gas_budget(2_000_000);
            let txn = builder.finish_with_budget(1).await.unwrap();
            let iota_types::Transaction::V1(txn) = txn else {
                panic!("expected a V1 transaction");
            };
            assert_eq!(txn.gas_payment.budget, 1);
        }
    }

    #[cfg(feature = "test-client")]
    mod budget_estimation {
        use iota_types::{Object, ObjectId, StructTag, Transaction, Version};

        use crate::{
            ObjectsPage, ProtocolConfig, TestClient, TestClientError, TransactionBuilderClientBase,
            TransactionBuilderLedgerClient, TransactionBuilderSimulationClient,
        };

        /// Forwards to [`TestClient`] but reports a fixed gas estimate, to exercise the estimation
        /// handling in `finish()`.
        struct FixedEstimateClient(TestClient, Option<u64>);

        impl TransactionBuilderClientBase for FixedEstimateClient {
            type Error = TestClientError;
        }

        impl TransactionBuilderLedgerClient for FixedEstimateClient {
            async fn object(
                &self,
                object_id: ObjectId,
                version: impl Into<Option<Version>>,
            ) -> Result<Option<Object>, Self::Error> {
                self.0.object(object_id, version).await
            }

            async fn objects(
                &self,
                struct_tag: Option<StructTag>,
                owner: iota_types::Address,
                cursor: Option<Vec<u8>>,
                limit: Option<usize>,
            ) -> Result<ObjectsPage, Self::Error> {
                self.0.objects(struct_tag, owner, cursor, limit).await
            }

            async fn reference_gas_price(
                &self,
                epoch: impl Into<Option<u64>>,
            ) -> Result<Option<u64>, Self::Error> {
                self.0.reference_gas_price(epoch).await
            }

            async fn protocol_config(&self) -> Result<ProtocolConfig, Self::Error> {
                self.0.protocol_config().await
            }
        }

        impl TransactionBuilderSimulationClient for FixedEstimateClient {
            type DryRunResult = ();

            async fn estimate_transaction_budget(
                &self,
                _transaction: &Transaction,
            ) -> Result<Option<u64>, Self::Error> {
                Ok(self.1)
            }

            async fn dry_run_transaction(
                &self,
                transaction: &Transaction,
                skip_checks: bool,
            ) -> Result<Self::DryRunResult, Self::Error> {
                self.0.dry_run_transaction(transaction, skip_checks).await
            }
        }

        #[tokio::test]
        async fn an_estimate_below_the_network_minimum_is_clamped() {
            let builder = super::builder_with(FixedEstimateClient(TestClient, Some(1)));
            let txn = builder.finish().await.unwrap();
            let iota_types::Transaction::V1(txn) = txn else {
                panic!("expected a V1 transaction");
            };
            // TestClient's reference gas price is 1000, so the enforced minimum is 1000 * 1000
            // rather than the estimated 1.
            assert_eq!(txn.gas_payment.budget, 1_000_000);
        }

        #[tokio::test]
        async fn no_estimate_and_no_budget_fails_with_missing_gas_budget() {
            let builder = super::builder_with(FixedEstimateClient(TestClient, None));
            assert!(matches!(
                builder.finish().await,
                Err(crate::error::TransactionBuilderError::MissingGasBudget)
            ));
        }

        #[tokio::test]
        async fn an_estimate_above_the_network_minimum_is_used_as_is() {
            let builder = super::builder_with(TestClient);
            let txn = builder.finish().await.unwrap();
            let iota_types::Transaction::V1(txn) = txn else {
                panic!("expected a V1 transaction");
            };
            // TestClient's estimate, above the 1_000_000 minimum.
            assert_eq!(txn.gas_payment.budget, 50_000_000);
        }

        #[tokio::test]
        async fn a_set_budget_skips_estimation_in_finish() {
            let mut builder = super::builder_with(TestClient);
            builder.gas_budget(7_000_000);
            let txn = builder.finish().await.unwrap();
            let iota_types::Transaction::V1(txn) = txn else {
                panic!("expected a V1 transaction");
            };
            // Not TestClient's 50_000_000 estimate.
            assert_eq!(txn.gas_payment.budget, 7_000_000);
        }
    }

    #[cfg(feature = "test-client")]
    mod gas_pagination {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        use iota_types::{
            MoveStruct, Object, ObjectData, ObjectId, Owner, StructTag, Transaction,
            TransactionDigest, Version,
        };

        use crate::{
            ObjectsPage, ProtocolConfig, TestClient, TestClientError, TransactionBuilderClientBase,
            TransactionBuilderLedgerClient, TransactionBuilderSimulationClient,
        };

        /// Serves gas coins in three single-coin pages and counts the `objects` calls, to pin how
        /// far automatic gas selection paginates. With `repeat_first_coin`, every page serves the
        /// same coin, one version newer and with a lower balance than on the page before.
        struct PagingClient {
            pages_served: Arc<AtomicUsize>,
            repeat_first_coin: bool,
        }

        impl TransactionBuilderClientBase for PagingClient {
            type Error = TestClientError;
        }

        impl TransactionBuilderLedgerClient for PagingClient {
            async fn object(
                &self,
                object_id: ObjectId,
                version: impl Into<Option<Version>>,
            ) -> Result<Option<Object>, Self::Error> {
                TestClient.object(object_id, version).await
            }

            async fn objects(
                &self,
                _struct_tag: Option<StructTag>,
                owner: iota_types::Address,
                cursor: Option<Vec<u8>>,
                _limit: Option<usize>,
            ) -> Result<ObjectsPage, Self::Error> {
                self.pages_served.fetch_add(1, Ordering::SeqCst);
                let page = cursor.map_or(0, |c| c[0]);
                let coin = if self.repeat_first_coin {
                    let coin_id = ObjectId::from_bytes([0xa0; ObjectId::LENGTH]).unwrap();
                    let balance = 1_000_000_000_000 - u64::from(page) * 100_000_000_000;
                    let mut contents = coin_id.as_bytes().to_vec();
                    contents.extend_from_slice(&balance.to_le_bytes());
                    let move_struct = MoveStruct::new(
                        StructTag::new_gas_coin().into(),
                        Version::from_u64(u64::from(page) + 1),
                        contents,
                    )
                    .unwrap();
                    Object::new(
                        ObjectData::Struct(move_struct),
                        Owner::Address(owner),
                        TransactionDigest::ZERO,
                        0,
                    )
                } else {
                    let coin_id = ObjectId::from_bytes([0xa0 + page; ObjectId::LENGTH]).unwrap();
                    let mut coin = TestClient.object(coin_id, None).await?.unwrap();
                    coin.owner = Owner::Address(owner);
                    coin
                };
                Ok(ObjectsPage {
                    data: vec![coin],
                    next_cursor: (page < 2).then(|| vec![page + 1]),
                })
            }

            async fn reference_gas_price(
                &self,
                epoch: impl Into<Option<u64>>,
            ) -> Result<Option<u64>, Self::Error> {
                TestClient.reference_gas_price(epoch).await
            }

            async fn protocol_config(&self) -> Result<ProtocolConfig, Self::Error> {
                TestClient.protocol_config().await
            }
        }

        impl TransactionBuilderSimulationClient for PagingClient {
            type DryRunResult = ();

            async fn estimate_transaction_budget(
                &self,
                transaction: &Transaction,
            ) -> Result<Option<u64>, Self::Error> {
                TestClient.estimate_transaction_budget(transaction).await
            }

            async fn dry_run_transaction(
                &self,
                transaction: &Transaction,
                skip_checks: bool,
            ) -> Result<Self::DryRunResult, Self::Error> {
                TestClient
                    .dry_run_transaction(transaction, skip_checks)
                    .await
            }
        }

        fn gas_coin_count(txn: &iota_types::Transaction) -> usize {
            let iota_types::Transaction::V1(txn) = txn else {
                panic!("expected a V1 transaction");
            };
            txn.gas_payment.objects.len()
        }

        #[tokio::test]
        async fn an_explicit_budget_stops_gas_selection_at_the_covering_page() {
            // `finish_with_budget` sets the budget before resolution, so gas selection stops as
            // soon as the first page covers it.
            let pages_served = Arc::new(AtomicUsize::new(0));
            let builder = super::builder_with(PagingClient {
                pages_served: pages_served.clone(),
                repeat_first_coin: false,
            });
            let txn = builder.finish_with_budget(1000).await.unwrap();
            assert_eq!(pages_served.load(Ordering::SeqCst), 1);
            assert_eq!(gas_coin_count(&txn), 1);
        }

        #[tokio::test]
        async fn a_budget_no_single_coin_covers_accumulates_pages() {
            // Each fabricated coin holds 1e12; a 1.5e12 budget needs two.
            let pages_served = Arc::new(AtomicUsize::new(0));
            let builder = super::builder_with(PagingClient {
                pages_served: pages_served.clone(),
                repeat_first_coin: false,
            });
            let txn = builder.finish_with_budget(1_500_000_000_000).await.unwrap();
            assert_eq!(pages_served.load(Ordering::SeqCst), 2);
            assert_eq!(gas_coin_count(&txn), 2);
        }

        #[tokio::test]
        async fn without_a_budget_gas_selection_walks_every_page() {
            let pages_served = Arc::new(AtomicUsize::new(0));
            let builder = super::builder_with(PagingClient {
                pages_served: pages_served.clone(),
                repeat_first_coin: false,
            });
            let txn = builder.finish().await.unwrap();
            assert_eq!(pages_served.load(Ordering::SeqCst), 3);
            assert_eq!(gas_coin_count(&txn), 3);
        }

        #[tokio::test]
        async fn a_coin_served_again_at_a_newer_version_is_kept_at_that_version() {
            // One coin repeated on every page never covers a 1.5e12 budget, so selection walks
            // every page and keeps the coin once, at the version from the last page.
            let pages_served = Arc::new(AtomicUsize::new(0));
            let builder = super::builder_with(PagingClient {
                pages_served: pages_served.clone(),
                repeat_first_coin: true,
            });
            let txn = builder.finish_with_budget(1_500_000_000_000).await.unwrap();
            assert_eq!(pages_served.load(Ordering::SeqCst), 3);
            let iota_types::Transaction::V1(txn) = txn else {
                panic!("expected a V1 transaction");
            };
            assert_eq!(txn.gas_payment.objects.len(), 1);
            assert_eq!(txn.gas_payment.objects[0].version, Version::from_u64(3));
        }
    }

    #[tokio::test]
    async fn test_finish() {
        let mut tx = TransactionBuilder::new(
            "0xc574ea804d9c1a27c886312e96c0e2c9cfd71923ebaeb3000d04b5e65fca2793"
                .parse()
                .unwrap(),
        );
        let coin_obj_id = "0x19406ea4d9609cd9422b85e6bf2486908f790b778c757aff805241f3f609f9b4";
        let coin_digest = "7opR9rFUYivSTqoJHvFb9p6p54THyHTatMG6id4JKZR9";
        let coin_version = Version::from_u64(2);
        let coin = ObjectReference::new(
            coin_obj_id.parse().unwrap(),
            coin_version,
            coin_digest.parse().unwrap(),
        );

        let recipient = Address::random();

        let result = tx.clone().finish();
        assert!(result.is_err());

        tx.transfer_objects(recipient, vec![coin]);
        tx.gas([ObjectReference::new(
            "0xd8792bce2743e002673752902c0e7348dfffd78638cb5367b0b85857bceb9821"
                .parse()
                .unwrap(),
            Version::from_u64(2),
            "2ZigdvsZn5BMeszscPQZq9z8ebnS2FpmAuRbAi9ednCk"
                .parse()
                .unwrap(),
        )]);
        tx.gas_price(1000);

        tx.finish().unwrap();
    }

    #[test]
    fn test_transaction_to_builder_roundtrip() {
        let sender: Address = "0xc574ea804d9c1a27c886312e96c0e2c9cfd71923ebaeb3000d04b5e65fca2793"
            .parse()
            .unwrap();
        let sponsor: Address = "0x0000a4984bd495d4346fa208ddff4f5d5e5ad48c21dec631ddebc99809f16900"
            .parse()
            .unwrap();
        let recipient = Address::random();
        let coin = ObjectReference::new(
            "0x19406ea4d9609cd9422b85e6bf2486908f790b778c757aff805241f3f609f9b4"
                .parse()
                .unwrap(),
            Version::from_u64(2),
            "7opR9rFUYivSTqoJHvFb9p6p54THyHTatMG6id4JKZR9"
                .parse()
                .unwrap(),
        );
        let gas_coin = ObjectReference::new(
            "0xd8792bce2743e002673752902c0e7348dfffd78638cb5367b0b85857bceb9821"
                .parse()
                .unwrap(),
            Version::from_u64(2),
            "2ZigdvsZn5BMeszscPQZq9z8ebnS2FpmAuRbAi9ednCk"
                .parse()
                .unwrap(),
        );

        // Build a transaction with multiple commands and a sponsor to exercise inputs, gas, and the
        // various builder fields.
        let mut tx = TransactionBuilder::new(sender);
        tx.transfer_objects(recipient, vec![coin]);
        tx.split_coins(crate::unresolved::Argument::Gas, [42u64]);
        tx.gas([gas_coin]);
        tx.gas_price(1000);
        tx.gas_budget(5_000_000);
        tx.sponsor(sponsor);
        tx.expiration(123);

        let original = tx.finish().unwrap();

        let rebuilt: TransactionBuilder = TransactionBuilder::try_from(original.clone()).unwrap();
        let roundtrip = rebuilt.finish().unwrap();

        assert_eq!(original, roundtrip);
    }

    #[test]
    fn test_transaction_to_builder_rejects_non_ptb() {
        // A non-programmable Transaction kind should not be accepted.
        let txn = Transaction::V1(iota_types::TransactionV1 {
            kind: iota_types::TransactionKind::AuthenticatorStateUpdateV1Deprecated,
            sender: Address::random(),
            gas_payment: iota_types::GasPayment {
                objects: vec![],
                owner: Address::random(),
                price: 0,
                budget: 0,
            },
            expiration: Default::default(),
        });
        assert!(matches!(
            TransactionBuilder::try_from(txn),
            Err(crate::error::TransactionBuilderError::UnsupportedTransactionKind)
        ));
    }

    /// Converting a transaction whose command names an input it does not have fails, rather than
    /// leaving an argument that could later name the gas coin.
    #[test]
    fn transaction_naming_a_missing_input_is_rejected() {
        let sender = Address::new([1; 32]);
        let txn = Transaction::V1(iota_types::TransactionV1 {
            kind: iota_types::TransactionKind::Programmable(iota_types::ProgrammableTransaction {
                inputs: vec![iota_types::Input::pure(&Address::new([7; 32]))],
                commands: vec![iota_types::Command::TransferObjects(
                    iota_types::TransferObjects {
                        objects: vec![iota_types::Argument::Input(1)],
                        address: iota_types::Argument::Input(0),
                    },
                )],
            }),
            sender,
            gas_payment: iota_types::GasPayment {
                objects: vec![ObjectReference::new(
                    iota_types::ObjectId::new([0x99; 32]),
                    Version::from_u64(1),
                    iota_types::ObjectDigest::new([0x99; 32]),
                )],
                owner: sender,
                price: 1000,
                budget: 5_000_000,
            },
            expiration: Default::default(),
        });

        let err = TransactionBuilder::try_from(txn).unwrap_err();
        assert!(
            matches!(
                err,
                crate::error::TransactionBuilderError::InvalidArgument {
                    command: 0,
                    argument: crate::unresolved::Argument::Input(1),
                }
            ),
            "{err}"
        );
    }

    /// The infallible conversion panics on a command naming an input the transaction does not have.
    #[test]
    #[should_panic(expected = "refers to an input or result it does not have")]
    fn converting_a_programmable_transaction_naming_a_missing_input_panics() {
        let _ = TransactionBuilder::from(iota_types::ProgrammableTransaction {
            inputs: Vec::new(),
            commands: vec![iota_types::Command::TransferObjects(
                iota_types::TransferObjects {
                    objects: vec![iota_types::Argument::Gas],
                    address: iota_types::Argument::Input(0),
                },
            )],
        });
    }

    /// A command may only use the results of the commands before it.
    #[test]
    fn programmable_transaction_using_a_later_result_is_rejected() {
        let ptb = iota_types::ProgrammableTransaction {
            inputs: vec![iota_types::Input::pure(&1u64)],
            commands: vec![iota_types::Command::SplitCoins(iota_types::SplitCoins {
                coin: iota_types::Argument::Result(0),
                amounts: vec![iota_types::Argument::Input(0)],
            })],
        };

        let err = TransactionBuilder::try_from_programmable_transaction(ptb).unwrap_err();
        assert!(
            matches!(
                err,
                crate::error::TransactionBuilderError::InvalidArgument {
                    command: 0,
                    argument: crate::unresolved::Argument::Result(0),
                }
            ),
            "{err}"
        );
    }

    /// Commands that use the results of earlier commands are accepted and survive the round trip
    /// unchanged.
    #[test]
    fn transaction_using_earlier_results_round_trips() {
        let sender = Address::new([1; 32]);
        let txn = Transaction::V1(iota_types::TransactionV1 {
            kind: iota_types::TransactionKind::Programmable(iota_types::ProgrammableTransaction {
                inputs: vec![
                    iota_types::Input::pure(&1u64),
                    iota_types::Input::pure(&Address::new([7; 32])),
                ],
                commands: vec![
                    iota_types::Command::SplitCoins(iota_types::SplitCoins {
                        coin: iota_types::Argument::Gas,
                        amounts: vec![iota_types::Argument::Input(0)],
                    }),
                    iota_types::Command::SplitCoins(iota_types::SplitCoins {
                        coin: iota_types::Argument::Gas,
                        amounts: vec![
                            iota_types::Argument::Input(0),
                            iota_types::Argument::Input(0),
                        ],
                    }),
                    iota_types::Command::MergeCoins(iota_types::MergeCoins {
                        coin: iota_types::Argument::Result(0),
                        coins_to_merge: vec![iota_types::Argument::NestedResult(1, 0)],
                    }),
                    iota_types::Command::TransferObjects(iota_types::TransferObjects {
                        objects: vec![
                            iota_types::Argument::Result(0),
                            iota_types::Argument::NestedResult(1, 1),
                        ],
                        address: iota_types::Argument::Input(1),
                    }),
                ],
            }),
            sender,
            gas_payment: iota_types::GasPayment {
                objects: vec![ObjectReference::new(
                    iota_types::ObjectId::new([0x99; 32]),
                    Version::from_u64(1),
                    iota_types::ObjectDigest::new([0x99; 32]),
                )],
                owner: sender,
                price: 1000,
                budget: 5_000_000,
            },
            expiration: Default::default(),
        });

        let rebuilt = TransactionBuilder::try_from(txn.clone()).unwrap();

        assert_eq!(rebuilt.finish().unwrap(), txn);
    }

    #[cfg(feature = "test-client")]
    mod sponsored_execution {
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        };

        use iota_crypto::ed25519::Ed25519PrivateKey;
        use iota_types::{
            Address, Object, ObjectId, ObjectReference, StructTag, Transaction, TransactionDigest,
            Version,
        };

        use crate::{
            GasSponsor, ObjectsPage, ProtocolConfig, SponsoredGas, TestClient, TestClientError,
            TransactionBuilderClientBase, TransactionBuilderExecutionClient,
            TransactionBuilderLedgerClient, TransactionBuilderSimulationClient,
            error::TransactionBuilderError,
        };

        const SPONSOR: &str = "0x3fbe60d0bb1a0a4e9e0e5e0b52c4be0fbcb0c1c0a0b5e0d0c0b0a0908070605e";
        const SPONSOR_COIN: &str =
            "0x8a7d6c5b4e3f2a1908172635445362718091a2b3c4d5e6f708192a3b4c5d6e7f";

        /// Records what the builder asked the sponsor for and what it handed over to be executed.
        #[derive(Default)]
        struct RecordingSponsor {
            reserved_budget: Mutex<Option<u64>>,
            executed: Mutex<Option<Transaction>>,
            wrong_digest: bool,
            owner_is_sender: bool,
            out_of_gas: bool,
        }

        impl RecordingSponsor {
            fn gas() -> SponsoredGas {
                SponsoredGas {
                    owner: SPONSOR.parse().unwrap(),
                    objects: vec![ObjectReference::new(
                        SPONSOR_COIN.parse().unwrap(),
                        Version::from_u64(7),
                        iota_types::ObjectDigest::ZERO,
                    )],
                }
            }
        }

        impl GasSponsor for RecordingSponsor {
            type Error = TestClientError;
            type Reservation = u64;

            async fn reserve_gas(
                &self,
                transaction: &Transaction,
            ) -> Result<(Self::Reservation, SponsoredGas), Self::Error> {
                if self.out_of_gas {
                    return Err(TestClientError("out of gas".to_owned()));
                }
                *self.reserved_budget.lock().unwrap() =
                    Some(transaction.as_v1().gas_payment.budget);
                let mut gas = Self::gas();
                if self.owner_is_sender {
                    gas.owner = transaction.as_v1().sender;
                }
                Ok((42, gas))
            }

            async fn execute_reserved(
                &self,
                _reservation: Self::Reservation,
                transaction: &Transaction,
                _signature: &iota_types::UserSignature,
            ) -> Result<TransactionDigest, Self::Error> {
                *self.executed.lock().unwrap() = Some(transaction.clone());
                Ok(if self.wrong_digest {
                    TransactionDigest::ZERO
                } else {
                    transaction.digest()
                })
            }
        }

        /// Forwards to [`TestClient`] but counts the owner-coin queries, so a test can show the
        /// sender's coins were never looked up.
        struct CountingClient(Arc<AtomicUsize>);

        impl TransactionBuilderClientBase for CountingClient {
            type Error = TestClientError;
        }

        impl TransactionBuilderLedgerClient for CountingClient {
            async fn object(
                &self,
                object_id: ObjectId,
                version: impl Into<Option<Version>>,
            ) -> Result<Option<Object>, Self::Error> {
                TestClient.object(object_id, version).await
            }

            async fn objects(
                &self,
                struct_tag: Option<StructTag>,
                owner: Address,
                cursor: Option<Vec<u8>>,
                limit: Option<usize>,
            ) -> Result<ObjectsPage, Self::Error> {
                self.0.fetch_add(1, Ordering::SeqCst);
                TestClient.objects(struct_tag, owner, cursor, limit).await
            }

            async fn reference_gas_price(
                &self,
                epoch: impl Into<Option<u64>>,
            ) -> Result<Option<u64>, Self::Error> {
                TestClient.reference_gas_price(epoch).await
            }

            async fn protocol_config(&self) -> Result<ProtocolConfig, Self::Error> {
                TestClient.protocol_config().await
            }
        }

        impl TransactionBuilderSimulationClient for CountingClient {
            type DryRunResult = ();

            async fn estimate_transaction_budget(
                &self,
                transaction: &Transaction,
            ) -> Result<Option<u64>, Self::Error> {
                TestClient.estimate_transaction_budget(transaction).await
            }

            async fn dry_run_transaction(
                &self,
                transaction: &Transaction,
                skip_checks: bool,
            ) -> Result<Self::DryRunResult, Self::Error> {
                TestClient
                    .dry_run_transaction(transaction, skip_checks)
                    .await
            }
        }

        impl TransactionBuilderExecutionClient for CountingClient {
            async fn execute_transaction(
                &self,
                signatures: &[iota_types::UserSignature],
                transaction: &Transaction,
                wait_for: impl Into<Option<crate::WaitForTransaction>>,
            ) -> Result<iota_types::TransactionEffects, Self::Error> {
                TestClient
                    .execute_transaction(signatures, transaction, wait_for)
                    .await
            }

            async fn wait_for_transaction(
                &self,
                digest: TransactionDigest,
                wait_for: crate::WaitForTransaction,
            ) -> Result<(), Self::Error> {
                TestClient.wait_for_transaction(digest, wait_for).await
            }

            async fn transaction_effects(
                &self,
                digest: TransactionDigest,
            ) -> Result<Option<iota_types::TransactionEffects>, Self::Error> {
                TestClient.transaction_effects(digest).await
            }
        }

        fn signer() -> Ed25519PrivateKey {
            Ed25519PrivateKey::new([9; 32])
        }

        /// The sponsor's payment replaces the sender's, and the sender's own coins are never
        /// queried to build it.
        #[tokio::test]
        async fn the_sponsor_supplies_the_whole_gas_payment() {
            let owner_queries = Arc::new(AtomicUsize::new(0));
            let builder = super::builder_with(CountingClient(owner_queries.clone()));
            let sponsor = RecordingSponsor::default();

            // TestClient reports no effects, so the refetch after execution is what fails;
            // everything up to the sponsor call already happened.
            let err = builder
                .execute_with_gas_sponsor(&sponsor, &signer())
                .await
                .unwrap_err();
            let executed = sponsor.executed.lock().unwrap().clone().unwrap();
            assert!(matches!(
                err,
                TransactionBuilderError::MissingTransaction(digest) if digest == executed.digest()
            ));

            assert_eq!(owner_queries.load(Ordering::SeqCst), 0);

            let Transaction::V1(txn) = executed else {
                panic!("expected a V1 transaction");
            };
            let expected = RecordingSponsor::gas();
            assert_eq!(txn.gas_payment.owner, expected.owner);
            assert_eq!(txn.gas_payment.objects, expected.objects);
            // TestClient's estimate, reserved and then paid with.
            assert_eq!(*sponsor.reserved_budget.lock().unwrap(), Some(50_000_000));
            assert_eq!(txn.gas_payment.budget, 50_000_000);
        }

        #[tokio::test]
        async fn a_set_budget_is_reserved_as_is() {
            let mut builder = super::builder_with(TestClient);
            builder.gas_budget(7_000_000);
            let sponsor = RecordingSponsor::default();

            let _ = builder.execute_with_gas_sponsor(&sponsor, &signer()).await;

            assert_eq!(*sponsor.reserved_budget.lock().unwrap(), Some(7_000_000));
        }

        #[tokio::test]
        async fn gas_coins_set_on_the_builder_are_rejected() {
            let mut builder = super::builder_with(TestClient);
            builder.gas([
                "0x19406ea4d9609cd9422b85e6bf2486908f790b778c757aff805241f3f609f9b4"
                    .parse::<ObjectId>()
                    .unwrap(),
            ]);
            let sponsor = RecordingSponsor::default();

            assert!(matches!(
                builder.execute_with_gas_sponsor(&sponsor, &signer()).await,
                Err(TransactionBuilderError::SponsorGasConflict)
            ));
            assert!(sponsor.reserved_budget.lock().unwrap().is_none());
        }

        #[tokio::test]
        async fn a_sponsor_address_set_on_the_builder_is_rejected() {
            let mut builder = super::builder_with(TestClient);
            builder.sponsor(SPONSOR.parse().unwrap());
            let sponsor = RecordingSponsor::default();

            assert!(matches!(
                builder.execute_with_gas_sponsor(&sponsor, &signer()).await,
                Err(TransactionBuilderError::SponsorAddressConflict { .. })
            ));
            assert!(sponsor.reserved_budget.lock().unwrap().is_none());
        }

        #[tokio::test]
        async fn a_wrong_digest_from_the_sponsor_is_rejected() {
            let builder = super::builder_with(TestClient);
            let sponsor = RecordingSponsor {
                wrong_digest: true,
                ..Default::default()
            };

            let err = builder
                .execute_with_gas_sponsor(&sponsor, &signer())
                .await
                .unwrap_err();
            let executed = sponsor.executed.lock().unwrap().clone().unwrap();
            assert!(matches!(
                err,
                TransactionBuilderError::SponsorDigestMismatch { expected, got }
                    if expected == executed.digest() && got == TransactionDigest::ZERO
            ));
        }

        #[tokio::test]
        async fn a_sponsor_naming_the_sender_as_gas_owner_is_rejected() {
            let builder = super::builder_with(TestClient);
            let sponsor = RecordingSponsor {
                owner_is_sender: true,
                ..Default::default()
            };

            assert!(matches!(
                builder.execute_with_gas_sponsor(&sponsor, &signer()).await,
                Err(TransactionBuilderError::SponsorIsSender { .. })
            ));
            assert!(sponsor.executed.lock().unwrap().is_none());
        }

        #[tokio::test]
        async fn an_error_from_the_sponsor_is_returned_as_a_gas_sponsor_error() {
            let builder = super::builder_with(TestClient);
            let sponsor = RecordingSponsor {
                out_of_gas: true,
                ..Default::default()
            };

            let err = builder
                .execute_with_gas_sponsor(&sponsor, &signer())
                .await
                .unwrap_err();
            assert!(
                matches!(&err, TransactionBuilderError::GasSponsor(_))
                    && err.to_string().contains("out of gas"),
                "{err}"
            );
        }

        #[tokio::test]
        async fn the_effects_the_client_reports_are_returned() {
            let client = crate::test_utils::ScriptedClient::default();
            let sponsor = RecordingSponsor::default();

            let effects = super::builder_with(&client)
                .execute_with_gas_sponsor(&sponsor, &signer())
                .await
                .unwrap();

            let executed = sponsor.executed.lock().unwrap().clone().unwrap();
            assert_eq!(effects, crate::test_utils::effects_of(executed.digest()));
        }

        fn offline_builder() -> crate::TransactionBuilder {
            let mut builder = crate::TransactionBuilder::new(
                "0xc574ea804d9c1a27c886312e96c0e2c9cfd71923ebaeb3000d04b5e65fca2793"
                    .parse()
                    .unwrap(),
            );
            builder
                .gas_price(1000)
                .gas_budget(7_000_000)
                .move_call(Address::STD, "u64", "sqrt")
                .arguments([64u64]);
            builder
        }

        #[tokio::test]
        async fn offline_returns_the_digest_of_the_signed_transaction() {
            let sponsor = RecordingSponsor::default();

            let digest = offline_builder()
                .execute_with_gas_sponsor(&sponsor, &signer())
                .await
                .unwrap();

            let executed = sponsor.executed.lock().unwrap().clone().unwrap();
            assert_eq!(digest, executed.digest());
        }

        #[tokio::test]
        async fn offline_rejects_a_wrong_digest_from_the_sponsor() {
            let sponsor = RecordingSponsor {
                wrong_digest: true,
                ..Default::default()
            };

            let err = offline_builder()
                .execute_with_gas_sponsor(&sponsor, &signer())
                .await
                .unwrap_err();
            let executed = sponsor.executed.lock().unwrap().clone().unwrap();
            assert!(matches!(
                err,
                TransactionBuilderError::SponsorDigestMismatch { expected, got }
                    if expected == executed.digest() && got == TransactionDigest::ZERO
            ));
        }

        #[tokio::test]
        async fn offline_rejects_a_sponsor_address_set_on_the_builder() {
            let mut builder = offline_builder();
            builder.sponsor(SPONSOR.parse().unwrap());
            let sponsor = RecordingSponsor::default();

            assert!(matches!(
                builder.execute_with_gas_sponsor(&sponsor, &signer()).await,
                Err(TransactionBuilderError::SponsorAddressConflict { .. })
            ));
            assert!(sponsor.reserved_budget.lock().unwrap().is_none());
        }

        #[tokio::test]
        async fn offline_rejects_gas_coins_set_on_the_builder() {
            let mut builder = offline_builder();
            builder.gas(RecordingSponsor::gas().objects);
            let sponsor = RecordingSponsor::default();

            assert!(matches!(
                builder.execute_with_gas_sponsor(&sponsor, &signer()).await,
                Err(TransactionBuilderError::SponsorGasConflict)
            ));
            assert!(sponsor.reserved_budget.lock().unwrap().is_none());
        }

        /// Without a client there is no estimate to fall back on.
        #[tokio::test]
        async fn offline_requires_a_gas_budget() {
            let mut builder = crate::TransactionBuilder::new(Address::ZERO);
            builder
                .gas_price(1000)
                .move_call(Address::STD, "u64", "sqrt")
                .arguments([64u64]);
            let sponsor = RecordingSponsor::default();

            assert!(matches!(
                builder.execute_with_gas_sponsor(&sponsor, &signer()).await,
                Err(TransactionBuilderError::MissingGasBudget)
            ));
            assert!(sponsor.reserved_budget.lock().unwrap().is_none());
        }

        #[tokio::test]
        async fn offline_rejects_a_sponsor_naming_the_sender_as_gas_owner() {
            let builder = offline_builder();
            let sponsor = RecordingSponsor {
                owner_is_sender: true,
                ..Default::default()
            };

            assert!(matches!(
                builder.execute_with_gas_sponsor(&sponsor, &signer()).await,
                Err(TransactionBuilderError::SponsorIsSender { .. })
            ));
            assert!(sponsor.executed.lock().unwrap().is_none());
        }
    }

    #[cfg(feature = "test-client")]
    mod gas_limits {
        use iota_types::{
            Object, ObjectId, StructTag, Transaction, TransactionDigest, TransactionEffects,
            UserSignature, Version,
        };

        use crate::{
            GasSponsor, ObjectsPage, ProtocolConfig, SponsoredGas, TestClient, TestClientError,
            TransactionBuilderClientBase, TransactionBuilderExecutionClient,
            TransactionBuilderLedgerClient, TransactionBuilderSimulationClient, WaitForTransaction,
            error::TransactionBuilderError,
        };

        const MAX_GAS_PRICE: u64 = 100_000;
        const MAX_TX_GAS: u64 = 50_000_000_000;

        struct GasAnswersClient {
            price: u64,
            estimate: u64,
            without_limits: bool,
        }

        impl TransactionBuilderClientBase for GasAnswersClient {
            type Error = TestClientError;
        }

        impl TransactionBuilderLedgerClient for GasAnswersClient {
            async fn object(
                &self,
                object_id: ObjectId,
                version: impl Into<Option<Version>>,
            ) -> Result<Option<Object>, Self::Error> {
                TestClient.object(object_id, version).await
            }

            async fn objects(
                &self,
                struct_tag: Option<StructTag>,
                owner: iota_types::Address,
                cursor: Option<Vec<u8>>,
                limit: Option<usize>,
            ) -> Result<ObjectsPage, Self::Error> {
                TestClient.objects(struct_tag, owner, cursor, limit).await
            }

            async fn reference_gas_price(
                &self,
                _epoch: impl Into<Option<u64>>,
            ) -> Result<Option<u64>, Self::Error> {
                Ok(Some(self.price))
            }

            async fn protocol_config(&self) -> Result<ProtocolConfig, Self::Error> {
                let mut config = TestClient.protocol_config().await?;
                if self.without_limits {
                    config.attributes.remove("max_gas_price");
                    config.attributes.remove("max_tx_gas");
                }
                Ok(config)
            }
        }

        impl TransactionBuilderSimulationClient for GasAnswersClient {
            type DryRunResult = ();

            async fn estimate_transaction_budget(
                &self,
                _transaction: &Transaction,
            ) -> Result<Option<u64>, Self::Error> {
                Ok(Some(self.estimate))
            }

            async fn dry_run_transaction(
                &self,
                transaction: &Transaction,
                skip_checks: bool,
            ) -> Result<Self::DryRunResult, Self::Error> {
                TestClient
                    .dry_run_transaction(transaction, skip_checks)
                    .await
            }
        }

        impl TransactionBuilderExecutionClient for GasAnswersClient {
            async fn execute_transaction(
                &self,
                signatures: &[UserSignature],
                transaction: &Transaction,
                wait_for: impl Into<Option<WaitForTransaction>>,
            ) -> Result<TransactionEffects, Self::Error> {
                TestClient
                    .execute_transaction(signatures, transaction, wait_for)
                    .await
            }

            async fn wait_for_transaction(
                &self,
                digest: TransactionDigest,
                wait_for: WaitForTransaction,
            ) -> Result<(), Self::Error> {
                TestClient.wait_for_transaction(digest, wait_for).await
            }

            async fn transaction_effects(
                &self,
                digest: TransactionDigest,
            ) -> Result<Option<TransactionEffects>, Self::Error> {
                TestClient.transaction_effects(digest).await
            }
        }

        struct UnreachableSponsor;

        impl GasSponsor for UnreachableSponsor {
            type Error = TestClientError;
            type Reservation = ();

            async fn reserve_gas(
                &self,
                _transaction: &Transaction,
            ) -> Result<(Self::Reservation, SponsoredGas), Self::Error> {
                unreachable!("the gas is checked before it is reserved")
            }

            async fn execute_reserved(
                &self,
                _reservation: Self::Reservation,
                _transaction: &Transaction,
                _signature: &UserSignature,
            ) -> Result<TransactionDigest, Self::Error> {
                unreachable!("the gas is checked before it is reserved")
            }
        }

        fn is_above_limit(
            result: Result<impl Sized, TransactionBuilderError>,
            key: &str,
            expected_value: u64,
            expected_limit: u64,
        ) -> bool {
            matches!(
                result,
                Err(TransactionBuilderError::GasAboveProtocolLimit { name, value, limit })
                    if name == key && value == expected_value && limit == expected_limit
            )
        }

        #[tokio::test]
        async fn values_at_the_limits_are_used() {
            let builder = super::builder_with(GasAnswersClient {
                price: MAX_GAS_PRICE,
                estimate: MAX_TX_GAS,
                without_limits: false,
            });
            let txn = builder.finish().await.unwrap();
            assert_eq!(txn.as_v1().gas_payment.price, MAX_GAS_PRICE);
            assert_eq!(txn.as_v1().gas_payment.budget, MAX_TX_GAS);
        }

        #[tokio::test]
        async fn a_client_without_the_limits_is_not_checked() {
            let builder = super::builder_with(GasAnswersClient {
                price: MAX_GAS_PRICE + 1,
                estimate: MAX_TX_GAS + 1,
                without_limits: true,
            });
            let txn = builder.finish().await.unwrap();
            assert_eq!(txn.as_v1().gas_payment.price, MAX_GAS_PRICE + 1);
            assert_eq!(txn.as_v1().gas_payment.budget, MAX_TX_GAS + 1);
        }

        #[tokio::test]
        async fn a_price_above_max_gas_price_is_rejected() {
            let builder = super::builder_with(GasAnswersClient {
                price: MAX_GAS_PRICE + 1,
                estimate: 50_000_000,
                without_limits: false,
            });
            assert!(is_above_limit(
                builder.finish().await,
                "max_gas_price",
                MAX_GAS_PRICE + 1,
                MAX_GAS_PRICE
            ));
        }

        #[tokio::test]
        async fn a_budget_estimate_above_max_tx_gas_is_rejected() {
            let builder = super::builder_with(GasAnswersClient {
                price: 1000,
                estimate: MAX_TX_GAS + 1,
                without_limits: false,
            });
            assert!(is_above_limit(
                builder.finish().await,
                "max_tx_gas",
                MAX_TX_GAS + 1,
                MAX_TX_GAS
            ));
        }

        #[tokio::test]
        async fn a_sponsored_budget_estimate_above_max_tx_gas_is_rejected() {
            let builder = super::builder_with(GasAnswersClient {
                price: 1000,
                estimate: MAX_TX_GAS + 1,
                without_limits: false,
            });
            let signer = iota_crypto::ed25519::Ed25519PrivateKey::new([9; 32]);
            assert!(is_above_limit(
                builder
                    .execute_with_gas_sponsor(&UnreachableSponsor, &signer)
                    .await,
                "max_tx_gas",
                MAX_TX_GAS + 1,
                MAX_TX_GAS
            ));
        }
    }
}
