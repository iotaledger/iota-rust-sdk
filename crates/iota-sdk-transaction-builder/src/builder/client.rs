// Copyright (c) 2025 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use iota_types::{
    Address, Object, ObjectId, StructTag, Transaction, TransactionDigest, TransactionEffects,
    UserSignature, Version,
};

use crate::error::{LookupError, TransactionBuilderError};

/// Determines what to wait for after executing a transaction.
#[derive(Default)]
#[non_exhaustive]
pub enum WaitForTransaction {
    /// Indicates that the fullnode returns the transaction when queried by its digest, and that
    /// subsequent transactions can reference the objects it created by their IDs.
    ///
    /// **Warning:** Query results, whether served by the node or an indexer, are only guaranteed
    /// to be up to date with the transaction once it is [`WaitForTransaction::Finalized`]. That
    /// includes automatic gas selection, so a transaction built right after this one without
    /// explicit gas coins may select a gas coin this one already spent.
    IndexedOnNode,
    /// Indicates that the transaction has been included in a checkpoint and that queries through
    /// the client reflect its effects.
    #[default]
    Finalized,
}

/// One page of objects plus an optional cursor for the next page. See
/// [`TransactionBuilderLedgerClient::objects`].
#[derive(Clone, Debug)]
pub struct ObjectsPage {
    /// The objects in this page.
    pub data: Vec<Object>,
    /// Opaque continuation cursor for fetching the next page; `None` when no further pages exist.
    /// Pass it back as the `cursor` argument to [`TransactionBuilderLedgerClient::objects`] to
    /// advance.
    pub next_cursor: Option<Vec<u8>>,
}

/// Transport-neutral view of the chain's protocol configuration: a flat map of attribute name to
/// value, parsed by callers as needed.
#[derive(Clone, Debug, Default)]
pub struct ProtocolConfig {
    pub(crate) attributes: BTreeMap<String, String>,
}

impl ProtocolConfig {
    /// Builds a config from attributes keyed by their canonical protocol name (e.g.
    /// `"max_gas_payment_objects"`).
    pub fn new(attributes: BTreeMap<String, String>) -> Self {
        Self { attributes }
    }

    /// All available configuration attributes, keyed by their canonical protocol name (e.g.
    /// `"max_gas_payment_objects"`).
    pub fn attributes(&self) -> &BTreeMap<String, String> {
        &self.attributes
    }

    /// Looks up one attribute by its canonical protocol name.
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.get(name).map(String::as_str)
    }
}

/// Base trait shared by the transaction builder client traits, carrying the client's error type.
pub trait TransactionBuilderClientBase {
    /// The error type for this client.
    type Error: 'static + std::error::Error + Send + Sync;
}

/// Read-only access to ledger state: everything the Transaction Builder needs to resolve and build
/// a transaction ([`finish_with_budget`](crate::TransactionBuilder::finish_with_budget)).
pub trait TransactionBuilderLedgerClient: TransactionBuilderClientBase {
    /// Fetch an object
    fn object(
        &self,
        object_id: ObjectId,
        version: impl Into<Option<Version>>,
    ) -> impl std::future::Future<Output = Result<Option<Object>, Self::Error>>;

    /// Fetch several objects at once, returning them in the order they were requested with `None`
    /// in place of any object that does not exist.
    ///
    /// The default impl calls [`object`](Self::object) once per entry, costing one round trip each.
    /// Clients whose transport can fetch a batch (such as gRPC's `GetObjects`) should override it.
    fn objects_by_id(
        &self,
        object_ids: &[(ObjectId, Option<Version>)],
    ) -> impl std::future::Future<Output = Result<Vec<Option<Object>>, Self::Error>> {
        async move {
            let mut objects = Vec::with_capacity(object_ids.len());
            for (object_id, version) in object_ids {
                objects.push(self.object(*object_id, *version).await?);
            }
            Ok(objects)
        }
    }

    /// Fetch one page of objects matching the filter, returning the page contents and a
    /// continuation cursor (when more pages exist).
    ///
    /// The cursor is opaque to callers — both GraphQL (base64-encoded JSON/BCS) and gRPC
    /// (`prost::bytes::Bytes` page token) formats fit into `Option<Vec<u8>>`. Pass `None` to start
    /// from the beginning; pass the cursor returned by a previous call to advance.
    fn objects(
        &self,
        struct_tag: Option<StructTag>,
        owner: Address,
        cursor: Option<Vec<u8>>,
        limit: Option<usize>,
    ) -> impl std::future::Future<Output = Result<ObjectsPage, Self::Error>>;

    /// Fetch the chain's protocol configuration.
    fn protocol_config(
        &self,
    ) -> impl std::future::Future<Output = Result<ProtocolConfig, Self::Error>>;

    /// Get the reference gas price
    fn reference_gas_price(
        &self,
        epoch: impl Into<Option<u64>>,
    ) -> impl std::future::Future<Output = Result<Option<u64>, Self::Error>>;
}

/// Check that `object`, as answered by a [`TransactionBuilderLedgerClient`], is the object
/// requested as `object_id`.
pub(crate) fn check_object_identity(
    object_id: ObjectId,
    object: &Object,
) -> Result<(), TransactionBuilderError> {
    if object.id() == object_id {
        Ok(())
    } else {
        Err(LookupError::ObjectIdMismatch {
            requested: object_id,
            returned: object.id(),
        }
        .into())
    }
}

/// Transaction simulation: dry runs and the gas budget estimation built on them
/// ([`finish`](crate::TransactionBuilder::finish),
/// [`dry_run`](crate::TransactionBuilder::dry_run)).
pub trait TransactionBuilderSimulationClient: TransactionBuilderClientBase {
    /// The result of a dry run.
    type DryRunResult;

    /// Estimate the gas budget needed for a transaction, typically by simulating it and reading the
    /// gas cost from the result. `Ok(None)` means no estimate is available;
    /// [`finish`](crate::TransactionBuilder::finish) then fails unless a budget was set explicitly.
    fn estimate_transaction_budget(
        &self,
        transaction: &Transaction,
    ) -> impl std::future::Future<Output = Result<Option<u64>, Self::Error>>;

    /// Dry run a transaction
    fn dry_run_transaction(
        &self,
        transaction: &Transaction,
        skip_checks: bool,
    ) -> impl std::future::Future<Output = Result<Self::DryRunResult, Self::Error>>;
}

/// Transaction execution: submitting a transaction and tracking its result
/// ([`execute`](crate::TransactionBuilder::execute)).
pub trait TransactionBuilderExecutionClient: TransactionBuilderClientBase {
    /// Execute a transaction
    ///
    /// If the wait fails, the error is returned although the transaction was executed, and its
    /// effects are lost. To keep them, pass `None` and call
    /// [`wait_for_transaction`](Self::wait_for_transaction) afterwards.
    fn execute_transaction(
        &self,
        signatures: &[UserSignature],
        transaction: &Transaction,
        wait_for: impl Into<Option<WaitForTransaction>>,
    ) -> impl std::future::Future<Output = Result<TransactionEffects, Self::Error>>;

    /// Wait for the indexing or finalization of a transaction by its digest.
    fn wait_for_transaction(
        &self,
        digest: TransactionDigest,
        wait_for: WaitForTransaction,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>>;

    /// Fetch the effects of an executed transaction
    fn transaction_effects(
        &self,
        digest: TransactionDigest,
    ) -> impl std::future::Future<Output = Result<Option<TransactionEffects>, Self::Error>>;
}

/// A full transaction builder client: ledger reads, simulation, and execution.
///
/// This is a blanket alias — do not implement it directly. Implement
/// [`TransactionBuilderLedgerClient`], [`TransactionBuilderSimulationClient`], and
/// [`TransactionBuilderExecutionClient`] instead, and this trait is implemented automatically.
pub trait TransactionBuilderClient:
    TransactionBuilderLedgerClient
    + TransactionBuilderSimulationClient
    + TransactionBuilderExecutionClient
{
}

impl<T> TransactionBuilderClient for T where
    T: TransactionBuilderLedgerClient
        + TransactionBuilderSimulationClient
        + TransactionBuilderExecutionClient
{
}

impl<T: TransactionBuilderClientBase> TransactionBuilderClientBase for &T {
    type Error = T::Error;
}

impl<T: TransactionBuilderLedgerClient> TransactionBuilderLedgerClient for &T {
    fn object(
        &self,
        object_id: ObjectId,
        version: impl Into<Option<Version>>,
    ) -> impl std::future::Future<Output = Result<Option<Object>, Self::Error>> {
        (*self).object(object_id, version)
    }

    fn objects_by_id(
        &self,
        object_ids: &[(ObjectId, Option<Version>)],
    ) -> impl std::future::Future<Output = Result<Vec<Option<Object>>, Self::Error>> {
        (*self).objects_by_id(object_ids)
    }

    fn objects(
        &self,
        struct_tag: Option<StructTag>,
        owner: Address,
        cursor: Option<Vec<u8>>,
        limit: Option<usize>,
    ) -> impl std::future::Future<Output = Result<ObjectsPage, Self::Error>> {
        (*self).objects(struct_tag, owner, cursor, limit)
    }

    fn protocol_config(
        &self,
    ) -> impl std::future::Future<Output = Result<ProtocolConfig, Self::Error>> {
        (*self).protocol_config()
    }

    fn reference_gas_price(
        &self,
        epoch: impl Into<Option<u64>>,
    ) -> impl std::future::Future<Output = Result<Option<u64>, Self::Error>> {
        (*self).reference_gas_price(epoch)
    }
}

impl<T: TransactionBuilderSimulationClient> TransactionBuilderSimulationClient for &T {
    type DryRunResult = T::DryRunResult;

    fn estimate_transaction_budget(
        &self,
        transaction: &Transaction,
    ) -> impl std::future::Future<Output = Result<Option<u64>, Self::Error>> {
        (*self).estimate_transaction_budget(transaction)
    }

    fn dry_run_transaction(
        &self,
        transaction: &Transaction,
        skip_checks: bool,
    ) -> impl std::future::Future<Output = Result<Self::DryRunResult, Self::Error>> {
        (*self).dry_run_transaction(transaction, skip_checks)
    }
}

impl<T: TransactionBuilderExecutionClient> TransactionBuilderExecutionClient for &T {
    fn execute_transaction(
        &self,
        signatures: &[UserSignature],
        transaction: &Transaction,
        wait_for: impl Into<Option<WaitForTransaction>>,
    ) -> impl std::future::Future<Output = Result<TransactionEffects, Self::Error>> {
        (*self).execute_transaction(signatures, transaction, wait_for)
    }

    fn wait_for_transaction(
        &self,
        digest: TransactionDigest,
        wait_for: WaitForTransaction,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> {
        (*self).wait_for_transaction(digest, wait_for)
    }

    fn transaction_effects(
        &self,
        digest: TransactionDigest,
    ) -> impl std::future::Future<Output = Result<Option<TransactionEffects>, Self::Error>> {
        (*self).transaction_effects(digest)
    }
}

impl<T: TransactionBuilderClientBase> TransactionBuilderClientBase for std::sync::Arc<T> {
    type Error = T::Error;
}

impl<T: TransactionBuilderLedgerClient> TransactionBuilderLedgerClient for std::sync::Arc<T> {
    fn object(
        &self,
        object_id: ObjectId,
        version: impl Into<Option<Version>>,
    ) -> impl std::future::Future<Output = Result<Option<Object>, Self::Error>> {
        self.as_ref().object(object_id, version)
    }

    fn objects_by_id(
        &self,
        object_ids: &[(ObjectId, Option<Version>)],
    ) -> impl std::future::Future<Output = Result<Vec<Option<Object>>, Self::Error>> {
        self.as_ref().objects_by_id(object_ids)
    }

    fn objects(
        &self,
        struct_tag: Option<StructTag>,
        owner: Address,
        cursor: Option<Vec<u8>>,
        limit: Option<usize>,
    ) -> impl std::future::Future<Output = Result<ObjectsPage, Self::Error>> {
        self.as_ref().objects(struct_tag, owner, cursor, limit)
    }

    fn protocol_config(
        &self,
    ) -> impl std::future::Future<Output = Result<ProtocolConfig, Self::Error>> {
        self.as_ref().protocol_config()
    }

    fn reference_gas_price(
        &self,
        epoch: impl Into<Option<u64>>,
    ) -> impl std::future::Future<Output = Result<Option<u64>, Self::Error>> {
        self.as_ref().reference_gas_price(epoch)
    }
}

impl<T: TransactionBuilderSimulationClient> TransactionBuilderSimulationClient
    for std::sync::Arc<T>
{
    type DryRunResult = T::DryRunResult;

    fn estimate_transaction_budget(
        &self,
        transaction: &Transaction,
    ) -> impl std::future::Future<Output = Result<Option<u64>, Self::Error>> {
        self.as_ref().estimate_transaction_budget(transaction)
    }

    fn dry_run_transaction(
        &self,
        transaction: &Transaction,
        skip_checks: bool,
    ) -> impl std::future::Future<Output = Result<Self::DryRunResult, Self::Error>> {
        self.as_ref().dry_run_transaction(transaction, skip_checks)
    }
}

impl<T: TransactionBuilderExecutionClient> TransactionBuilderExecutionClient for std::sync::Arc<T> {
    fn execute_transaction(
        &self,
        signatures: &[UserSignature],
        transaction: &Transaction,
        wait_for: impl Into<Option<WaitForTransaction>>,
    ) -> impl std::future::Future<Output = Result<TransactionEffects, Self::Error>> {
        self.as_ref()
            .execute_transaction(signatures, transaction, wait_for)
    }

    fn wait_for_transaction(
        &self,
        digest: TransactionDigest,
        wait_for: WaitForTransaction,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> {
        self.as_ref().wait_for_transaction(digest, wait_for)
    }

    fn transaction_effects(
        &self,
        digest: TransactionDigest,
    ) -> impl std::future::Future<Output = Result<Option<TransactionEffects>, Self::Error>> {
        self.as_ref().transaction_effects(digest)
    }
}

#[cfg(feature = "test-client")]
pub(crate) mod test_client {
    //! Test utilities for the transaction builder.

    use iota_types::{
        Address, MoveStruct, Object, ObjectData, ObjectId, Owner, StructTag, Transaction,
        TransactionDigest, TransactionEffects, UserSignature, Version,
    };

    use super::{
        TransactionBuilderClientBase, TransactionBuilderExecutionClient,
        TransactionBuilderLedgerClient, TransactionBuilderSimulationClient, WaitForTransaction,
    };
    use crate::{
        ObjectsPage,
        builder::{
            BASE_TX_COST_FIXED_KEY, MAX_GAS_PAYMENT_OBJECTS_KEY, MAX_GAS_PRICE_KEY, MAX_TX_GAS_KEY,
        },
    };

    /// Balance, in NANOS, of every fabricated coin. Large enough to cover any gas budget the
    /// builder might estimate in a doc test or example.
    const FABRICATED_COIN_BALANCE: u64 = 1_000_000_000_000;

    /// Build a fabricated gas coin (`0x2::coin::Coin<0x2::iota::IOTA>`) with the given id, owner
    /// and balance.
    ///
    /// The contents are the BCS layout the coin resolution code expects: the 32-byte object id
    /// followed by the little-endian `u64` balance.
    fn fabricated_coin(object_id: ObjectId, owner: Owner, balance: u64) -> Object {
        let mut contents = Vec::with_capacity(ObjectId::LENGTH + std::mem::size_of::<u64>());
        contents.extend_from_slice(object_id.as_ref());
        contents.extend_from_slice(&balance.to_le_bytes());
        let move_struct = MoveStruct::new(
            StructTag::new_gas_coin().into(),
            Version::from_u64(1),
            contents,
        )
        .expect("contents always contain a full object id");
        Object::new(
            ObjectData::Struct(move_struct),
            owner,
            TransactionDigest::ZERO,
            0,
        )
    }

    /// A test client that implements the transaction builder client traits by fabricating objects
    /// on demand.
    ///
    /// It is useful for building transactions in tests, examples, and doc tests where a live
    /// network connection is not available. Object lookups resolve to a synthesized gas coin owned
    /// by an address (shared system objects such as the system state object resolve as shared), and
    /// gas selection always finds a single funded coin. This is enough to drive
    /// [`finish`](crate::TransactionBuilder::finish) to completion, but the resulting transaction
    /// references made-up objects and cannot be executed —
    /// [`execute_transaction`](TransactionBuilderExecutionClient::execute_transaction) returns an
    /// error.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct TestClient;

    /// Error type for [`TestClient`].
    #[derive(Clone, Debug, thiserror::Error)]
    #[error("TestClientError: {0}")]
    pub struct TestClientError(pub String);

    impl TransactionBuilderClientBase for TestClient {
        type Error = TestClientError;
    }

    impl TransactionBuilderLedgerClient for TestClient {
        async fn object(
            &self,
            object_id: ObjectId,
            _version: impl Into<Option<Version>>,
        ) -> Result<Option<Object>, Self::Error> {
            // System objects (e.g. the system state object used by staking) are shared; everything
            // else resolves as an address-owned coin.
            let owner = if object_id == ObjectId::SYSTEM_STATE || object_id == ObjectId::CLOCK {
                Owner::Shared(Version::from_u64(1))
            } else {
                Owner::Address(Address::ZERO)
            };
            Ok(Some(fabricated_coin(
                object_id,
                owner,
                FABRICATED_COIN_BALANCE,
            )))
        }

        async fn objects(
            &self,
            _struct_tag: Option<StructTag>,
            owner: Address,
            _cursor: Option<Vec<u8>>,
            _limit: Option<usize>,
        ) -> Result<ObjectsPage, Self::Error> {
            // A single funded gas coin owned by the requested owner is enough for the builder's
            // automatic gas selection. Its id is a fixed sentinel that won't collide with the
            // object ids used in examples.
            let gas_coin_id = ObjectId::from_bytes([0xee; ObjectId::LENGTH])
                .expect("32 bytes is a valid object id");
            let owner = Owner::Address(owner);
            Ok(ObjectsPage {
                data: vec![fabricated_coin(gas_coin_id, owner, FABRICATED_COIN_BALANCE)],
                next_cursor: None,
            })
        }

        async fn reference_gas_price(
            &self,
            _epoch: impl Into<Option<u64>>,
        ) -> Result<Option<u64>, Self::Error> {
            Ok(Some(1000))
        }

        async fn protocol_config(&self) -> Result<super::ProtocolConfig, Self::Error> {
            let mut config = super::ProtocolConfig::default();
            config
                .attributes
                .insert(BASE_TX_COST_FIXED_KEY.to_owned(), "1000".to_owned());
            config
                .attributes
                .insert(MAX_GAS_PAYMENT_OBJECTS_KEY.to_owned(), "256".to_owned());
            config
                .attributes
                .insert(MAX_GAS_PRICE_KEY.to_owned(), "100000".to_owned());
            config
                .attributes
                .insert(MAX_TX_GAS_KEY.to_owned(), "50000000000".to_owned());
            Ok(config)
        }
    }

    impl TransactionBuilderSimulationClient for TestClient {
        type DryRunResult = ();

        async fn estimate_transaction_budget(
            &self,
            _transaction: &Transaction,
        ) -> Result<Option<u64>, Self::Error> {
            Ok(Some(50_000_000))
        }

        async fn dry_run_transaction(
            &self,
            _transaction: &Transaction,
            _skip_checks: bool,
        ) -> Result<Self::DryRunResult, Self::Error> {
            Ok(())
        }
    }

    impl TransactionBuilderExecutionClient for TestClient {
        async fn execute_transaction(
            &self,
            _signatures: &[UserSignature],
            _transaction: &Transaction,
            _wait_for: impl Into<Option<WaitForTransaction>>,
        ) -> Result<TransactionEffects, Self::Error> {
            Err(TestClientError(
                "TestClient cannot execute transactions".to_string(),
            ))
        }

        async fn wait_for_transaction(
            &self,
            _digest: TransactionDigest,
            _wait_for: WaitForTransaction,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        async fn transaction_effects(
            &self,
            _digest: TransactionDigest,
        ) -> Result<Option<TransactionEffects>, Self::Error> {
            Ok(None)
        }
    }

    /// A [`TestClient`] that records how the builder asked for objects, and can report chosen ids
    /// as missing.
    #[derive(Clone, Default)]
    pub struct RecordingClient {
        /// The ids of each `objects_by_id` call, in call order.
        pub batches: std::sync::Arc<std::sync::Mutex<Vec<Vec<ObjectId>>>>,
        /// The ids of each single-object `object` call, in call order.
        pub singles: std::sync::Arc<std::sync::Mutex<Vec<ObjectId>>>,
        /// Ids to report as missing instead of fabricating an object.
        pub missing: Vec<ObjectId>,
    }

    impl RecordingClient {
        /// Returns the ids of each `objects_by_id` call, in call order.
        pub fn batches(&self) -> Vec<Vec<ObjectId>> {
            self.batches.lock().unwrap().clone()
        }

        /// Returns the ids of each single-object `object` call, in call order.
        pub fn singles(&self) -> Vec<ObjectId> {
            self.singles.lock().unwrap().clone()
        }
    }

    impl TransactionBuilderClientBase for RecordingClient {
        type Error = crate::TestClientError;
    }

    impl TransactionBuilderLedgerClient for RecordingClient {
        async fn object(
            &self,
            object_id: ObjectId,
            version: impl Into<Option<Version>>,
        ) -> Result<Option<Object>, Self::Error> {
            self.singles.lock().unwrap().push(object_id);
            if self.missing.contains(&object_id) {
                return Ok(None);
            }
            crate::TestClient.object(object_id, version).await
        }

        async fn objects_by_id(
            &self,
            object_ids: &[(ObjectId, Option<Version>)],
        ) -> Result<Vec<Option<Object>>, Self::Error> {
            self.batches
                .lock()
                .unwrap()
                .push(object_ids.iter().map(|(id, _)| *id).collect());
            let mut objects = Vec::with_capacity(object_ids.len());
            for (object_id, _) in object_ids {
                objects.push(if self.missing.contains(object_id) {
                    None
                } else {
                    crate::TestClient.object(*object_id, None).await?
                });
            }
            Ok(objects)
        }

        async fn objects(
            &self,
            struct_tag: Option<StructTag>,
            owner: Address,
            cursor: Option<Vec<u8>>,
            limit: Option<usize>,
        ) -> Result<crate::ObjectsPage, Self::Error> {
            crate::TestClient
                .objects(struct_tag, owner, cursor, limit)
                .await
        }

        async fn reference_gas_price(
            &self,
            epoch: impl Into<Option<u64>>,
        ) -> Result<Option<u64>, Self::Error> {
            crate::TestClient.reference_gas_price(epoch).await
        }

        async fn protocol_config(&self) -> Result<super::ProtocolConfig, Self::Error> {
            crate::TestClient.protocol_config().await
        }
    }

    impl TransactionBuilderSimulationClient for RecordingClient {
        type DryRunResult = ();

        async fn estimate_transaction_budget(
            &self,
            transaction: &Transaction,
        ) -> Result<Option<u64>, Self::Error> {
            crate::TestClient
                .estimate_transaction_budget(transaction)
                .await
        }

        async fn dry_run_transaction(
            &self,
            transaction: &Transaction,
            skip_checks: bool,
        ) -> Result<Self::DryRunResult, Self::Error> {
            crate::TestClient
                .dry_run_transaction(transaction, skip_checks)
                .await
        }
    }

    impl TransactionBuilderExecutionClient for RecordingClient {
        async fn execute_transaction(
            &self,
            signatures: &[iota_types::UserSignature],
            transaction: &Transaction,
            wait_for: impl Into<Option<WaitForTransaction>>,
        ) -> Result<TransactionEffects, Self::Error> {
            crate::TestClient
                .execute_transaction(signatures, transaction, wait_for)
                .await
        }

        async fn wait_for_transaction(
            &self,
            digest: iota_types::TransactionDigest,
            wait_for: WaitForTransaction,
        ) -> Result<(), Self::Error> {
            crate::TestClient
                .wait_for_transaction(digest, wait_for)
                .await
        }

        async fn transaction_effects(
            &self,
            digest: iota_types::TransactionDigest,
        ) -> Result<Option<TransactionEffects>, Self::Error> {
            crate::TestClient.transaction_effects(digest).await
        }
    }
}

#[cfg(all(test, feature = "test-client"))]
mod tests {
    use std::sync::Arc;

    use iota_crypto::ed25519::Ed25519PrivateKey;

    use super::*;
    use crate::{
        MoveAuthenticatorBuilder, RecordingClient, TransactionBuilder, test_utils::TestSponsor,
    };

    const COIN: ObjectId = ObjectId::new([1; ObjectId::LENGTH]);

    /// Send every kind of request through `client`, a handle to a [`RecordingClient`].
    async fn send_every_request<C>(client: C)
    where
        C: TransactionBuilderClient<DryRunResult = ()> + Clone,
    {
        let builder = || {
            let mut builder = TransactionBuilder::new(Address::ZERO).with_client(client.clone());
            builder.transfer_objects(Address::new([2; Address::LENGTH]), [COIN]);
            builder
        };
        let signer = Ed25519PrivateKey::new([9; 32]);

        // A single object.
        MoveAuthenticatorBuilder::new(ObjectId::SYSTEM_STATE)
            .finish(client.clone())
            .await
            .unwrap();

        // Batched objects, gas coins, the gas price, the protocol config and a budget estimate.
        let transaction = builder().finish().await.unwrap();
        assert_eq!(transaction.as_v1().gas_payment.objects.len(), 1);
        assert_eq!(transaction.as_v1().gas_payment.price, 1000);
        assert_eq!(transaction.as_v1().gas_payment.budget, 50_000_000);

        builder().dry_run(false).await.unwrap();

        // The underlying `TestClient` executes nothing and knows of no transaction.
        let err = builder().execute(&signer, None).await.unwrap_err();
        assert!(
            matches!(&err, TransactionBuilderError::Client(_))
                && err.to_string().contains("cannot execute transactions"),
            "{err}"
        );
        let err = builder()
            .execute_with_gas_sponsor(&TestSponsor, &signer)
            .await
            .unwrap_err();
        assert!(
            matches!(err, TransactionBuilderError::MissingTransaction(_)),
            "{err}"
        );
    }

    /// What [`send_every_request`] leaves in the client it reached.
    fn assert_every_request_was_recorded(client: &RecordingClient) {
        assert_eq!(client.singles(), [ObjectId::SYSTEM_STATE]);
        assert_eq!(client.batches(), vec![vec![COIN]; 4]);
    }

    #[tokio::test]
    async fn a_borrowed_client_forwards_to_the_client() {
        let client = RecordingClient::default();
        send_every_request(&client).await;
        assert_every_request_was_recorded(&client);
    }

    #[tokio::test]
    async fn a_client_in_an_arc_forwards_to_the_client() {
        let client = Arc::new(RecordingClient::default());
        send_every_request(client.clone()).await;
        assert_every_request_was_recorded(&client);
    }

    #[test]
    fn protocol_config_gives_its_attributes_by_name() {
        let attributes = BTreeMap::from([("max_tx_gas".to_owned(), "5".to_owned())]);
        let config = ProtocolConfig::new(attributes.clone());

        assert_eq!(config.attributes(), &attributes);
        assert_eq!(config.attribute("max_tx_gas"), Some("5"));
        assert_eq!(config.attribute("max_gas_price"), None);
    }
}
