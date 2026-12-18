// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Test utilities shared across the crate.

use std::{collections::HashMap, sync::Mutex};

use iota_types::{
    Address, ExecutionStatus, GasCostSummary, Object, ObjectDigest, ObjectId, ObjectReference,
    Owner, StructTag, Transaction, TransactionDigest, TransactionEffects, TransactionEffectsV1,
    UserSignature, Version,
};

use crate::{
    GasSponsor, ObjectsPage, ProtocolConfig, SponsoredGas, TestClient, TestClientError,
    TransactionBuilderClientBase, TransactionBuilderExecutionClient,
    TransactionBuilderLedgerClient, TransactionBuilderSimulationClient, WaitForTransaction,
};

/// The effects [`ScriptedClient`] reports for the transaction `digest`.
pub(crate) fn effects_of(digest: TransactionDigest) -> TransactionEffects {
    TransactionEffects::V1(Box::new(TransactionEffectsV1 {
        status: ExecutionStatus::Success,
        epoch: 0,
        gas_cost_summary: GasCostSummary::new(0, 0, 0, 0, 0),
        transaction_digest: digest,
        gas_object_index: None,
        events_digest: None,
        dependencies: Vec::new(),
        lamport_version: Version::from_u64(1),
        changed_objects: Vec::new(),
        unchanged_shared_objects: Vec::new(),
        auxiliary_data_digest: None,
    }))
}

/// Answers like [`TestClient`] except where a test replaces the answer, executes every transaction
/// successfully, and records what was dry run and executed.
#[derive(Default)]
pub(crate) struct ScriptedClient {
    /// Owners to report instead of the ones [`TestClient`] fabricates.
    pub(crate) owners: HashMap<ObjectId, Owner>,
    /// Protocol config attributes replacing or adding to those of [`TestClient`].
    pub(crate) protocol_config: Vec<(&'static str, &'static str)>,
    /// The single page answering gas selection, instead of [`TestClient`]'s one coin.
    pub(crate) gas_coins: Option<Vec<Object>>,
    /// The transaction and `skip_checks` of the last dry run.
    pub(crate) dry_run: Mutex<Option<(Transaction, bool)>>,
    /// The signatures and transaction of the last execution.
    pub(crate) executed: Mutex<Option<(Vec<UserSignature>, Transaction)>>,
}

impl TransactionBuilderClientBase for ScriptedClient {
    type Error = TestClientError;
}

impl TransactionBuilderLedgerClient for ScriptedClient {
    async fn object(
        &self,
        object_id: ObjectId,
        version: impl Into<Option<Version>>,
    ) -> Result<Option<Object>, Self::Error> {
        let object = TestClient.object(object_id, version).await?;
        Ok(object.map(|mut object| {
            if let Some(owner) = self.owners.get(&object_id) {
                object.owner = *owner;
            }
            object
        }))
    }

    async fn objects(
        &self,
        struct_tag: Option<StructTag>,
        owner: Address,
        cursor: Option<Vec<u8>>,
        limit: Option<usize>,
    ) -> Result<ObjectsPage, Self::Error> {
        match &self.gas_coins {
            Some(coins) => Ok(ObjectsPage {
                data: coins.clone(),
                next_cursor: None,
            }),
            None => TestClient.objects(struct_tag, owner, cursor, limit).await,
        }
    }

    async fn reference_gas_price(
        &self,
        epoch: impl Into<Option<u64>>,
    ) -> Result<Option<u64>, Self::Error> {
        TestClient.reference_gas_price(epoch).await
    }

    async fn protocol_config(&self) -> Result<ProtocolConfig, Self::Error> {
        let mut config = TestClient.protocol_config().await?;
        for (name, value) in &self.protocol_config {
            config
                .attributes
                .insert((*name).to_owned(), (*value).to_owned());
        }
        Ok(config)
    }
}

impl TransactionBuilderSimulationClient for ScriptedClient {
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
        *self.dry_run.lock().unwrap() = Some((transaction.clone(), skip_checks));
        Ok(())
    }
}

impl TransactionBuilderExecutionClient for ScriptedClient {
    async fn execute_transaction(
        &self,
        signatures: &[UserSignature],
        transaction: &Transaction,
        _wait_for: impl Into<Option<WaitForTransaction>>,
    ) -> Result<TransactionEffects, Self::Error> {
        *self.executed.lock().unwrap() = Some((signatures.to_vec(), transaction.clone()));
        Ok(effects_of(transaction.digest()))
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
        Ok(Some(effects_of(digest)))
    }
}

/// A sponsor paying with one fixed coin, that executes whatever it is given.
pub(crate) struct TestSponsor;

impl TestSponsor {
    /// The address paying for the transactions.
    pub(crate) const OWNER: Address = Address::new([0x5b; Address::LENGTH]);

    /// The gas coin put up for every transaction.
    pub(crate) fn coin() -> ObjectReference {
        ObjectReference::new(
            ObjectId::new([0x5c; ObjectId::LENGTH]),
            Version::from_u64(7),
            ObjectDigest::ZERO,
        )
    }
}

impl GasSponsor for TestSponsor {
    type Error = TestClientError;
    type Reservation = ();

    async fn reserve_gas(
        &self,
        _transaction: &Transaction,
    ) -> Result<(Self::Reservation, SponsoredGas), Self::Error> {
        Ok((
            (),
            SponsoredGas {
                owner: Self::OWNER,
                objects: vec![Self::coin()],
            },
        ))
    }

    async fn execute_reserved(
        &self,
        _reservation: Self::Reservation,
        transaction: &Transaction,
        _signature: &UserSignature,
    ) -> Result<TransactionDigest, Self::Error> {
        Ok(transaction.digest())
    }
}
