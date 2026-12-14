// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Implementation of the transaction builder client traits for the GRPC [`GrpcClient`].

use std::time::Duration;

use iota_grpc_types::{
    read_mask_fields::{
        EpochField, EpochReadMask, ServiceInfoField, SimulateField, TransactionField,
        TransactionReadMask,
    },
    v1::transaction_execution_service::SimulatedTransaction,
};
use iota_transaction_builder::{
    ObjectsPage, ProtocolConfig, TransactionBuilder, TransactionBuilderClientBase,
    TransactionBuilderExecutionClient, TransactionBuilderLedgerClient,
    TransactionBuilderSimulationClient, WaitForTransaction,
};
use iota_types::{
    Address, Object, ObjectId, SignedTransaction, StructTag, Transaction, TransactionDigest,
    TransactionEffects, UserSignature, Version,
};
use tracing::Instrument;

use crate::{
    GrpcClient, ResponseExt,
    api::{GrpcError, GrpcResult, MetadataEnvelope, check_result_count, saturating_usize_to_u32},
};

/// How long [`TransactionBuilderExecutionClient::wait_for_transaction`] polls before giving up.
const WAIT_FOR_TRANSACTION_TIMEOUT: Duration = Duration::from_secs(60);
/// Interval between polls in [`TransactionBuilderExecutionClient::wait_for_transaction`].
const WAIT_FOR_TRANSACTION_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Extract the result for the single item of a one-item batch request.
///
/// A `NOT_FOUND` for the item maps to `None`, since these callers treat a missing object or
/// transaction as an absence rather than a failure. A failure of the call itself still propagates —
/// including a `NOT_FOUND`, which says the endpoint is wrong rather than that the item is absent.
///
/// Anything other than exactly one result is a protocol error, not an absent item: the batched
/// reads answer every request, so an empty batch says the server broke that promise rather than
/// that the item is missing.
fn single_item<T>(
    response: GrpcResult<MetadataEnvelope<Vec<GrpcResult<T>>>>,
) -> GrpcResult<Option<T>> {
    let mut items = response?.into_inner();
    check_result_count(&items, 1)?;

    match items.pop().expect("count checked above") {
        Ok(item) => Ok(Some(item)),
        Err(e) if e.is_not_found() => Ok(None),
        Err(e) => Err(e),
    }
}

impl GrpcClient {
    /// Create a new [`TransactionBuilder`] with the given sender address.
    pub fn transaction_builder(&self, sender: Address) -> TransactionBuilder<&Self> {
        TransactionBuilder::new(sender).with_client(self)
    }

    /// Whether the transaction has reached `wait_for`, reading it with `mask`.
    async fn is_transaction_ready(
        &self,
        digest: TransactionDigest,
        wait_for: &WaitForTransaction,
        mask: &TransactionReadMask,
    ) -> GrpcResult<bool> {
        let response = self.transactions([digest]).read_mask(mask.clone()).await;
        let header_height = response
            .as_ref()
            .ok()
            .and_then(|response| response.metadata().checkpoint_height());

        // An absent transaction is not indexed yet.
        let Some(tx) = single_item(response)? else {
            return Ok(false);
        };
        match wait_for {
            WaitForTransaction::IndexedOnNode => Ok(true),
            WaitForTransaction::Finalized => {
                let Ok(checkpoint) = tx.checkpoint_sequence_number() else {
                    return Ok(false);
                };
                let executed = match header_height {
                    Some(height) => height,
                    None => self
                        .service_info()
                        .read_mask(ServiceInfoField::EXECUTED_CHECKPOINT_HEIGHT)
                        .await?
                        .into_inner()
                        .checkpoint_executed()?,
                };
                Ok(executed >= checkpoint)
            }
            _ => unreachable!("checked in wait_for_transaction"),
        }
    }
}

impl TransactionBuilderClientBase for GrpcClient {
    type Error = crate::api::GrpcError;
}

impl TransactionBuilderLedgerClient for GrpcClient {
    async fn object(
        &self,
        object_id: ObjectId,
        version: impl Into<Option<Version>>,
    ) -> Result<Option<Object>, Self::Error> {
        // Default read mask (`reference` + `bcs`) provides everything needed to reconstruct the SDK
        // object.
        let response = self
            .objects_with_versions([(object_id, version.into())])
            .await;

        match single_item(response)? {
            Some(obj) => Ok(Some(obj.object()?)),
            None => Ok(None),
        }
    }

    async fn objects_by_id(
        &self,
        object_ids: &[(ObjectId, Option<Version>)],
    ) -> Result<Vec<Option<Object>>, Self::Error> {
        if object_ids.is_empty() {
            return Ok(Vec::new());
        }
        // Default read mask (`reference` + `bcs`) provides everything needed to reconstruct the SDK
        // objects, which `objects` returns in request order.
        self.objects_with_versions(object_ids.iter().copied())
            .await?
            .into_inner()
            .into_iter()
            .map(|result| match result {
                Ok(obj) => obj.object().map(Some).map_err(GrpcError::from),
                Err(e) if e.is_not_found() => Ok(None),
                Err(e) => Err(e),
            })
            .collect()
    }

    async fn objects(
        &self,
        struct_tag: Option<StructTag>,
        owner: Address,
        cursor: Option<Vec<u8>>,
        limit: Option<usize>,
    ) -> Result<ObjectsPage, Self::Error> {
        let mut query = self.owned_objects(owner);
        if let Some(struct_tag) = struct_tag {
            query = query.object_type(struct_tag);
        }
        if let Some(limit) = limit {
            query = query.page_size(saturating_usize_to_u32(limit));
        }
        if let Some(cursor) = cursor {
            query = query.page_token(prost::bytes::Bytes::from(cursor));
        }
        let page = query.await?.into_inner();
        let data = page
            .items
            .iter()
            .map(|obj| obj.object().map_err(GrpcError::from))
            .collect::<Result<Vec<_>, _>>()?;
        let next_cursor = page.next_page_token.map(|token| token.to_vec());
        Ok(ObjectsPage { data, next_cursor })
    }

    async fn protocol_config(&self) -> Result<ProtocolConfig, Self::Error> {
        let epoch = self
            .epoch()
            .read_mask(EpochReadMask::from(EpochField::PROTOCOL_CONFIG_ATTRIBUTES))
            .await?
            .into_inner();
        let attributes = epoch
            .protocol_config
            .and_then(|config| config.attributes)
            .map(|attrs| attrs.attributes)
            .unwrap_or_default();
        Ok(ProtocolConfig::new(attributes))
    }

    async fn reference_gas_price(
        &self,
        epoch: impl Into<Option<u64>>,
    ) -> Result<Option<u64>, Self::Error> {
        let mut query = self
            .epoch()
            .read_mask(EpochReadMask::from(EpochField::REFERENCE_GAS_PRICE));
        if let Some(epoch) = epoch.into() {
            query = query.epoch_number(epoch);
        }
        let epoch = query.await?.into_inner();
        Ok(epoch.reference_gas_price)
    }
}

impl TransactionBuilderSimulationClient for GrpcClient {
    type DryRunResult = SimulatedTransaction;

    async fn estimate_transaction_budget(
        &self,
        transaction: &Transaction,
    ) -> Result<Option<u64>, Self::Error> {
        // Simulate with relaxed checks and read the gas used from the resulting effects.
        let simulated = self
            .simulate_transaction(transaction.clone())
            .skip_checks(true)
            .read_mask(SimulateField::EXECUTED_TRANSACTION_EFFECTS_BCS)
            .await?;
        let effects = simulated
            .into_inner()
            .executed_transaction()?
            .effects()?
            .effects()?;
        Ok(match effects {
            TransactionEffects::V1(v1) => Some(v1.gas_cost_summary.gas_used()),
            _ => unimplemented!(
                "a new TransactionEffects enum variant was added and needs to be handled"
            ),
        })
    }

    async fn dry_run_transaction(
        &self,
        transaction: &Transaction,
        skip_checks: bool,
    ) -> Result<Self::DryRunResult, Self::Error> {
        Ok(self
            .simulate_transaction(transaction.clone())
            .skip_checks(skip_checks)
            .await?
            .into_inner())
    }
}

impl TransactionBuilderExecutionClient for GrpcClient {
    async fn execute_transaction(
        &self,
        signatures: &[UserSignature],
        transaction: &Transaction,
        wait_for: impl Into<Option<WaitForTransaction>>,
    ) -> Result<TransactionEffects, Self::Error> {
        let wait_for = wait_for.into();
        let signed_transaction = SignedTransaction {
            transaction: transaction.clone(),
            signatures: signatures.to_vec(),
        };
        let result = GrpcClient::execute_transaction(self, signed_transaction)
            .await?
            .into_inner();
        let effects = result.effects()?.effects()?;

        if let Some(wait_for) = wait_for {
            self.wait_for_transaction(transaction.digest(), wait_for)
                .await?;
        }

        Ok(effects)
    }

    async fn wait_for_transaction(
        &self,
        digest: TransactionDigest,
        wait_for: WaitForTransaction,
    ) -> Result<(), Self::Error> {
        // Any transaction field confirms the node returns it by digest. `checkpoint` is populated
        // once it has been finalized, but the node records it before indexing that checkpoint, so
        // `Finalized` also waits for the executed checkpoint height to reach it.
        let mask = match wait_for {
            WaitForTransaction::IndexedOnNode => {
                TransactionReadMask::from(TransactionField::TRANSACTION_DIGEST)
            }
            WaitForTransaction::Finalized => {
                TransactionReadMask::from(TransactionField::CHECKPOINT)
            }
            _ => {
                unimplemented!(
                    "a new WaitForTransaction enum variant was added and needs to be handled"
                )
            }
        };

        let poll = async {
            let mut interval = tokio::time::interval(WAIT_FOR_TRANSACTION_POLL_INTERVAL);
            let mut attempt = 0u32;
            loop {
                interval.tick().await;
                attempt += 1;
                let ready = self.is_transaction_ready(digest, &wait_for, &mask).await?;
                tracing::trace!(attempt, ready, "checked transaction status");
                if ready {
                    return Ok(());
                }
            }
        };

        async {
            tokio::time::timeout(WAIT_FOR_TRANSACTION_TIMEOUT, poll)
                .await
                .map_err(|_| {
                    tracing::debug!(
                        timeout_ms = WAIT_FOR_TRANSACTION_TIMEOUT.as_millis() as u64,
                        "wait for transaction timed out"
                    );
                    GrpcError::from(tonic::Status::deadline_exceeded(format!(
                        "timed out waiting for transaction {digest} after {}s",
                        WAIT_FOR_TRANSACTION_TIMEOUT.as_secs()
                    )))
                })?
        }
        .instrument(tracing::debug_span!("wait_for_transaction", %digest))
        .await
    }

    async fn transaction_effects(
        &self,
        digest: TransactionDigest,
    ) -> Result<Option<TransactionEffects>, Self::Error> {
        let response = self
            .transactions([digest])
            .read_mask(TransactionReadMask::from(TransactionField::EFFECTS_BCS))
            .await;

        match single_item(response)? {
            Some(tx) => Ok(Some(tx.effects()?.effects()?)),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use tonic::metadata::MetadataMap;

    use super::{GrpcError, GrpcResult, MetadataEnvelope, single_item};
    use crate::api::{ProtocolError, RpcStatus};

    fn not_found_status() -> RpcStatus {
        RpcStatus::new(tonic::Code::NotFound, "")
    }

    #[test]
    fn a_not_found_for_the_call_itself_is_not_an_absent_item() {
        let response: GrpcResult<MetadataEnvelope<Vec<GrpcResult<u32>>>> =
            Err(GrpcError::from(tonic::Status::not_found("no such route")));

        assert!(
            single_item(response).is_err(),
            "a call-level not-found means the endpoint is wrong, not that the item is absent"
        );
    }

    #[test]
    fn a_not_found_for_the_item_is_an_absent_item() {
        let items: Vec<GrpcResult<u32>> = vec![Err(GrpcError::Server(not_found_status()))];
        let response = Ok(MetadataEnvelope::new(items, MetadataMap::new()));

        assert!(
            single_item(response)
                .expect("an absent item is not an error")
                .is_none()
        );
    }

    #[test]
    fn an_empty_batch_is_not_an_absent_item() {
        let items: Vec<GrpcResult<u32>> = Vec::new();
        let response = Ok(MetadataEnvelope::new(items, MetadataMap::new()));

        assert!(
            matches!(
                single_item(response),
                Err(GrpcError::Protocol(ProtocolError::UnexpectedResultCount {
                    expected: 1,
                    actual: 0
                }))
            ),
            "a batch with no results means the server did not answer the request"
        );
    }

    #[test]
    fn a_batch_with_more_results_than_requested_is_an_error() {
        let items: Vec<GrpcResult<u32>> = vec![Ok(1), Ok(2)];
        let response = Ok(MetadataEnvelope::new(items, MetadataMap::new()));

        assert!(
            matches!(
                single_item(response),
                Err(GrpcError::Protocol(ProtocolError::UnexpectedResultCount {
                    expected: 1,
                    actual: 2
                }))
            ),
            "results can no longer be paired with the request, so the first one is not usable"
        );
    }
}
