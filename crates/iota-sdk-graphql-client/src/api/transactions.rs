// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Transactions API implementation.

use std::time::Duration;

use base64ct::Encoding;
use cynic::{MutationBuilder, QueryBuilder};
use futures::Stream;
use iota_transaction_builder::WaitForTransaction;
use iota_types::{
    Address, SenderSignedTransaction, SignedTransaction, Transaction, TransactionDigest,
    TransactionEffects, UserSignature,
};
use tracing::Instrument;

use crate::{
    GraphQLClient, TransactionDataEffects,
    api::define_query,
    error::{GraphQLError, GraphQLResult},
    pagination::{Page, PaginationFilter, PaginationFilterResponse},
    query_types::{
        AddressTransactionBlocksQueryFragment, AddressTransactionRelationship,
        AddressTransactionsQueryArgs, AddressTransactionsQueryFragment, ExecuteTransactionArgs,
        ExecuteTransactionQueryFragment, TransactionBlockArgs,
        TransactionBlockCheckpointQueryFragment, TransactionBlockEffectsQueryFragment,
        TransactionBlockIndexedQueryFragment, TransactionBlockQueryFragment,
        TransactionBlockWithEffectsQueryFragment, TransactionBlocksEffectsQueryFragment,
        TransactionBlocksQueryArgs, TransactionBlocksQueryFragment,
        TransactionBlocksWithEffectsQueryFragment, TransactionsFilter,
    },
    streams::stream_paginated_query,
};

define_query! {
    /// Query for [`GraphQLClient::transactions`]. Await it to send the request.
    #[derive(Clone)]
    pub struct ListTransactionsQuery {
        client: GraphQLClient,
        filter: Option<TransactionsFilter>,
        pagination: PaginationFilter,
    }
    output: GraphQLResult<Page<SignedTransaction>>;
}

impl ListTransactionsQuery {
    /// Only return the transactions that match `filter`.
    pub fn filter(mut self, filter: TransactionsFilter) -> Self {
        self.filter = Some(filter);
        self
    }

    /// Set the page to fetch.
    pub fn pagination(mut self, pagination: PaginationFilter) -> Self {
        self.pagination = pagination;
        self
    }

    /// Stream every item, page by page, starting at the pagination's cursor and in its direction,
    /// with its limit as the page size.
    pub fn stream(self) -> impl Stream<Item = GraphQLResult<SignedTransaction>> + Unpin {
        let pagination = self.pagination.clone();
        stream_paginated_query(move |page| self.clone().pagination(page).send(), pagination)
    }

    fn operation(
        filter: Option<TransactionsFilter>,
        pagination: PaginationFilterResponse,
    ) -> cynic::Operation<TransactionBlocksQueryFragment, TransactionBlocksQueryArgs> {
        TransactionBlocksQueryFragment::build(TransactionBlocksQueryArgs {
            after: pagination.after,
            before: pagination.before,
            filter: filter.map(Into::into),
            first: pagination.first,
            last: pagination.last,
        })
    }

    async fn send(self) -> GraphQLResult<Page<SignedTransaction>> {
        let Self {
            client,
            pagination,
            filter,
        } = self;
        let pagination = client.pagination_filter(pagination).await;
        let response = client
            .run_query(&Self::operation(filter, pagination))
            .await?;

        let txc = response.transaction_blocks;
        let page_info = txc.page_info;

        let transactions = txc
            .nodes
            .into_iter()
            .map(|n| n.try_into())
            .collect::<GraphQLResult<Vec<_>>>()?;
        Ok(Page::new(page_info, transactions))
    }
}

define_query! {
    /// Query for [`GraphQLClient::address_transactions`]. Await it to send the request.
    #[derive(Clone)]
    pub struct ListAddressTransactionsQuery {
        client: GraphQLClient,
        address: Address,
        relation: Option<AddressTransactionRelationship>,
        filter: Option<TransactionsFilter>,
        pagination: PaginationFilter,
    }
    output: GraphQLResult<Page<SignedTransaction>>;
}

impl ListAddressTransactionsQuery {
    /// Set how the address relates to the transactions. Defaults to the transactions it sent.
    pub fn relation(mut self, relation: AddressTransactionRelationship) -> Self {
        self.relation = Some(relation);
        self
    }

    /// Only return the transactions that match `filter`.
    pub fn filter(mut self, filter: TransactionsFilter) -> Self {
        self.filter = Some(filter);
        self
    }

    /// Set the page to fetch.
    pub fn pagination(mut self, pagination: PaginationFilter) -> Self {
        self.pagination = pagination;
        self
    }

    /// Stream every item, page by page, starting at the pagination's cursor and in its direction,
    /// with its limit as the page size.
    pub fn stream(self) -> impl Stream<Item = GraphQLResult<SignedTransaction>> + Unpin {
        let pagination = self.pagination.clone();
        stream_paginated_query(move |page| self.clone().pagination(page).send(), pagination)
    }

    fn operation(
        address: Address,
        relation: Option<AddressTransactionRelationship>,
        filter: Option<TransactionsFilter>,
        pagination: PaginationFilterResponse,
    ) -> cynic::Operation<AddressTransactionsQueryFragment, AddressTransactionsQueryArgs> {
        AddressTransactionsQueryFragment::build(AddressTransactionsQueryArgs {
            address,
            relation,
            after: pagination.after,
            before: pagination.before,
            filter: filter.map(Into::into),
            first: pagination.first,
            last: pagination.last,
        })
    }

    async fn send(self) -> GraphQLResult<Page<SignedTransaction>> {
        let Self {
            client,
            pagination,
            address,
            relation,
            filter,
        } = self;
        let pagination = client.pagination_filter(pagination).await;
        let response = client
            .run_query(&Self::operation(address, relation, filter, pagination))
            .await?;

        let Some(AddressTransactionBlocksQueryFragment { transaction_blocks }) = response.address
        else {
            return Ok(Page::new_empty());
        };

        let transactions = transaction_blocks
            .nodes
            .into_iter()
            .map(|n| n.try_into())
            .collect::<GraphQLResult<Vec<_>>>()?;

        Ok(Page::new(transaction_blocks.page_info, transactions))
    }
}

define_query! {
    /// Query for [`GraphQLClient::transactions_effects`]. Await it to send the request.
    #[derive(Clone)]
    pub struct ListTransactionsEffectsQuery {
        client: GraphQLClient,
        filter: Option<TransactionsFilter>,
        pagination: PaginationFilter,
    }
    output: GraphQLResult<Page<TransactionEffects>>;
}

impl ListTransactionsEffectsQuery {
    /// Only return the transactions that match `filter`.
    pub fn filter(mut self, filter: TransactionsFilter) -> Self {
        self.filter = Some(filter);
        self
    }

    /// Set the page to fetch.
    pub fn pagination(mut self, pagination: PaginationFilter) -> Self {
        self.pagination = pagination;
        self
    }

    /// Stream every item, page by page, starting at the pagination's cursor and in its direction,
    /// with its limit as the page size.
    pub fn stream(self) -> impl Stream<Item = GraphQLResult<TransactionEffects>> + Unpin {
        let pagination = self.pagination.clone();
        stream_paginated_query(move |page| self.clone().pagination(page).send(), pagination)
    }

    fn operation(
        filter: Option<TransactionsFilter>,
        pagination: PaginationFilterResponse,
    ) -> cynic::Operation<TransactionBlocksEffectsQueryFragment, TransactionBlocksQueryArgs> {
        TransactionBlocksEffectsQueryFragment::build(TransactionBlocksQueryArgs {
            after: pagination.after,
            before: pagination.before,
            filter: filter.map(Into::into),
            first: pagination.first,
            last: pagination.last,
        })
    }

    async fn send(self) -> GraphQLResult<Page<TransactionEffects>> {
        let Self {
            client,
            pagination,
            filter,
        } = self;
        let pagination = client.pagination_filter(pagination).await;
        let response = client
            .run_query(&Self::operation(filter, pagination))
            .await?;

        let txc = response.transaction_blocks;
        let page_info = txc.page_info;

        let transactions = txc
            .nodes
            .into_iter()
            .map(|n| n.try_into())
            .collect::<GraphQLResult<Vec<_>>>()?;
        Ok(Page::new(page_info, transactions))
    }
}

define_query! {
    /// Query for [`GraphQLClient::transactions_data_effects`]. Await it to send the request.
    #[derive(Clone)]
    pub struct ListTransactionsDataEffectsQuery {
        client: GraphQLClient,
        filter: Option<TransactionsFilter>,
        pagination: PaginationFilter,
    }
    output: GraphQLResult<Page<TransactionDataEffects>>;
}

impl ListTransactionsDataEffectsQuery {
    /// Only return the transactions that match `filter`.
    pub fn filter(mut self, filter: TransactionsFilter) -> Self {
        self.filter = Some(filter);
        self
    }

    /// Set the page to fetch.
    pub fn pagination(mut self, pagination: PaginationFilter) -> Self {
        self.pagination = pagination;
        self
    }

    /// Stream every item, page by page, starting at the pagination's cursor and in its direction,
    /// with its limit as the page size.
    pub fn stream(self) -> impl Stream<Item = GraphQLResult<TransactionDataEffects>> + Unpin {
        let pagination = self.pagination.clone();
        stream_paginated_query(move |page| self.clone().pagination(page).send(), pagination)
    }

    fn operation(
        filter: Option<TransactionsFilter>,
        pagination: PaginationFilterResponse,
    ) -> cynic::Operation<TransactionBlocksWithEffectsQueryFragment, TransactionBlocksQueryArgs>
    {
        TransactionBlocksWithEffectsQueryFragment::build(TransactionBlocksQueryArgs {
            after: pagination.after,
            before: pagination.before,
            filter: filter.map(Into::into),
            first: pagination.first,
            last: pagination.last,
        })
    }

    async fn send(self) -> GraphQLResult<Page<TransactionDataEffects>> {
        let Self {
            client,
            pagination,
            filter,
        } = self;
        let pagination = client.pagination_filter(pagination).await;
        let response = client
            .run_query(&Self::operation(filter, pagination))
            .await?;

        let txc = response.transaction_blocks;
        let page_info = txc.page_info;

        let transactions = {
            txc.nodes
                .into_iter()
                .map(|node| {
                    let (Some(bcs), Some(effects_bcs)) =
                        (node.bcs, node.effects.and_then(|effects| effects.bcs))
                    else {
                        return Err(GraphQLError::EmptyResponseField(
                            "transaction bcs or effects",
                        ));
                    };
                    let bcs = crate::base64::decode(bcs.0.as_str())?;
                    let effects = crate::base64::decode(effects_bcs.0.as_str())?;
                    let transaction: SenderSignedTransaction =
                        bcs::from_bytes(&bcs).map_err(iota_types::BcsError::new)?;
                    let effects: TransactionEffects =
                        bcs::from_bytes(&effects).map_err(iota_types::BcsError::new)?;

                    Ok(TransactionDataEffects {
                        signed_transaction: transaction.into(),
                        effects,
                    })
                })
                .collect::<GraphQLResult<Vec<_>>>()?
        };

        Ok(Page::new(page_info, transactions))
    }
}

define_query! {
    /// Query for [`GraphQLClient::execute_transaction`]. Await it to send the request.
    pub struct ExecuteTransactionQuery {
        client: GraphQLClient,
        signatures: Vec<String>,
        transaction: Transaction,
        wait_for: Option<WaitForTransaction>,
    }
    output: GraphQLResult<TransactionEffects>;
}

impl ExecuteTransactionQuery {
    /// Wait for the executed transaction to be indexed or finalized before resolving.
    pub fn wait_for(mut self, wait_for: WaitForTransaction) -> Self {
        self.wait_for = Some(wait_for);
        self
    }

    async fn send(self) -> GraphQLResult<TransactionEffects> {
        let operation = ExecuteTransactionQueryFragment::build(ExecuteTransactionArgs {
            signatures: self.signatures,
            tx_bytes: base64ct::Base64::encode_string(
                bcs::to_bytes(&self.transaction).unwrap().as_ref(),
            ),
        });

        let response = self.client.run_query(&operation).await?;

        let result = response.execute_transaction_block;
        let bcs = crate::base64::decode(result.effects.bcs.0.as_str())?;
        let effects: TransactionEffects =
            bcs::from_bytes(&bcs).map_err(iota_types::BcsError::new)?;

        if let Some(wait_for) = self.wait_for {
            self.client
                .wait_for_transaction(self.transaction.digest(), wait_for)
                .await?;
        }

        Ok(effects)
    }
}

define_query! {
    /// Query for [`GraphQLClient::wait_for_transaction`]. Await it to send the request.
    pub struct WaitForTransactionQuery {
        client: GraphQLClient,
        digest: TransactionDigest,
        wait_for: WaitForTransaction,
        timeout: Option<Duration>,
    }
    output: GraphQLResult<()>;
}

impl WaitForTransactionQuery {
    /// Set how long to wait. Defaults to 60s.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    async fn send(self) -> GraphQLResult<()> {
        let client = &self.client;
        let digest = self.digest;
        let timeout = self.timeout.unwrap_or_else(|| Duration::from_secs(60));
        let wait = crate::wait::timeout(timeout, async {
            let mut attempt = 0u32;
            loop {
                attempt += 1;
                let ready = match self.wait_for {
                    WaitForTransaction::IndexedOnNode => {
                        client.is_transaction_indexed_on_node(digest).await?
                    }
                    WaitForTransaction::Finalized => {
                        client.is_transaction_finalized(digest).await?
                    }
                    _ => unimplemented!(
                        "a new WaitForTransaction enum variant was added and needs to be handled"
                    ),
                };
                tracing::trace!(attempt, ready, "checked transaction status");
                if ready {
                    break Ok(());
                }
                crate::wait::sleep(Duration::from_millis(100)).await;
            }
        });
        async {
            wait.await.map_err(|_| {
                tracing::debug!(
                    timeout_ms = timeout.as_millis() as u64,
                    "wait for transaction timed out"
                );
                GraphQLError::Timeout
            })?
        }
        .instrument(tracing::debug_span!("wait_for_transaction", %digest))
        .await
    }
}

define_query! {
    /// Query for [`GraphQLClient::transaction`]. Await it to send the request.
    pub struct GetTransactionQuery {
        client: GraphQLClient,
        digest: TransactionDigest,
    }
    output: GraphQLResult<Option<SignedTransaction>>;
}

impl GetTransactionQuery {
    async fn send(self) -> GraphQLResult<Option<SignedTransaction>> {
        let operation = TransactionBlockQueryFragment::build(TransactionBlockArgs {
            digest: self.digest.to_string(),
        });
        let response = self.client.run_query(&operation).await?;

        response
            .transaction_block
            .map(TryInto::try_into)
            .transpose()
    }
}

define_query! {
    /// Query for [`GraphQLClient::transaction_effects`]. Await it to send the request.
    pub struct GetTransactionEffectsQuery {
        client: GraphQLClient,
        digest: TransactionDigest,
    }
    output: GraphQLResult<Option<TransactionEffects>>;
}

impl GetTransactionEffectsQuery {
    async fn send(self) -> GraphQLResult<Option<TransactionEffects>> {
        let operation = TransactionBlockEffectsQueryFragment::build(TransactionBlockArgs {
            digest: self.digest.to_string(),
        });
        let response = self.client.run_query(&operation).await?;

        response
            .transaction_block
            .map(TryInto::try_into)
            .transpose()
    }
}

define_query! {
    /// Query for [`GraphQLClient::transaction_data_effects`]. Await it to send the request.
    pub struct GetTransactionDataEffectsQuery {
        client: GraphQLClient,
        digest: TransactionDigest,
    }
    output: GraphQLResult<Option<TransactionDataEffects>>;
}

impl GetTransactionDataEffectsQuery {
    async fn send(self) -> GraphQLResult<Option<TransactionDataEffects>> {
        let operation = TransactionBlockWithEffectsQueryFragment::build(TransactionBlockArgs {
            digest: self.digest.to_string(),
        });
        let response = self.client.run_query(&operation).await?;

        let Some(tx) = response.transaction_block else {
            return Ok(None);
        };
        let (Some(bcs), Some(effects)) = (tx.bcs, tx.effects) else {
            return Err(GraphQLError::EmptyResponseField(
                "transaction bcs or effects",
            ));
        };
        let effects_bcs = effects
            .bcs
            .ok_or(GraphQLError::EmptyResponseField("transaction effects bcs"))?;
        let bcs = crate::base64::decode(bcs.0.as_str())?;
        let effects = crate::base64::decode(effects_bcs.0.as_str())?;
        let transaction: SenderSignedTransaction =
            bcs::from_bytes(&bcs).map_err(iota_types::BcsError::new)?;
        let effects: TransactionEffects =
            bcs::from_bytes(&effects).map_err(iota_types::BcsError::new)?;

        Ok(Some(TransactionDataEffects {
            signed_transaction: transaction.into(),
            effects,
        }))
    }
}

define_query! {
    /// Query for [`GraphQLClient::is_transaction_indexed_on_node`]. Await it to send the request.
    pub struct IsTransactionIndexedOnNodeQuery {
        client: GraphQLClient,
        digest: TransactionDigest,
    }
    output: GraphQLResult<bool>;
}

impl IsTransactionIndexedOnNodeQuery {
    async fn send(self) -> GraphQLResult<bool> {
        let operation = TransactionBlockIndexedQueryFragment::build(TransactionBlockArgs {
            digest: self.digest.to_string(),
        });
        Ok(self
            .client
            .run_query(&operation)
            .await?
            .is_transaction_indexed_on_node)
    }
}

define_query! {
    /// Query for [`GraphQLClient::is_transaction_finalized`]. Await it to send the request.
    pub struct IsTransactionFinalizedQuery {
        client: GraphQLClient,
        digest: TransactionDigest,
    }
    output: GraphQLResult<bool>;
}

impl IsTransactionFinalizedQuery {
    async fn send(self) -> GraphQLResult<bool> {
        let operation = TransactionBlockCheckpointQueryFragment::build(TransactionBlockArgs {
            digest: self.digest.to_string(),
        });
        let response = self.client.run_query(&operation).await?;
        if let Some(block) = response.transaction_block
            && block
                .effects
                .as_ref()
                .and_then(|e| e.checkpoint.as_ref())
                .is_some()
        {
            return Ok(true);
        }
        Ok(false)
    }
}

impl GraphQLClient {
    /// Get a transaction by its digest.
    pub fn transaction(&self, digest: TransactionDigest) -> GetTransactionQuery {
        GetTransactionQuery {
            client: self.clone(),
            digest,
        }
    }

    /// Get a page of transactions.
    pub fn transactions(&self) -> ListTransactionsQuery {
        ListTransactionsQuery {
            client: self.clone(),
            filter: None,
            pagination: PaginationFilter::default(),
        }
    }

    /// Get a page of transactions related to the given address.
    pub fn address_transactions(&self, address: Address) -> ListAddressTransactionsQuery {
        ListAddressTransactionsQuery {
            client: self.clone(),
            address,
            relation: None,
            filter: None,
            pagination: PaginationFilter::default(),
        }
    }

    /// Get a transaction's effects by its digest.
    pub fn transaction_effects(&self, digest: TransactionDigest) -> GetTransactionEffectsQuery {
        GetTransactionEffectsQuery {
            client: self.clone(),
            digest,
        }
    }

    /// Get a page of transactions' effects.
    pub fn transactions_effects(&self) -> ListTransactionsEffectsQuery {
        ListTransactionsEffectsQuery {
            client: self.clone(),
            filter: None,
            pagination: PaginationFilter::default(),
        }
    }

    /// Get a transaction's data and effects by its digest.
    pub fn transaction_data_effects(
        &self,
        digest: TransactionDigest,
    ) -> GetTransactionDataEffectsQuery {
        GetTransactionDataEffectsQuery {
            client: self.clone(),
            digest,
        }
    }

    /// Get a page of transactions' data and effects.
    pub fn transactions_data_effects(&self) -> ListTransactionsDataEffectsQuery {
        ListTransactionsDataEffectsQuery {
            client: self.clone(),
            filter: None,
            pagination: PaginationFilter::default(),
        }
    }

    /// Execute a transaction.
    pub fn execute_transaction(
        &self,
        signatures: &[UserSignature],
        transaction: &Transaction,
    ) -> ExecuteTransactionQuery {
        ExecuteTransactionQuery {
            client: self.clone(),
            signatures: signatures.iter().map(|s| s.to_base64()).collect(),
            transaction: transaction.clone(),
            wait_for: None,
        }
    }

    /// Returns whether the transaction for the given digest has been indexed on the node. This
    /// means that it can be queried by its digest and its effects will be usable for subsequent
    /// transactions. To check for full finalization, use [`Self::is_transaction_finalized`].
    pub fn is_transaction_indexed_on_node(
        &self,
        digest: TransactionDigest,
    ) -> IsTransactionIndexedOnNodeQuery {
        IsTransactionIndexedOnNodeQuery {
            client: self.clone(),
            digest,
        }
    }

    /// Returns whether the transaction for the given digest has been included in a checkpoint
    /// (finalized).
    pub fn is_transaction_finalized(
        &self,
        digest: TransactionDigest,
    ) -> IsTransactionFinalizedQuery {
        IsTransactionFinalizedQuery {
            client: self.clone(),
            digest,
        }
    }

    /// Wait for the indexing or finalization of a transaction by its digest. Resolves to an error
    /// if it takes longer than the timeout, 60s unless set with
    /// [`timeout`](WaitForTransactionQuery::timeout).
    pub fn wait_for_transaction(
        &self,
        digest: TransactionDigest,
        wait_for: WaitForTransaction,
    ) -> WaitForTransactionQuery {
        WaitForTransactionQuery {
            client: self.clone(),
            digest,
            wait_for,
            timeout: None,
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::time::Duration;

    use iota_types::{
        Address, Ed25519PublicKey, Ed25519Signature, SenderSignedTransaction, SignedTransaction,
        SimpleSignature, TransactionEffects, UserSignature,
    };
    use serde_json::json;

    use crate::{
        GraphQLClient, GraphQLError, TransactionDataEffects, WaitForTransaction,
        query_types::{AddressTransactionRelationship, TransactionsFilter},
        test_utils::{
            arbitrary, assert_backward_page, assert_connection_page_info, assert_default_page,
            assert_forward_page, backward_page, base64_bcs, connection, forward_page, scripted,
            sent_variables, service_config_body, test_transaction, two_arbitrary, with_response,
        },
    };

    #[tokio::test]
    async fn digest_getters_send_the_digest() {
        let digest = test_transaction().digest();
        let expected = digest.to_string();
        let vars = sent_variables("TransactionBlockQueryFragment", |client| async move {
            let _ = client.transaction(digest).await;
        })
        .await;
        assert_eq!(vars["digest"], expected);

        let vars = sent_variables(
            "TransactionBlockEffectsQueryFragment",
            |client| async move {
                let _ = client.transaction_effects(digest).await;
            },
        )
        .await;
        assert_eq!(vars["digest"], expected);

        let vars = sent_variables(
            "TransactionBlockWithEffectsQueryFragment",
            |client| async move {
                let _ = client.transaction_data_effects(digest).await;
            },
        )
        .await;
        assert_eq!(vars["digest"], expected);

        let vars = sent_variables(
            "TransactionBlockIndexedQueryFragment",
            |client| async move {
                let _ = client.is_transaction_indexed_on_node(digest).await;
            },
        )
        .await;
        assert_eq!(vars["digest"], expected);

        let vars = sent_variables(
            "TransactionBlockCheckpointQueryFragment",
            |client| async move {
                let _ = client.is_transaction_finalized(digest).await;
            },
        )
        .await;
        assert_eq!(vars["digest"], expected);
    }

    #[tokio::test]
    async fn execute_transaction_sends_the_signatures_and_transaction() {
        let transaction = test_transaction();
        let signature = test_signature();
        let expected_signature = signature.to_base64();
        let expected_tx_bytes = base64_bcs(&transaction);
        let vars = sent_variables("ExecuteTransactionQueryFragment", |client| async move {
            let _ = client.execute_transaction(&[signature], &transaction).await;
        })
        .await;
        assert_eq!(vars["signatures"], serde_json::json!([expected_signature]));
        assert_eq!(vars["txBytes"], expected_tx_bytes);
    }

    #[tokio::test]
    async fn wait_for_transaction_sends_the_digest_to_the_status_query() {
        let digest = test_transaction().digest();
        for (wait_for, operation) in [
            (
                WaitForTransaction::IndexedOnNode,
                "TransactionBlockIndexedQueryFragment",
            ),
            (
                WaitForTransaction::Finalized,
                "TransactionBlockCheckpointQueryFragment",
            ),
        ] {
            let vars = sent_variables(operation, |client| async move {
                let _ = client.wait_for_transaction(digest, wait_for).await;
            })
            .await;
            assert_eq!(vars["digest"], digest.to_string());
        }
    }

    #[tokio::test]
    async fn wait_for_transaction_stops_at_the_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client =
            GraphQLClient::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            client
                .wait_for_transaction(test_transaction().digest(), WaitForTransaction::Finalized)
                .timeout(Duration::from_millis(100)),
        )
        .await
        .expect("the query's own timeout fires first");
        assert!(matches!(result, Err(GraphQLError::Timeout)));
    }

    fn sender_signed_bcs(signed: &SignedTransaction) -> String {
        base64_bcs(&SenderSignedTransaction::new(
            signed.transaction.clone(),
            signed.signatures.clone(),
        ))
    }

    #[tokio::test]
    async fn transactions_decodes_the_page() {
        let signed: [SignedTransaction; 2] = two_arbitrary();
        let body = json!({ "data": { "transactionBlocks": connection(vec![
            json!({ "bcs": sender_signed_bcs(&signed[0]) }),
            json!({ "bcs": sender_signed_bcs(&signed[1]) }),
        ]) } });
        let (_, page) = scripted(vec![service_config_body(50), body], |client| async move {
            client.transactions().await
        })
        .await;
        let page = page.unwrap();
        assert_eq!(page.data(), signed);
        assert_connection_page_info(page.page_info());
    }

    #[tokio::test]
    async fn transactions_rejects_a_transaction_without_bcs() {
        let signed: SignedTransaction = arbitrary();
        let body = json!({ "data": { "transactionBlocks": connection(vec![
            json!({ "bcs": sender_signed_bcs(&signed) }),
            json!({ "bcs": null }),
        ]) } });
        let (_, page) = scripted(vec![service_config_body(50), body], |client| async move {
            client.transactions().await
        })
        .await;
        assert!(matches!(
            page,
            Err(GraphQLError::EmptyResponseField("transaction bcs"))
        ));
    }

    #[tokio::test]
    async fn transactions_effects_decodes_the_page() {
        let effects: [TransactionEffects; 2] = two_arbitrary();
        let body = json!({ "data": { "transactionBlocks": connection(vec![
            json!({ "effects": { "bcs": base64_bcs(&effects[0]) } }),
            json!({ "effects": { "bcs": base64_bcs(&effects[1]) } }),
        ]) } });
        let (_, page) = scripted(vec![service_config_body(50), body], |client| async move {
            client.transactions_effects().await
        })
        .await;
        let page = page.unwrap();
        assert_eq!(page.data(), effects);
        assert_connection_page_info(page.page_info());
    }

    #[tokio::test]
    async fn transactions_effects_rejects_effects_without_bcs() {
        let effects: TransactionEffects = arbitrary();
        let body = json!({ "data": { "transactionBlocks": connection(vec![
            json!({ "effects": { "bcs": base64_bcs(&effects) } }),
            json!({ "effects": null }),
        ]) } });
        let (_, page) = scripted(vec![service_config_body(50), body], |client| async move {
            client.transactions_effects().await
        })
        .await;
        assert!(matches!(
            page,
            Err(GraphQLError::EmptyResponseField("transaction effects bcs"))
        ));
    }

    #[tokio::test]
    async fn transactions_data_effects_decodes_the_page() {
        let signed: [SignedTransaction; 2] = two_arbitrary();
        let effects: [TransactionEffects; 2] = two_arbitrary();
        let node = |i: usize| {
            json!({
                "bcs": sender_signed_bcs(&signed[i]),
                "effects": { "bcs": base64_bcs(&effects[i]) },
            })
        };
        let body = json!({ "data": { "transactionBlocks": connection(vec![node(0), node(1)]) } });
        let (_, page) = scripted(vec![service_config_body(50), body], |client| async move {
            client.transactions_data_effects().await
        })
        .await;
        let page = page.unwrap();
        let expected = [0, 1].map(|i| TransactionDataEffects {
            signed_transaction: signed[i].clone(),
            effects: effects[i].clone(),
        });
        assert_eq!(page.data(), expected);
        assert_connection_page_info(page.page_info());
    }

    #[tokio::test]
    async fn transactions_data_effects_rejects_a_transaction_without_bcs() {
        let signed: SignedTransaction = arbitrary();
        let effects: TransactionEffects = arbitrary();
        let body = json!({ "data": { "transactionBlocks": connection(vec![
            json!({
                "bcs": sender_signed_bcs(&signed),
                "effects": { "bcs": base64_bcs(&effects) },
            }),
            json!({ "bcs": null, "effects": { "bcs": base64_bcs(&effects) } }),
        ]) } });
        let (_, page) = scripted(vec![service_config_body(50), body], |client| async move {
            client.transactions_data_effects().await
        })
        .await;
        assert!(matches!(
            page,
            Err(GraphQLError::EmptyResponseField(
                "transaction bcs or effects"
            ))
        ));
    }

    #[tokio::test]
    async fn address_transactions_decodes_the_page() {
        let signed: [SignedTransaction; 2] = two_arbitrary();
        let body = json!({ "data": { "address": { "transactionBlocks": connection(vec![
            json!({ "bcs": sender_signed_bcs(&signed[0]) }),
            json!({ "bcs": sender_signed_bcs(&signed[1]) }),
        ]) } } });
        let (_, page) = scripted(vec![service_config_body(50), body], |client| async move {
            client.address_transactions(Address::STD).await
        })
        .await;
        let page = page.unwrap();
        assert_eq!(page.data(), signed);
        assert_connection_page_info(page.page_info());
    }

    #[tokio::test]
    async fn address_transactions_of_an_unknown_address_is_an_empty_page() {
        let (_, page) = scripted(
            vec![
                service_config_body(50),
                json!({ "data": { "address": null } }),
            ],
            |client| async move { client.address_transactions(Address::STD).await },
        )
        .await;
        assert!(page.unwrap().is_empty());
    }

    #[tokio::test]
    async fn transactions_without_setters_send_no_filter_and_the_max_page_size() {
        let (requests, _) = scripted(vec![service_config_body(50)], |client| async move {
            let _ = client.transactions().await;
        })
        .await;
        let [config, transactions] = &requests[..] else {
            panic!("{} requests", requests.len());
        };
        assert_eq!(config.operation, "ServiceConfigQueryFragment");
        assert_eq!(transactions.operation, "TransactionBlocksQueryFragment");
        assert!(transactions.variables["filter"].is_null());
        assert_default_page(&transactions.variables, 50);

        let (requests, _) = scripted(vec![service_config_body(50)], |client| async move {
            let _ = client.address_transactions(Address::STD).await;
        })
        .await;
        let [config, transactions] = &requests[..] else {
            panic!("{} requests", requests.len());
        };
        assert_eq!(config.operation, "ServiceConfigQueryFragment");
        assert_eq!(transactions.operation, "AddressTransactionsQueryFragment");
        assert!(transactions.variables["relation"].is_null());
        assert!(transactions.variables["filter"].is_null());
        assert_default_page(&transactions.variables, 50);
    }

    #[tokio::test]
    async fn wait_for_transaction_polls_until_indexed() {
        let digest = test_transaction().digest();
        let (requests, result) = scripted(
            vec![
                json!({ "data": { "isTransactionIndexedOnNode": false } }),
                json!({ "data": { "isTransactionIndexedOnNode": true } }),
            ],
            |client| async move {
                client
                    .wait_for_transaction(digest, WaitForTransaction::IndexedOnNode)
                    .await
            },
        )
        .await;
        result.unwrap();
        assert_eq!(requests.len(), 2);
        assert!(
            requests
                .iter()
                .all(|request| request.operation == "TransactionBlockIndexedQueryFragment")
        );
    }

    #[tokio::test]
    async fn wait_for_transaction_polls_until_finalized() {
        let digest = test_transaction().digest();
        let (requests, result) = scripted(
            vec![
                json!({ "data": { "transactionBlock": null } }),
                json!({ "data": { "transactionBlock": { "effects": { "checkpoint": null } } } }),
                json!({ "data": { "transactionBlock": { "effects": { "checkpoint": { "bcs": null } } } } }),
            ],
            |client| async move {
                client
                    .wait_for_transaction(digest, WaitForTransaction::Finalized)
                    .await
            },
        )
        .await;
        result.unwrap();
        assert_eq!(requests.len(), 3);
        assert!(
            requests
                .iter()
                .all(|request| request.operation == "TransactionBlockCheckpointQueryFragment")
        );
    }

    #[tokio::test]
    async fn execute_transaction_waits_and_returns_the_effects() {
        let transaction = test_transaction();
        let digest = transaction.digest();
        let signature = test_signature();
        let effects: TransactionEffects = arbitrary();
        let (requests, result) = scripted(
            vec![
                executed(&effects),
                json!({ "data": { "isTransactionIndexedOnNode": true } }),
            ],
            |client| async move {
                client
                    .execute_transaction(&[signature], &transaction)
                    .wait_for(WaitForTransaction::IndexedOnNode)
                    .await
            },
        )
        .await;
        assert_eq!(result.unwrap(), effects);
        assert_eq!(requests[1].variables["digest"], digest.to_string());
        let operations: Vec<_> = requests
            .iter()
            .map(|request| request.operation.as_str())
            .collect();
        assert_eq!(
            operations,
            [
                "ExecuteTransactionQueryFragment",
                "TransactionBlockIndexedQueryFragment"
            ]
        );
    }

    #[tokio::test]
    async fn execute_transaction_fails_when_the_wait_fails() {
        let transaction = test_transaction();
        let signature = test_signature();
        let effects: TransactionEffects = arbitrary();
        let (requests, result) = scripted(
            vec![
                executed(&effects),
                json!({ "data": null, "errors": [{ "message": "boom" }] }),
            ],
            |client| async move {
                client
                    .execute_transaction(&[signature], &transaction)
                    .wait_for(WaitForTransaction::IndexedOnNode)
                    .await
            },
        )
        .await;
        let Err(GraphQLError::Query(errors)) = result else {
            panic!("expected GraphQLError::Query, got {result:?}");
        };
        assert_eq!(errors[0].message, "boom");
        assert_eq!(
            requests[1].operation,
            "TransactionBlockIndexedQueryFragment"
        );
    }

    fn test_signature() -> UserSignature {
        UserSignature::Simple(SimpleSignature::Ed25519 {
            signature: Ed25519Signature::new([1; 64]),
            public_key: Ed25519PublicKey::new([2; 32]),
        })
    }

    fn executed(effects: &TransactionEffects) -> serde_json::Value {
        json!({
            "data": { "executeTransactionBlock": { "effects": { "bcs": base64_bcs(effects) } } }
        })
    }

    fn sent_by_framework() -> TransactionsFilter {
        TransactionsFilter::default().with_sent_address(Address::FRAMEWORK)
    }

    #[tokio::test]
    async fn transactions_sends_the_filter_and_pagination() {
        let vars = sent_variables("TransactionBlocksQueryFragment", |client| async move {
            let _ = client
                .transactions()
                .filter(sent_by_framework())
                .pagination(backward_page())
                .await;
        })
        .await;
        assert_eq!(
            vars["filter"]["sentAddress"],
            Address::FRAMEWORK.to_string()
        );
        assert_backward_page(&vars);

        let vars = sent_variables("TransactionBlocksQueryFragment", |client| async move {
            let _ = client
                .transactions()
                .filter(sent_by_framework())
                .pagination(forward_page())
                .await;
        })
        .await;
        assert_forward_page(&vars);
    }

    #[tokio::test]
    async fn transactions_effects_sends_the_filter_and_pagination() {
        let vars = sent_variables(
            "TransactionBlocksEffectsQueryFragment",
            |client| async move {
                let _ = client
                    .transactions_effects()
                    .filter(sent_by_framework())
                    .pagination(backward_page())
                    .await;
            },
        )
        .await;
        assert_eq!(
            vars["filter"]["sentAddress"],
            Address::FRAMEWORK.to_string()
        );
        assert_backward_page(&vars);

        let vars = sent_variables(
            "TransactionBlocksEffectsQueryFragment",
            |client| async move {
                let _ = client
                    .transactions_effects()
                    .filter(sent_by_framework())
                    .pagination(forward_page())
                    .await;
            },
        )
        .await;
        assert_forward_page(&vars);
    }

    #[tokio::test]
    async fn transactions_data_effects_sends_the_filter_and_pagination() {
        let vars = sent_variables(
            "TransactionBlocksWithEffectsQueryFragment",
            |client| async move {
                let _ = client
                    .transactions_data_effects()
                    .filter(sent_by_framework())
                    .pagination(backward_page())
                    .await;
            },
        )
        .await;
        assert_eq!(
            vars["filter"]["sentAddress"],
            Address::FRAMEWORK.to_string()
        );
        assert_backward_page(&vars);

        let vars = sent_variables(
            "TransactionBlocksWithEffectsQueryFragment",
            |client| async move {
                let _ = client
                    .transactions_data_effects()
                    .filter(sent_by_framework())
                    .pagination(forward_page())
                    .await;
            },
        )
        .await;
        assert_forward_page(&vars);
    }

    #[tokio::test]
    async fn address_transactions_sends_the_address_relation_filter_and_pagination() {
        let vars = sent_variables("AddressTransactionsQueryFragment", |client| async move {
            let _ = client
                .address_transactions(Address::STD)
                .relation(AddressTransactionRelationship::Recv)
                .filter(sent_by_framework())
                .pagination(backward_page())
                .await;
        })
        .await;
        assert_eq!(vars["address"], Address::STD.to_string());
        assert_eq!(vars["relation"], "RECV");
        assert_eq!(
            vars["filter"]["sentAddress"],
            Address::FRAMEWORK.to_string()
        );
        assert_backward_page(&vars);

        let vars = sent_variables("AddressTransactionsQueryFragment", |client| async move {
            let _ = client
                .address_transactions(Address::STD)
                .relation(AddressTransactionRelationship::Recv)
                .filter(sent_by_framework())
                .pagination(forward_page())
                .await;
        })
        .await;
        assert_forward_page(&vars);
    }

    #[tokio::test]
    async fn effects_queries_reject_effects_without_bcs() {
        let digest = test_transaction().digest();

        let result = with_response(
            r#"{"data":{"transactionBlock":{"effects":{"bcs":null}}}}"#,
            |client| async move { client.transaction_effects(digest).await },
        )
        .await;
        assert!(matches!(
            result,
            Err(GraphQLError::EmptyResponseField("transaction effects bcs"))
        ));

        let result = with_response(
            r#"{"data":{"transactionBlock":{"bcs":"AA==","effects":{"bcs":null}}}}"#,
            |client| async move { client.transaction_data_effects(digest).await },
        )
        .await;
        assert!(matches!(
            result,
            Err(GraphQLError::EmptyResponseField("transaction effects bcs"))
        ));

        let result = with_response(
            r#"{"data":{"transactionBlocks":{"nodes":[{"bcs":"AA==","effects":{"bcs":null}}],"pageInfo":{"hasPreviousPage":false,"hasNextPage":false,"startCursor":null,"endCursor":null}}}}"#,
            |client| async move { client.transactions_data_effects().await },
        )
        .await;
        assert!(matches!(
            result,
            Err(GraphQLError::EmptyResponseField(
                "transaction bcs or effects"
            ))
        ));
    }
}
