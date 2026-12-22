// Copyright (c) 2025 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

use crate::{
    error::{Result, SdkFfiError},
    graphql::client::GraphQLClient,
    http::HttpClientOptions,
    types::{address::Address, digest::TransactionDigest, object::ObjectId},
};

#[derive(uniffi::Object)]
pub struct FaucetClient(iota_sdk::graphql_client::faucet::FaucetClient);

#[cfg_attr(not(target_arch = "wasm32"), uniffi::export(async_runtime = "tokio"))]
#[cfg_attr(target_arch = "wasm32", uniffi::export)]
impl FaucetClient {
    /// Construct a new `FaucetClient` with the given faucet service URL. This `FaucetClient`
    /// expects that the service provides two endpoints:
    /// /v1/gas and /v1/status. As such, do not provide the request
    /// endpoint, just the top level service endpoint.
    ///
    /// - /v1/gas is used to request gas
    /// - /v1/status/task-uuid is used to check the status of the request
    #[uniffi::constructor]
    pub fn new(faucet_url: String) -> Result<Self> {
        Ok(Self(
            iota_sdk::graphql_client::faucet::FaucetClient::new(&faucet_url)
                .map_err(SdkFfiError::new)?,
        ))
    }

    /// Construct a new `FaucetClient` using an HTTP client built to the given options.
    #[uniffi::constructor]
    pub fn new_with_http_options(faucet_url: String, options: HttpClientOptions) -> Result<Self> {
        Ok(Self(
            iota_sdk::graphql_client::faucet::FaucetClient::new_with_reqwest_client(
                &faucet_url,
                options.build()?,
            )
            .map_err(SdkFfiError::new)?,
        ))
    }

    /// Create a new Faucet client connected to a `localnet` faucet.
    #[uniffi::constructor]
    pub fn new_localnet() -> Self {
        Self(iota_sdk::graphql_client::faucet::FaucetClient::new_localnet())
    }

    /// Request gas from the faucet. Note that this will return the UUID of the request and not wait
    /// until the token is received. Use `request_and_wait` to wait for the token.
    ///
    /// A reply that carries the faucet's error message returns an error with that message, and any
    /// other unsuccessful HTTP status returns an error.
    pub async fn request(&self, address: &Address) -> Result<Option<String>> {
        self.0.request(**address).await.map_err(SdkFfiError::custom)
    }

    /// Request gas from the faucet and wait until the request is completed and token is
    /// transferred. Returns `FaucetReceipt` if the request is successful, which contains the list
    /// of tokens transferred, and the transaction digest. Returns `FaucetError::Discarded` if the
    /// faucet discards the request.
    ///
    /// Note that the faucet is heavily rate-limited, so calling repeatedly the faucet would likely
    /// result in a 429 code or 502 code.
    ///
    /// If you intend to use the transferred tokens with the graphql client, consider using
    /// `request_and_wait_for_finalized` instead to ensure the tokens are available in the indexer.
    pub async fn request_and_wait(&self, address: &Address) -> Result<Option<FaucetReceipt>> {
        Ok(self
            .0
            .request_and_wait(**address)
            .await
            .map_err(SdkFfiError::custom)?
            .map(Into::into))
    }

    /// Request gas from the faucet and wait until the request is completed and token is transferred
    /// and finalized on the ledger. Returns `FaucetReceipt` if the request is successful, which
    /// contains the list of tokens transferred, and the transaction digest. Returns
    /// `FaucetError::Discarded` if the faucet discards the request.
    ///
    /// This is a convenience method that combines `request_and_wait` and waiting for the funding
    /// transactions to be finalized using the provided GraphQL `GraphQLClient`.
    pub async fn request_and_wait_for_finalized(
        &self,
        address: &Address,
        client: &GraphQLClient,
    ) -> Result<Option<FaucetReceipt>> {
        Ok(self
            .0
            .request_and_wait_for_finalized(**address, &client.client())
            .await
            .map_err(SdkFfiError::custom)?
            .map(Into::into))
    }

    /// Check the faucet request status.
    ///
    /// Possible statuses are defined in: `FaucetBatchSendStatusType`
    ///
    /// Returns an error without sending a request if `id` is empty or contains anything other than
    /// ASCII letters, digits, `-`, `{`, `}` and `:`, which covers the UUID forms the faucet
    /// accepts. A reply that carries the faucet's error message and no status returns an error with
    /// that message, and any other unsuccessful HTTP status returns an error.
    pub async fn request_status(&self, id: String) -> Result<Option<FaucetBatchSendStatus>> {
        Ok(self
            .0
            .request_status(id)
            .await
            .map_err(SdkFfiError::custom)?
            .map(Into::into))
    }
}

#[derive(uniffi::Enum)]
pub enum FaucetBatchSendStatusType {
    InProgress,
    Succeeded,
    Discarded,
}

impl From<iota_sdk::graphql_client::faucet::BatchSendStatusType> for FaucetBatchSendStatusType {
    fn from(value: iota_sdk::graphql_client::faucet::BatchSendStatusType) -> Self {
        match value {
            iota_sdk::graphql_client::faucet::BatchSendStatusType::InProgress => Self::InProgress,
            iota_sdk::graphql_client::faucet::BatchSendStatusType::Succeeded => Self::Succeeded,
            iota_sdk::graphql_client::faucet::BatchSendStatusType::Discarded => Self::Discarded,
            _ => unimplemented!(
                "a new BatchSendStatusType enum variant was added and needs to be handled"
            ),
        }
    }
}

impl From<FaucetBatchSendStatusType> for iota_sdk::graphql_client::faucet::BatchSendStatusType {
    fn from(value: FaucetBatchSendStatusType) -> Self {
        match value {
            FaucetBatchSendStatusType::InProgress => Self::InProgress,
            FaucetBatchSendStatusType::Succeeded => Self::Succeeded,
            FaucetBatchSendStatusType::Discarded => Self::Discarded,
        }
    }
}

#[derive(uniffi::Record)]
pub struct FaucetCoinInfo {
    pub amount: u64,
    pub id: Arc<ObjectId>,
    pub transfer_tx_digest: Arc<TransactionDigest>,
}

impl From<iota_sdk::graphql_client::faucet::CoinInfo> for FaucetCoinInfo {
    fn from(value: iota_sdk::graphql_client::faucet::CoinInfo) -> Self {
        Self {
            amount: value.amount,
            id: Arc::new(value.id.into()),
            transfer_tx_digest: Arc::new(value.transfer_tx_digest.into()),
        }
    }
}

impl From<FaucetCoinInfo> for iota_sdk::graphql_client::faucet::CoinInfo {
    fn from(value: FaucetCoinInfo) -> Self {
        Self {
            amount: value.amount,
            id: value.id.0,
            transfer_tx_digest: value.transfer_tx_digest.0,
        }
    }
}

#[derive(uniffi::Record)]
pub struct FaucetReceipt {
    pub sent: Vec<FaucetCoinInfo>,
}

impl From<iota_sdk::graphql_client::faucet::FaucetReceipt> for FaucetReceipt {
    fn from(value: iota_sdk::graphql_client::faucet::FaucetReceipt) -> Self {
        Self {
            sent: value.sent.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<FaucetReceipt> for iota_sdk::graphql_client::faucet::FaucetReceipt {
    fn from(value: FaucetReceipt) -> Self {
        Self {
            sent: value.sent.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(uniffi::Record)]
pub struct FaucetBatchSendStatus {
    pub status: FaucetBatchSendStatusType,
    pub transferred_gas_objects: Option<FaucetReceipt>,
}

impl From<iota_sdk::graphql_client::faucet::BatchSendStatus> for FaucetBatchSendStatus {
    fn from(value: iota_sdk::graphql_client::faucet::BatchSendStatus) -> Self {
        Self {
            status: value.status.into(),
            transferred_gas_objects: value.transferred_gas_objects.map(Into::into),
        }
    }
}

impl From<FaucetBatchSendStatus> for iota_sdk::graphql_client::faucet::BatchSendStatus {
    fn from(value: FaucetBatchSendStatus) -> Self {
        Self {
            status: value.status.into(),
            transferred_gas_objects: value.transferred_gas_objects.map(Into::into),
        }
    }
}
