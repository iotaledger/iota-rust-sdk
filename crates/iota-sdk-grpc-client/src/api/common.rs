// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Common utilities shared across API modules.

pub use iota_grpc_types::{google::rpc::Status as RpcStatus, proto::TryFromProtoError};
use iota_grpc_types::{
    proto::GrpcConversionError,
    v1::{
        bcs::BcsData,
        ledger_service::{ObjectResult, TransactionResult, object_result, transaction_result},
        object::Object as ProtoObject,
        transaction::{ExecutedTransaction, Transaction as ProtoTransaction},
        transaction_execution_service::{
            ExecuteTransactionResult, SimulateTransactionResult, SimulatedTransaction,
            ViewFunctionCallOutputs, ViewFunctionCallResult, execute_transaction_result,
            simulate_transaction_result, view_function_call_result,
        },
        types::ObjectId as ProtoObjectId,
    },
};
use iota_types::{ObjectId, TransactionDigest, Version};
use serde::Serialize;
use tracing::Instrument;

use super::MetadataEnvelope;
use crate::checked_channel::OutdatedClientError;

const RPC_SPAN: &str = "grpc_request";

/// Run `rpc` in a DEBUG span and log a DEBUG event when it completes. The
/// interceptor fills in the method with [`record_rpc`].
pub(crate) async fn in_rpc_span<T>(rpc: impl Future<Output = GrpcResult<T>>) -> GrpcResult<T> {
    let span = tracing::debug_span!(
        RPC_SPAN,
        "rpc.method" = tracing::field::Empty,
        "rpc.grpc.status_code" = tracing::field::Empty,
    );
    async {
        let start = std::time::Instant::now();
        let result = rpc.await;
        let elapsed_ms = start.elapsed().as_millis() as u64;
        match &result {
            Ok(_) => {
                span.record("rpc.grpc.status_code", tonic::Code::Ok as i32);
                tracing::debug!(elapsed_ms, "ok");
            }
            Err(error) => {
                // A per-item error arrives in a response the call returned successfully.
                let code = match error {
                    GrpcError::Server(_) => Some(tonic::Code::Ok as i32),
                    _ => error.status_code(),
                };
                span.record("rpc.grpc.status_code", code);
                tracing::debug!(elapsed_ms, %error, "failed");
            }
        }
        result
    }
    .instrument(span.clone())
    .await
}

/// The current span if [`in_rpc_span`] opened it, a disabled span otherwise.
pub(crate) fn rpc_span() -> tracing::Span {
    let span = tracing::Span::current();
    if span
        .metadata()
        .is_some_and(|m| m.name() == RPC_SPAN && m.target() == module_path!())
    {
        span
    } else {
        tracing::Span::none()
    }
}

/// Record the RPC being sent on the span [`in_rpc_span`] opened.
pub(crate) fn record_rpc(method: &tonic::GrpcMethod<'_>) {
    rpc_span().record("rpc.method", method.method());
}

/// Errors that can occur during gRPC client API operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GrpcError {
    /// Error converting proto types to SDK types.
    #[error("proto conversion error: {0}")]
    ProtoConversion(#[from] Box<TryFromProtoError>),

    /// Per-item error returned by the server (preserves code, message, details).
    #[error("server error (code {code}): {msg}", code = .0.code, msg = .0.message)]
    Server(RpcStatus),

    /// GrpcClient-side protocol error (e.g. checkpoint stream reassembly).
    #[error("protocol error: {0}")]
    Protocol(ProtocolError),

    /// Error converting signatures to proto format.
    #[error("signature conversion error: {0}")]
    Signature(GrpcConversionError),

    /// The caller passed an empty request (e.g. no object IDs or digests).
    #[error("empty request: at least one item must be provided")]
    EmptyRequest,

    /// The server stream ended unexpectedly while `has_next` was still true.
    #[error("stream ended unexpectedly: server indicated more results with has_next=true")]
    UnexpectedEndOfStream,

    /// gRPC transport or protocol error.
    #[error("grpc error: {0}")]
    Grpc(Box<tonic::Status>),

    /// The node requires a newer `iota-sdk-grpc-client` than this one, so the response was rejected
    /// before its body was decoded. Upgrade the crate.
    #[error(transparent)]
    OutdatedClient(OutdatedClientError),
}

impl GrpcError {
    /// Returns `true` if the error carries a `NOT_FOUND` status, whether the server reported it for
    /// the call or for a single item of a batched request.
    ///
    /// **Warning:** do not test the outer error of a batched read to decide that an item is absent.
    /// Those calls report an absent item against the request that asked for it, so a `NOT_FOUND`
    /// for the call means the endpoint is wrong; treating it as a missing item turns a
    /// misconfigured endpoint into a normal "not there" answer. Test the per-item result instead.
    /// Calls returning a single response, such as fetching a checkpoint, do report absence at the
    /// call level.
    pub fn is_not_found(&self) -> bool {
        match self {
            GrpcError::Server(status) => status.code == i32::from(tonic::Code::NotFound),
            GrpcError::Grpc(status) => status.code() == tonic::Code::NotFound,
            _ => false,
        }
    }

    /// The status the server sent for the call, if it sent one.
    pub(crate) fn status_code(&self) -> Option<i32> {
        match self {
            GrpcError::Grpc(status) => Some(status.code() as i32),
            _ => None,
        }
    }
}

impl From<TryFromProtoError> for GrpcError {
    fn from(err: TryFromProtoError) -> Self {
        GrpcError::ProtoConversion(Box::new(err))
    }
}

impl From<tonic::Status> for GrpcError {
    fn from(status: tonic::Status) -> Self {
        // A layer wrapped around the channel, such as tower's `Buffer`, can put its own error
        // between the status and the version error.
        if let Some(error) =
            std::iter::successors(std::error::Error::source(&status), |error| error.source())
                .find_map(|error| error.downcast_ref::<OutdatedClientError>())
        {
            return GrpcError::OutdatedClient(error.clone());
        }
        GrpcError::Grpc(Box::new(status))
    }
}

impl From<GrpcError> for tonic::Status {
    fn from(err: GrpcError) -> Self {
        match err {
            GrpcError::ProtoConversion(e) => {
                tonic::Status::internal(format!("proto conversion error: {e}"))
            }
            GrpcError::Server(status) => status.to_tonic_status(),
            GrpcError::Protocol(err) => tonic::Status::internal(format!("protocol error: {err}")),
            GrpcError::Signature(err) => {
                tonic::Status::internal(format!("signature conversion error: {err}"))
            }
            GrpcError::EmptyRequest => {
                tonic::Status::invalid_argument("empty request: at least one item must be provided")
            }
            GrpcError::UnexpectedEndOfStream => {
                tonic::Status::internal("stream ended unexpectedly: has_next was true")
            }
            GrpcError::Grpc(status) => *status,
            GrpcError::OutdatedClient(error) => error.into_status(Default::default()),
        }
    }
}

/// Protocol-level errors encountered while processing gRPC responses.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProtocolError {
    /// Server returned an unrecognized proto oneof variant.
    #[error("unknown {0} variant")]
    UnknownVariant(&'static str),

    /// A required response field was unexpectedly empty.
    #[error("empty response field: {0}")]
    EmptyResponseField(&'static str),

    /// Error during checkpoint data stream reassembly.
    #[error("checkpoint stream error: {0}")]
    CheckpointStream(#[from] CheckpointStreamError),

    /// A batched read returned a number of results that does not match the number of requested
    /// items.
    #[error("expected {expected} results, got {actual}")]
    UnexpectedResultCount { expected: usize, actual: usize },

    /// `objects()` answered a position with a different object than the one requested there.
    #[error("requested object {expected} at position {position}, but got {actual}")]
    UnexpectedObject {
        position: usize,
        expected: ObjectId,
        actual: ObjectId,
    },

    /// `transactions()` answered a position with a different transaction than the one requested
    /// there.
    #[error("requested transaction {expected} at position {position}, but got {actual}")]
    UnexpectedTransaction {
        position: usize,
        expected: TransactionDigest,
        actual: TransactionDigest,
    },

    /// A list call answered a page request with the same next page token it was sent, so the next
    /// request would ask for that page again.
    #[error("the server returned the page token it was sent as the next page token")]
    RepeatedPageToken,
}

/// Errors during checkpoint data stream reassembly.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CheckpointStreamError {
    /// Received a data chunk before the checkpoint header.
    #[error("received {data_kind} before checkpoint header")]
    DataBeforeHeader { data_kind: &'static str },

    /// New checkpoint header received while previous was incomplete.
    #[error("new checkpoint header before previous completed")]
    IncompleteCheckpoint,

    /// EndMarker sequence number doesn't match current checkpoint.
    #[error("end marker sequence number {actual} does not match checkpoint {expected}")]
    SequenceNumberMismatch { expected: u64, actual: u64 },

    /// Unknown checkpoint data payload type.
    #[error("unknown checkpoint data payload type")]
    UnknownPayload,

    /// Stream ended with incomplete checkpoint data.
    #[error("stream ended with incomplete data for checkpoint {sequence_number}")]
    IncompleteStream { sequence_number: u64 },
}

/// Result type alias for API operations.
pub type GrpcResult<T> = std::result::Result<T, GrpcError>;

/// Safely convert a `usize` to `u32`, saturating at `u32::MAX` instead of silently truncating on
/// 64-bit platforms.
pub fn saturating_usize_to_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// The page size `collect` requests: the caller's page size, capped to the items still missing
/// when a limit is set.
///
/// A page size or limit of 0 gives `Some(0)`, so the node rejects the request as it would any
/// other page size of 0. Otherwise `collected` must be lower than `limit`.
pub(crate) fn collect_page_size(
    page_size: Option<u32>,
    limit: Option<u32>,
    collected: usize,
) -> Option<u32> {
    let remaining = limit.map(|limit| limit.saturating_sub(saturating_usize_to_u32(collected)));
    match (page_size, remaining) {
        (Some(page_size), Some(remaining)) => Some(page_size.min(remaining)),
        (page_size, remaining) => page_size.or(remaining),
    }
}

/// A trait for proto result types that follow the pattern of having `Some(Result::Value)`,
/// `Some(Result::Error)`, or `None`.
///
/// This allows generic handling of gRPC response results that can be either a success value, a
/// server error, or missing.
pub trait ProtoResult {
    /// The success value type.
    type Value;

    /// Extract the result, converting to our error types.
    fn into_result(self) -> GrpcResult<Self::Value>;
}

/// Convert a batch of proto results into one result per requested item, preserving request order.
///
/// The batched RPCs report a failure for a single item as a `google.rpc.Status` in that item's
/// slot, so the outcome for one item is independent of the others: a caller that needs every item
/// can `collect::<GrpcResult<Vec<_>>>()`, while one that tolerates gaps can inspect each slot.
pub fn into_item_results<T: ProtoResult>(batch: Vec<T>) -> Vec<GrpcResult<T::Value>> {
    batch.into_iter().map(ProtoResult::into_result).collect()
}

/// Check that a batched read answered every requested item.
///
/// Callers pair results with requests by position, so a count that does not match the request
/// leaves no way to tell which item each result belongs to.
pub fn check_result_count<T>(results: &[T], expected: usize) -> GrpcResult<()> {
    if results.len() == expected {
        Ok(())
    } else {
        Err(GrpcError::Protocol(ProtocolError::UnexpectedResultCount {
            expected,
            actual: results.len(),
        }))
    }
}

/// Check that each answered object is the one requested in that position.
///
/// A matching count only says how many results came back, not that position `i` holds object `i`,
/// so the pairing callers rely on is checked rather than trusted.
pub fn check_object_identity(
    results: &[GrpcResult<ProtoObject>],
    requested: &[(ObjectId, Option<Version>)],
) -> GrpcResult<()> {
    for (position, (result, (expected, _))) in results.iter().zip(requested).enumerate() {
        let Ok(object) = result else { continue };
        let Some(actual) = answered_object_id(object)? else {
            continue;
        };
        if actual != *expected {
            return Err(GrpcError::Protocol(ProtocolError::UnexpectedObject {
                position,
                expected: *expected,
                actual,
            }));
        }
    }
    Ok(())
}

/// Check that each answered transaction is the one requested in that position.
///
/// See [`check_object_identity`] for why the pairing is checked rather than trusted.
pub fn check_transaction_identity(
    results: &[GrpcResult<ExecutedTransaction>],
    requested: &[TransactionDigest],
) -> GrpcResult<()> {
    for (position, (result, expected)) in results.iter().zip(requested).enumerate() {
        let Ok(transaction) = result else { continue };
        let Some(actual) = answered_transaction_digest(transaction)? else {
            continue;
        };
        if actual != *expected {
            return Err(GrpcError::Protocol(ProtocolError::UnexpectedTransaction {
                position,
                expected: *expected,
                actual,
            }));
        }
    }
    Ok(())
}

/// The id of an answered object, taken from its reference or, when the read mask left that out,
/// from its BCS. `None` when it carries neither, leaving nothing to compare.
fn answered_object_id(object: &ProtoObject) -> GrpcResult<Option<ObjectId>> {
    if let Some(id) = object
        .reference
        .as_ref()
        .and_then(|reference| reference.object_id.as_ref())
    {
        return Ok(Some(id.try_into()?));
    }
    if object.bcs.is_some() {
        return Ok(Some(object.object()?.id()));
    }
    Ok(None)
}

/// The digest of an answered transaction, taken from the response or, when the read mask left it
/// out, computed from the transaction's BCS. `None` when it carries neither, leaving nothing to
/// compare.
fn answered_transaction_digest(
    transaction: &ExecutedTransaction,
) -> GrpcResult<Option<TransactionDigest>> {
    let Some(transaction) = transaction.transaction.as_ref() else {
        return Ok(None);
    };
    if let Some(digest) = transaction.digest.as_ref() {
        return Ok(Some(digest.try_into()?));
    }
    if transaction.bcs.is_some() {
        return Ok(Some(transaction.transaction()?.digest()));
    }
    Ok(None)
}

impl ProtoResult for ObjectResult {
    type Value = ProtoObject;

    fn into_result(self) -> GrpcResult<Self::Value> {
        match self.result {
            Some(object_result::Result::Object(obj)) => Ok(obj),
            Some(object_result::Result::Error(e)) => Err(GrpcError::Server(e)),
            None => Err(TryFromProtoError::missing("result").into()),
            Some(_) => Err(GrpcError::Protocol(ProtocolError::UnknownVariant(
                "object result",
            ))),
        }
    }
}

impl ProtoResult for TransactionResult {
    type Value = ExecutedTransaction;

    fn into_result(self) -> GrpcResult<Self::Value> {
        match self.result {
            Some(transaction_result::Result::ExecutedTransaction(tx)) => Ok(tx),
            Some(transaction_result::Result::Error(e)) => Err(GrpcError::Server(e)),
            None => Err(TryFromProtoError::missing("result").into()),
            Some(_) => Err(GrpcError::Protocol(ProtocolError::UnknownVariant(
                "transaction result",
            ))),
        }
    }
}

impl ProtoResult for ExecuteTransactionResult {
    type Value = ExecutedTransaction;

    fn into_result(self) -> GrpcResult<Self::Value> {
        match self.result {
            Some(execute_transaction_result::Result::ExecutedTransaction(tx)) => Ok(tx),
            Some(execute_transaction_result::Result::Error(e)) => Err(GrpcError::Server(e)),
            None => Err(TryFromProtoError::missing("result").into()),
            Some(_) => Err(GrpcError::Protocol(ProtocolError::UnknownVariant(
                "execute transaction result",
            ))),
        }
    }
}

impl ProtoResult for SimulateTransactionResult {
    type Value = SimulatedTransaction;

    fn into_result(self) -> GrpcResult<Self::Value> {
        match self.result {
            Some(simulate_transaction_result::Result::SimulatedTransaction(tx)) => Ok(tx),
            Some(simulate_transaction_result::Result::Error(e)) => Err(GrpcError::Server(e)),
            None => Err(TryFromProtoError::missing("result").into()),
            Some(_) => Err(GrpcError::Protocol(ProtocolError::UnknownVariant(
                "simulate transaction result",
            ))),
        }
    }
}

impl ProtoResult for ViewFunctionCallResult {
    type Value = ViewFunctionCallOutputs;

    fn into_result(self) -> GrpcResult<Self::Value> {
        match self.result {
            Some(view_function_call_result::Result::CallOutputs(r)) => Ok(r),
            Some(view_function_call_result::Result::Error(e)) => Err(GrpcError::Server(e)),
            None => Err(TryFromProtoError::missing("result").into()),
            Some(_) => Err(GrpcError::Protocol(ProtocolError::UnknownVariant(
                "view function call result",
            ))),
        }
    }
}

/// Collect all items from a paginated gRPC stream into a single `Vec`.
///
/// This handles the common pattern of iterating over a `tonic::Streaming<T>`, extracting items from
/// each message via the `extract` closure, and checking that the stream was not truncated (i.e.
/// `has_next` is `false` on the last message).
///
/// The `extract` closure receives each stream message and must return `(has_next, items)`.  Because
/// some streams require fallible per-item conversion (e.g. via [`ProtoResult`]), the closure itself
/// returns `GrpcResult<…>`.
pub async fn collect_stream<T, I, F>(
    mut stream: tonic::Streaming<T>,
    metadata: tonic::metadata::MetadataMap,
    extract: F,
) -> GrpcResult<MetadataEnvelope<Vec<I>>>
where
    F: Fn(T) -> GrpcResult<(bool, Vec<I>)>,
{
    let mut results = Vec::new();
    let mut has_next = false;

    while let Some(response) = stream.message().await? {
        let (next, items) = extract(response)?;
        has_next = next;
        results.extend(items);
    }

    if has_next {
        return Err(GrpcError::UnexpectedEndOfStream);
    }

    Ok(MetadataEnvelope::new(results, metadata))
}

/// A single page of results from a paginated list endpoint.
///
/// Returned when awaiting a list query builder directly (single-page mode). Contains the items from
/// this page plus an optional continuation token.
#[derive(Clone, Debug)]
pub struct Page<T> {
    /// The items returned in this page.
    pub items: Vec<T>,
    /// Token to retrieve the next page. `None` when this is the last page.
    pub next_page_token: Option<::prost::bytes::Bytes>,
}

/// Generate a query object: a struct that runs its query when awaited.
///
/// The struct's [`IntoFuture`](std::future::IntoFuture) boxes the future of `send(self) ->
/// $output`, which each invocation writes by hand in an inherent impl. An optional `read_mask:
/// $mask;` adds a `read_mask: $mask` field and its `read_mask` setter.
macro_rules! define_query {
    (
        $(#[$meta:meta])*
        pub struct $name:ident $(<$generic:ident: $bound:path>)? {
            $($field:ident: $field_ty:ty),* $(,)?
        }
        output: $output:ty;
        $(read_mask: $read_mask:ty;)?
    ) => {
        $(#[$meta])*
        #[must_use]
        pub struct $name $(<$generic>)? {
            $($field: $field_ty,)*
            $(read_mask: $read_mask,)?
        }

        $(
            impl $name {
                /// Set the field mask controlling the returned fields.
                pub fn read_mask(
                    mut self,
                    read_mask: impl ::iota_grpc_types::read_mask_fields::IntoReadMask<$read_mask>,
                ) -> Self {
                    self.read_mask = read_mask.into_read_mask();
                    self
                }
            }
        )?

        impl $(<$generic: $bound + 'static>)? ::std::future::IntoFuture for $name $(<$generic>)? {
            type Output = $output;
            type IntoFuture = ::std::pin::Pin<
                Box<dyn ::std::future::Future<Output = Self::Output> + Send>,
            >;

            fn into_future(self) -> Self::IntoFuture {
                Box::pin($crate::api::in_rpc_span(self.send()))
            }
        }
    };
}

pub(crate) use define_query;

/// Generate a paginated query builder for a list endpoint.
///
/// The generated struct implements [`IntoFuture`](std::future::IntoFuture) for single-page
/// retrieval and provides a [`collect`] method for auto-pagination.
///
/// # Parameters
///
/// - `$query_name` — name of the generated builder struct, optionally with a single bounded type
///   parameter (e.g. `ListOwnedMoveObjectsQuery<T: MoveObject>`) usable in `item` and `map_item`
/// - `$service_client_type` — the tonic service client type
/// - `$item_type` — the item type exposed by the builder
/// - `$rpc_method` — the RPC method name on the service client
/// - `$items_field` — the field name on the response containing the items vec
/// - `map_item` (optional) — a fallible `fn(&ProtoItem) -> GrpcResult<$item_type>` applied to each
///   response element. When omitted, items are passed through unchanged (so `$item_type` must be
///   the response field's element type).
///
/// # Example
///
/// ```ignore
/// define_list_query! {
///     pub struct ListOwnedObjectsQuery {
///         service_client: StateServiceClient<InterceptedChannel>,
///         request: ListOwnedObjectsRequest,
///         item: Object,
///         rpc_method: list_owned_objects,
///         items_field: objects,
///     }
/// }
/// ```
///
/// With a per-item conversion:
///
/// ```ignore
/// define_list_query! {
///     pub struct GetCoinsQuery {
///         service_client: StateServiceClient<InterceptedChannel>,
///         request: ListOwnedObjectsRequest,
///         item: Coin,
///         rpc_method: list_owned_objects,
///         items_field: objects,
///         map_item: object_to_coin, // fn(&Object) -> GrpcResult<Coin>
///     }
/// }
/// ```
macro_rules! define_list_query {
    // Pass-through variant: `$item_type` is the response element type.
    (
        $(#[$meta:meta])*
        pub struct $query_name:ident $(<$generic:ident: $bound:path>)? {
            service_client: $service_client_type:ty,
            request: $request_type:ty,
            item: $item_type:ty,
            rpc_method: $rpc_method:ident,
            items_field: $items_field:ident,
        }
    ) => {
        $crate::api::define_list_query! {
            @impl
            $(#[$meta])*
            pub struct $query_name $(<$generic: $bound>)? {
                service_client: $service_client_type,
                request: $request_type,
                item: $item_type,
                rpc_method: $rpc_method,
                items_field: $items_field,
                map_item: |item| $crate::api::GrpcResult::Ok(item),
            }
        }
    };

    // Conversion variant: each response element is mapped through `$map_item`, a fallible
    // `fn(&ProtoItem) -> GrpcResult<$item_type>`.
    (
        $(#[$meta:meta])*
        pub struct $query_name:ident $(<$generic:ident: $bound:path>)? {
            service_client: $service_client_type:ty,
            request: $request_type:ty,
            item: $item_type:ty,
            rpc_method: $rpc_method:ident,
            items_field: $items_field:ident,
            map_item: $map_item:expr,
        }
    ) => {
        $crate::api::define_list_query! {
            @impl
            $(#[$meta])*
            pub struct $query_name $(<$generic: $bound>)? {
                service_client: $service_client_type,
                request: $request_type,
                item: $item_type,
                rpc_method: $rpc_method,
                items_field: $items_field,
                map_item: |item| $map_item(&item),
            }
        }
    };

    (
        @impl
        $(#[$meta:meta])*
        pub struct $query_name:ident $(<$generic:ident: $bound:path>)? {
            service_client: $service_client_type:ty,
            request: $request_type:ty,
            item: $item_type:ty,
            rpc_method: $rpc_method:ident,
            items_field: $items_field:ident,
            map_item: $map_item:expr,
        }
    ) => {
        $crate::api::define_query! {
            $(#[$meta])*
            pub struct $query_name $(<$generic: $bound>)? {
                service_client: $service_client_type,
                base_request: $request_type,
                max_message_size: Option<usize>,
                page_size: Option<u32>,
                page_token: Option<::prost::bytes::Bytes>,
                _marker: ::std::marker::PhantomData<fn() -> ($($generic,)?)>,
            }
            output: $crate::api::GrpcResult<
                $crate::api::MetadataEnvelope<$crate::api::Page<$item_type>>,
            >;
        }

        impl $(<$generic: $bound>)? $query_name $(<$generic>)? {
            pub(crate) fn new(
                service_client: $service_client_type,
                base_request: $request_type,
                max_message_size: Option<usize>,
            ) -> Self {
                Self {
                    service_client,
                    base_request,
                    max_message_size,
                    page_size: None,
                    page_token: None,
                    _marker: ::std::marker::PhantomData,
                }
            }

            /// Set the maximum number of items per page. Must be greater than 0; leave it unset to
            /// get the node's default page size.
            pub fn page_size(mut self, page_size: u32) -> Self {
                self.page_size = Some(page_size);
                self
            }

            /// Set the continuation token from a previous page.
            pub fn page_token(
                mut self,
                page_token: ::prost::bytes::Bytes,
            ) -> Self {
                self.page_token = Some(page_token);
                self
            }

            /// Auto-paginate through all pages, collecting up to `limit` items.
            ///
            /// If `limit` is `None`, collects all items across all pages. A limit of 0 is sent to
            /// the node as a page size of 0, which the node rejects.
            ///
            /// Fails with [`ProtocolError::RepeatedPageToken`](crate::ProtocolError::RepeatedPageToken)
            /// if the limit is not reached and the server answers a request with the page token it
            /// was sent, which would otherwise make this loop forever.
            pub async fn collect(
                self,
                limit: impl Into<Option<u32>>,
            ) -> $crate::api::GrpcResult<$crate::api::MetadataEnvelope<Vec<$item_type>>> {
                let limit = limit.into();
                let mut all_items: Vec<$item_type> = Vec::new();
                let mut next_page_token = self.page_token;
                let mut result_metadata = None;
                let mut service_client = self.service_client;

                loop {
                    let mut request = self.base_request.clone();

                    if let Some(ps) =
                        $crate::api::collect_page_size(self.page_size, limit, all_items.len())
                    {
                        request = request.with_page_size(ps);
                    }
                    let sent_page_token = next_page_token.take();
                    if let Some(token) = &sent_page_token {
                        request = request.with_page_token(token.clone());
                    }
                    if let Some(max_size) = self.max_message_size {
                        request = request.with_max_message_size_bytes(
                            $crate::api::saturating_usize_to_u32(max_size),
                        );
                    }

                    // Items past the limit must not be able to fail `collect`: a server may ignore
                    // the page size.
                    let missing = limit.map_or(usize::MAX, |l| {
                        (l as usize).saturating_sub(all_items.len())
                    });
                    let (items, page_token, metadata) = $crate::api::in_rpc_span(async {
                        let response = service_client.$rpc_method(request).await?;
                        let (body, metadata) =
                            $crate::api::MetadataEnvelope::from(response).into_parts();
                        let map_item = $map_item;
                        let items = body
                            .$items_field
                            .into_iter()
                            .take(missing)
                            .map(map_item)
                            .collect::<$crate::api::GrpcResult<Vec<$item_type>>>()?;
                        Ok((items, body.next_page_token, metadata))
                    })
                    .await?;
                    if result_metadata.is_none() {
                        result_metadata = Some(metadata);
                    }
                    all_items.extend(items);

                    if limit.is_some_and(|l| all_items.len() >= l as usize) {
                        break;
                    }

                    match page_token {
                        Some(token) if sent_page_token.as_ref() == Some(&token) => {
                            return Err($crate::api::GrpcError::Protocol(
                                $crate::api::ProtocolError::RepeatedPageToken,
                            ));
                        }
                        Some(token) => next_page_token = Some(token),
                        None => break,
                    }
                }
                Ok($crate::api::MetadataEnvelope::new(
                    all_items,
                    result_metadata.unwrap_or_default(),
                ))
            }

            fn into_request(self) -> ($service_client_type, $request_type) {
                let mut request = self.base_request;

                if let Some(ps) = self.page_size {
                    request = request.with_page_size(ps);
                }
                if let Some(token) = self.page_token {
                    request = request.with_page_token(token);
                }
                if let Some(max_size) = self.max_message_size {
                    request = request.with_max_message_size_bytes(
                        $crate::api::saturating_usize_to_u32(max_size),
                    );
                }

                (self.service_client, request)
            }

            async fn send(
                self,
            ) -> $crate::api::GrpcResult<
                $crate::api::MetadataEnvelope<$crate::api::Page<$item_type>>,
            > {
                let (mut service_client, request) = self.into_request();
                let response = service_client.$rpc_method(request).await?;
                let (body, metadata) =
                    $crate::api::MetadataEnvelope::from(response).into_parts();

                let map_item = $map_item;
                let items = body
                    .$items_field
                    .into_iter()
                    .map(map_item)
                    .collect::<$crate::api::GrpcResult<Vec<$item_type>>>()?;

                Ok($crate::api::MetadataEnvelope::new(
                    $crate::api::Page {
                        items,
                        next_page_token: body.next_page_token,
                    },
                    metadata,
                ))
            }
        }
    };
}

pub(crate) use define_list_query;

/// Convert an `ObjectId` to the gRPC proto `ObjectId` type.
pub fn proto_object_id(id: ObjectId) -> ProtoObjectId {
    ProtoObjectId::default().with_object_id(Vec::from(id))
}

/// Build a proto Transaction from serializable transaction data and digest.
pub fn build_proto_transaction<T: Serialize>(
    data: &T,
    digest: TransactionDigest,
) -> GrpcResult<ProtoTransaction> {
    let bcs = BcsData::serialize(data)
        .map_err(|e| GrpcError::from(TryFromProtoError::invalid("transaction", e)))?;

    let proto_transaction = ProtoTransaction::default()
        .with_digest(digest)
        .with_bcs(bcs);

    Ok(proto_transaction)
}

#[cfg(test)]
mod tests {
    use iota_grpc_types::{
        google::rpc::Status,
        v1::{
            command::CommandOutputs, object::Object, transaction_execution_service::ExecutionError,
            types::ObjectReference as ProtoObjectReference, versioned::VersionedObject,
        },
    };
    use iota_types::{
        Address, MoveStruct, ObjectData, ObjectId, Owner, StructTag, TransactionDigest, Version,
    };

    use super::{
        BcsData, ExecutedTransaction, GrpcError, GrpcResult, ObjectResult, ProtoTransaction,
        ProtocolError, ViewFunctionCallOutputs, ViewFunctionCallResult, check_object_identity,
        check_transaction_identity, collect_page_size, into_item_results, proto_object_id,
    };

    #[test]
    fn a_per_item_error_keeps_the_surrounding_items() {
        let batch = vec![
            ObjectResult::default().with_object(Object::default()),
            ObjectResult::default()
                .with_error(Status::new(tonic::Code::NotFound, "Object 0x2 not found")),
            ObjectResult::default().with_object(Object::default()),
        ];

        let items = into_item_results(batch);

        assert_eq!(items.len(), 3);
        assert!(items[0].is_ok());
        assert!(matches!(items[1], Err(GrpcError::Server(_))));
        assert!(items[2].is_ok());
    }

    #[test]
    fn an_all_error_batch_still_yields_one_item_per_request() {
        let batch = vec![
            ObjectResult::default().with_error(Status::default()),
            ObjectResult::default().with_error(Status::default()),
        ];

        assert_eq!(into_item_results(batch).len(), 2);
    }

    /// Each view function call runs in its own transaction, so a call the node refuses fails only
    /// its own slot.
    #[test]
    fn a_rejected_view_function_call_keeps_the_surrounding_calls() {
        let batch = vec![
            ViewFunctionCallResult::default().with_call_outputs(
                ViewFunctionCallOutputs::default().with_return_values(CommandOutputs::default()),
            ),
            ViewFunctionCallResult::default().with_error(Status::new(
                tonic::Code::InvalidArgument,
                "no function 'nope' in module 0x2::hash",
            )),
        ];

        let items = into_item_results(batch);

        assert_eq!(items.len(), 2);
        assert!(items[0].is_ok());
        assert!(matches!(items[1], Err(GrpcError::Server(_))));
    }

    /// A call that ran and aborted is not a failed *request*: it occupies the `Ok` slot, and the
    /// abort is read off the outputs. Only a call the node refused to run yields `Err`.
    #[test]
    fn an_aborted_view_function_call_reports_through_its_outputs() {
        let batch = vec![
            ViewFunctionCallResult::default().with_call_outputs(
                ViewFunctionCallOutputs::default().with_return_values(CommandOutputs::default()),
            ),
            ViewFunctionCallResult::default().with_call_outputs(
                ViewFunctionCallOutputs::default()
                    .with_execution_error(ExecutionError::default().with_source("MoveAbort(1)")),
            ),
        ];

        let items = into_item_results(batch);

        let returned = items[0].as_ref().expect("the call returned");
        assert!(returned.return_values().is_some());
        assert!(returned.execution_error().is_none());

        let aborted = items[1].as_ref().expect("the call ran, then aborted");
        assert!(aborted.return_values().is_none());
        assert_eq!(
            aborted.execution_error().and_then(|e| e.source.as_deref()),
            Some("MoveAbort(1)")
        );
    }

    #[test]
    fn a_view_function_call_result_without_a_variant_is_a_protocol_error() {
        let items = into_item_results(vec![ViewFunctionCallResult::default()]);

        assert!(matches!(items[0], Err(GrpcError::ProtoConversion(_))));
    }

    fn object_id(byte: u8) -> ObjectId {
        ObjectId::new([byte; ObjectId::LENGTH])
    }

    fn transaction_digest(byte: u8) -> TransactionDigest {
        TransactionDigest::new([byte; TransactionDigest::LENGTH])
    }

    /// A proto object carrying just its reference, as the default read mask requests.
    fn answered(id: ObjectId) -> GrpcResult<Object> {
        let mut object = Object::default();
        object.reference =
            Some(ProtoObjectReference::default().with_object_id(proto_object_id(id)));
        Ok(object)
    }

    /// A proto object carrying only BCS, as a `bcs`-only read mask requests.
    fn answered_with_bcs_only(id: ObjectId) -> Object {
        let mut contents = Vec::from(id);
        contents.extend_from_slice(&0u64.to_le_bytes());
        let move_struct = MoveStruct::new(
            StructTag::new_gas_coin().into(),
            Version::from_u64(1),
            contents,
        )
        .expect("contents contain a full object id");
        let object = iota_types::Object::new(
            ObjectData::Struct(move_struct),
            Owner::Address(Address::ZERO),
            TransactionDigest::ZERO,
            0,
        );

        let mut answered = Object::default();
        answered.bcs =
            Some(BcsData::serialize(&VersionedObject::V1(object)).expect("object serializes"));
        answered
    }

    /// A proto transaction carrying just its digest, as the default read mask requests.
    fn answered_transaction(digest: TransactionDigest) -> ExecutedTransaction {
        ExecutedTransaction::default()
            .with_transaction(ProtoTransaction::default().with_digest(digest))
    }

    #[test]
    fn objects_answered_in_request_order_are_accepted() {
        let requested = [(object_id(1), None), (object_id(2), None)];
        let results = vec![answered(object_id(1)), answered(object_id(2))];

        assert!(check_object_identity(&results, &requested).is_ok());
    }

    #[test]
    fn a_substituted_object_is_rejected_with_both_ids() {
        let requested = [(object_id(1), None), (object_id(2), None)];
        let results = vec![answered(object_id(1)), answered(object_id(9))];

        let err = check_object_identity(&results, &requested).unwrap_err();
        let GrpcError::Protocol(ProtocolError::UnexpectedObject {
            position,
            expected,
            actual,
        }) = err
        else {
            panic!("expected an UnexpectedObject error, got {err}");
        };
        assert_eq!(position, 1);
        assert_eq!(expected, object_id(2));
        assert_eq!(actual, object_id(9));
    }

    #[test]
    fn a_position_the_server_errored_on_has_no_id_to_check() {
        let requested = [(object_id(1), None), (object_id(2), None)];
        let results = vec![
            answered(object_id(1)),
            Err(GrpcError::Server(Status::new(tonic::Code::NotFound, ""))),
        ];

        assert!(check_object_identity(&results, &requested).is_ok());
    }

    #[test]
    fn an_object_answered_with_bcs_only_is_checked_against_the_id_in_its_bcs() {
        let requested = [(object_id(1), None)];
        let results = vec![Ok(answered_with_bcs_only(object_id(9)))];

        let err = check_object_identity(&results, &requested).unwrap_err();
        let GrpcError::Protocol(ProtocolError::UnexpectedObject {
            expected, actual, ..
        }) = err
        else {
            panic!("expected an UnexpectedObject error, got {err}");
        };
        assert_eq!(expected, object_id(1));
        assert_eq!(actual, object_id(9));
    }

    #[test]
    fn an_object_carrying_neither_a_reference_nor_bcs_has_nothing_to_check() {
        let requested = [(object_id(1), None)];
        let results = vec![Ok(Object::default())];

        assert!(check_object_identity(&results, &requested).is_ok());
    }

    #[test]
    fn a_substituted_transaction_is_rejected_with_both_digests() {
        let requested = [transaction_digest(1), transaction_digest(2)];
        let results = vec![
            Ok(answered_transaction(transaction_digest(1))),
            Ok(answered_transaction(transaction_digest(9))),
        ];

        let err = check_transaction_identity(&results, &requested).unwrap_err();
        let GrpcError::Protocol(ProtocolError::UnexpectedTransaction {
            position,
            expected,
            actual,
        }) = err
        else {
            panic!("expected an UnexpectedTransaction error, got {err}");
        };
        assert_eq!(position, 1);
        assert_eq!(expected, transaction_digest(2));
        assert_eq!(actual, transaction_digest(9));
    }

    #[test]
    fn not_found_is_recognized_at_the_call_and_item_level() {
        let item_level = GrpcError::Server(Status::new(tonic::Code::NotFound, ""));
        let call_level = GrpcError::from(tonic::Status::not_found("gone"));
        let other = GrpcError::Server(Status::new(tonic::Code::Internal, ""));

        assert!(item_level.is_not_found());
        assert!(call_level.is_not_found());
        assert!(!other.is_not_found());
        assert!(!GrpcError::EmptyRequest.is_not_found());
    }

    #[test]
    fn collect_page_size_caps_the_page_size_to_the_missing_items() {
        assert_eq!(collect_page_size(Some(50), Some(120), 100), Some(20));
        assert_eq!(collect_page_size(Some(10), Some(120), 100), Some(10));
        assert_eq!(collect_page_size(None, Some(120), 100), Some(20));
        assert_eq!(collect_page_size(Some(10), None, 100), Some(10));
        assert_eq!(collect_page_size(None, None, 100), None);
    }

    #[test]
    fn collect_page_size_passes_a_zero_page_size_or_limit_to_the_node() {
        assert_eq!(collect_page_size(Some(0), Some(5), 0), Some(0));
        assert_eq!(collect_page_size(Some(0), None, 0), Some(0));
        assert_eq!(collect_page_size(None, Some(0), 0), Some(0));
        assert_eq!(collect_page_size(Some(10), Some(0), 0), Some(0));
    }
}
