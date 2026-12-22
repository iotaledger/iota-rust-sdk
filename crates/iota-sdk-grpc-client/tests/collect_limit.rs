// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Page sizes and limits on list calls against local services that send more items than the page
//! size asks for: every call returns a full page and a next page token, and records the page size
//! it was asked for.

use std::sync::{Arc, Mutex};

use iota_grpc_types::v1::{
    bcs::BcsData,
    move_package_service::{
        ListPackageVersionsRequest, ListPackageVersionsResponse, PackageVersion,
        move_package_service_server::{MovePackageService, MovePackageServiceServer},
    },
    object::Object,
    state_service::{
        GetCoinInfoRequest, GetCoinInfoResponse, ListDynamicFieldsRequest,
        ListDynamicFieldsResponse, ListOwnedObjectsRequest, ListOwnedObjectsResponse,
        state_service_server::{StateService, StateServiceServer},
    },
    versioned::VersionedObject,
};
use iota_sdk_grpc_client::{GrpcClient, GrpcError};
use iota_types::{
    Address, MoveStruct, ObjectData, ObjectId, Owner, StructTag, TransactionDigest, Version,
};
use tonic::{
    Code, Request, Response, Status,
    codegen::async_trait,
    server::NamedService,
    transport::{Server, server::TcpIncoming},
};

const PAGE_LEN: u64 = 5;

/// The page sizes a service was asked for, one per request.
#[derive(Clone, Default)]
struct PageSizes(Arc<Mutex<Vec<Option<u32>>>>);

impl PageSizes {
    /// Records `page_size` and returns the number of the page to send.
    fn record(&self, page_size: Option<u32>) -> u64 {
        let mut page_sizes = self.0.lock().unwrap();
        page_sizes.push(page_size);
        page_sizes.len() as u64 - 1
    }

    fn get(&self) -> Vec<Option<u32>> {
        self.0.lock().unwrap().clone()
    }
}

fn next_page_token(page: u64) -> Option<prost::bytes::Bytes> {
    Some(page.to_be_bytes().to_vec().into())
}

/// Rejects a page size of 0, as the node does.
#[derive(Clone, Default)]
struct FullPackagePages(PageSizes);

#[async_trait]
impl MovePackageService for FullPackagePages {
    async fn list_package_versions(
        &self,
        request: Request<ListPackageVersionsRequest>,
    ) -> Result<Response<ListPackageVersionsResponse>, Status> {
        let page_size = request.into_inner().page_size;
        let page = self.0.record(page_size);
        if page_size == Some(0) {
            return Err(Status::invalid_argument("page_size must be greater than 0"));
        }
        let mut response = ListPackageVersionsResponse::default();
        response.versions = (0..PAGE_LEN)
            .map(|i| {
                let mut version = PackageVersion::default();
                version.version = Some(page * PAGE_LEN + i);
                version
            })
            .collect();
        response.next_page_token = next_page_token(page);
        Ok(Response::new(response))
    }
}

/// The number of gas coins at the start of each page of [`FullObjectPages`].
const COINS_PER_PAGE: usize = 3;

/// Sends pages of [`COINS_PER_PAGE`] gas coins followed by empty objects, which fail to convert.
/// Accepts a page size of 0, as nodes released before it was rejected do.
#[derive(Clone, Default)]
struct FullObjectPages(PageSizes);

#[async_trait]
impl StateService for FullObjectPages {
    async fn list_dynamic_fields(
        &self,
        _request: Request<ListDynamicFieldsRequest>,
    ) -> Result<Response<ListDynamicFieldsResponse>, Status> {
        Err(Status::unimplemented("fake"))
    }

    async fn list_owned_objects(
        &self,
        request: Request<ListOwnedObjectsRequest>,
    ) -> Result<Response<ListOwnedObjectsResponse>, Status> {
        let page = self.0.record(request.into_inner().page_size);
        let mut response = ListOwnedObjectsResponse::default();
        response.objects = (0..PAGE_LEN as usize)
            .map(|i| {
                if i < COINS_PER_PAGE {
                    gas_coin(page as u8 * PAGE_LEN as u8 + i as u8)
                } else {
                    Object::default()
                }
            })
            .collect();
        response.next_page_token = next_page_token(page);
        Ok(Response::new(response))
    }

    async fn get_coin_info(
        &self,
        _request: Request<GetCoinInfoRequest>,
    ) -> Result<Response<GetCoinInfoResponse>, Status> {
        Err(Status::unimplemented("fake"))
    }
}

/// A gas coin object whose ID ends in `id`, carrying only its BCS.
fn gas_coin(id: u8) -> Object {
    let mut id_bytes = [0; ObjectId::LENGTH];
    id_bytes[ObjectId::LENGTH - 1] = id;
    let mut contents = id_bytes.to_vec();
    contents.extend_from_slice(&0u64.to_le_bytes());
    let move_struct = MoveStruct::new(
        StructTag::new_gas_coin().into(),
        Version::from_u64(1),
        contents,
    )
    .unwrap();
    let object = iota_types::Object::new(
        ObjectData::Struct(move_struct),
        Owner::Address(Address::ZERO),
        TransactionDigest::ZERO,
        0,
    );
    let mut proto = Object::default();
    proto.bcs = Some(BcsData::serialize(&VersionedObject::V1(object)).unwrap());
    proto
}

/// Starts `service` and returns a client for it.
fn client_for<S>(service: S) -> GrpcClient
where
    S: tower_service::Service<
            http::Request<tonic::body::Body>,
            Response = http::Response<tonic::body::Body>,
            Error = std::convert::Infallible,
        > + NamedService
        + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
{
    let incoming = TcpIncoming::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = incoming.local_addr().unwrap();
    tokio::spawn(
        Server::builder()
            .add_service(service)
            .serve_with_incoming(incoming),
    );
    GrpcClient::new(format!("http://{address}")).unwrap()
}

/// Starts a [`FullPackagePages`] service and returns a client for it and its page sizes.
fn package_service() -> (GrpcClient, PageSizes) {
    let service = FullPackagePages::default();
    let page_sizes = service.0.clone();
    (
        client_for(MovePackageServiceServer::new(service)),
        page_sizes,
    )
}

/// Starts a [`FullObjectPages`] service and returns a client for it and its page sizes.
fn object_service() -> (GrpcClient, PageSizes) {
    let service = FullObjectPages::default();
    let page_sizes = service.0.clone();
    (client_for(StateServiceServer::new(service)), page_sizes)
}

fn assert_invalid_argument(error: GrpcError) {
    assert!(
        matches!(&error, GrpcError::Grpc(status) if status.code() == Code::InvalidArgument),
        "unexpected error: {error:?}"
    );
}

/// Collects up to `limit` package versions, with `page_size` if set, and returns their numbers and
/// the page sizes the service was asked for.
async fn collect_versions(page_size: Option<u32>, limit: u32) -> (Vec<u64>, Vec<Option<u32>>) {
    let (client, page_sizes) = package_service();

    let mut query = client.package_versions(ObjectId::ZERO);
    if let Some(page_size) = page_size {
        query = query.page_size(page_size);
    }
    let versions = query.collect(limit).await.unwrap().into_inner();

    let numbers = versions.iter().map(|v| v.version.unwrap()).collect();
    (numbers, page_sizes.get())
}

#[tokio::test]
async fn collect_asks_only_for_the_missing_items() {
    let (numbers, page_sizes) = collect_versions(None, 7).await;

    assert_eq!(numbers, (0..7).collect::<Vec<_>>());
    assert_eq!(page_sizes, [Some(7), Some(2)]);
}

#[tokio::test]
async fn collect_caps_the_page_size_to_the_missing_items() {
    let (numbers, page_sizes) = collect_versions(Some(3), 7).await;

    assert_eq!(numbers, (0..7).collect::<Vec<_>>());
    assert_eq!(page_sizes, [Some(3), Some(2)]);
}

#[tokio::test]
async fn collect_does_not_convert_items_past_the_limit() {
    let (client, page_sizes) = object_service();

    let coins = client
        .coins(Address::ZERO)
        .collect(COINS_PER_PAGE as u32)
        .await
        .unwrap()
        .into_inner();

    assert_eq!(coins.len(), COINS_PER_PAGE);
    assert_eq!(page_sizes.get(), [Some(COINS_PER_PAGE as u32)]);
}

#[tokio::test]
async fn collect_sends_a_zero_limit_to_the_node() {
    let (client, page_sizes) = package_service();

    let error = client
        .package_versions(ObjectId::ZERO)
        .collect(0)
        .await
        .unwrap_err();

    assert_invalid_argument(error);
    assert_eq!(page_sizes.get(), [Some(0)]);
}

#[tokio::test]
async fn collect_sends_a_zero_page_size_to_the_node() {
    let (client, page_sizes) = package_service();

    let error = client
        .package_versions(ObjectId::ZERO)
        .page_size(0)
        .collect(7)
        .await
        .unwrap_err();

    assert_invalid_argument(error);
    assert_eq!(page_sizes.get(), [Some(0)]);
}

#[tokio::test]
async fn a_single_page_sends_a_zero_page_size_to_the_node() {
    let (client, page_sizes) = package_service();

    let error = client
        .package_versions(ObjectId::ZERO)
        .page_size(0)
        .await
        .unwrap_err();

    assert_invalid_argument(error);
    assert_eq!(page_sizes.get(), [Some(0)]);
}

#[tokio::test]
async fn collect_with_a_zero_limit_returns_nothing_from_a_node_that_accepts_it() {
    let (client, page_sizes) = object_service();

    let coins = client
        .coins(Address::ZERO)
        .collect(0)
        .await
        .unwrap()
        .into_inner();

    assert!(coins.is_empty());
    assert_eq!(page_sizes.get(), [Some(0)]);
}
