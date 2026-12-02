// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Limits on list calls against local services that ignore the page size: every call returns a
//! full page and a next page token, and records the page size it was asked for.

use std::sync::{Arc, Mutex};

use iota_grpc_types::v1::{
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
};
use iota_sdk_grpc_client::GrpcClient;
use iota_transaction_builder::TransactionBuilderLedgerClient;
use iota_types::{Address, ObjectId};
use tonic::{
    Request, Response, Status,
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

#[derive(Clone, Default)]
struct FullPackagePages(PageSizes);

#[async_trait]
impl MovePackageService for FullPackagePages {
    async fn list_package_versions(
        &self,
        request: Request<ListPackageVersionsRequest>,
    ) -> Result<Response<ListPackageVersionsResponse>, Status> {
        let page = self.0.record(request.into_inner().page_size);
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

/// Sends owned objects that are empty, so converting any of them fails.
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
        response.objects = vec![Object::default(); PAGE_LEN as usize];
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

/// Collects up to `limit` package versions, with `page_size` if set, and returns their numbers and
/// the page sizes the service was asked for.
async fn collect_versions(page_size: Option<u32>, limit: u32) -> (Vec<u64>, Vec<Option<u32>>) {
    let service = FullPackagePages::default();
    let page_sizes = service.0.clone();
    let client = client_for(MovePackageServiceServer::new(service));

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
async fn collect_replaces_a_zero_page_size() {
    let (numbers, page_sizes) = collect_versions(Some(0), 7).await;

    assert_eq!(numbers, (0..7).collect::<Vec<_>>());
    assert_eq!(page_sizes, [Some(7), Some(2)]);
}

#[tokio::test]
async fn collect_with_a_zero_limit_asks_for_one_item_and_returns_none() {
    let (numbers, page_sizes) = collect_versions(None, 0).await;

    assert!(numbers.is_empty());
    assert_eq!(page_sizes, [Some(1)]);
}

#[tokio::test]
async fn collect_does_not_convert_items_past_the_limit() {
    let service = FullObjectPages::default();
    let page_sizes = service.0.clone();
    let client = client_for(StateServiceServer::new(service));

    let coins = client
        .coins(Address::ZERO)
        .collect(0)
        .await
        .unwrap()
        .into_inner();

    assert!(coins.is_empty());
    assert_eq!(page_sizes.get(), [Some(1)]);
}

#[tokio::test]
async fn ledger_objects_with_a_zero_limit_returns_none_and_keeps_the_cursor() {
    let service = FullObjectPages::default();
    let page_sizes = service.0.clone();
    let client = client_for(StateServiceServer::new(service));
    let cursor = vec![1, 2, 3];

    let page = TransactionBuilderLedgerClient::objects(
        &client,
        None,
        Address::ZERO,
        Some(cursor.clone()),
        Some(0),
    )
    .await
    .unwrap();

    assert!(page.data.is_empty());
    assert_eq!(page.next_cursor, Some(cursor));
    assert_eq!(page_sizes.get(), [Some(1)]);
}
