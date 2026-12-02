// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! `collect(limit)` against a local package service that ignores the page size: every call returns
//! a full page and a next page token.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use iota_grpc_types::v1::move_package_service::{
    ListPackageVersionsRequest, ListPackageVersionsResponse, PackageVersion,
    move_package_service_server::{MovePackageService, MovePackageServiceServer},
};
use iota_sdk_grpc_client::GrpcClient;
use iota_types::ObjectId;
use tonic::{
    Request, Response, Status,
    codegen::async_trait,
    transport::{Server, server::TcpIncoming},
};

const PAGE_LEN: u64 = 5;

#[derive(Clone, Default)]
struct FullPages {
    requests: Arc<AtomicUsize>,
}

#[async_trait]
impl MovePackageService for FullPages {
    async fn list_package_versions(
        &self,
        _request: Request<ListPackageVersionsRequest>,
    ) -> Result<Response<ListPackageVersionsResponse>, Status> {
        let page = self.requests.fetch_add(1, Ordering::SeqCst) as u64;
        let mut response = ListPackageVersionsResponse::default();
        response.versions = (0..PAGE_LEN)
            .map(|i| {
                let mut version = PackageVersion::default();
                version.version = Some(page * PAGE_LEN + i);
                version
            })
            .collect();
        response.next_page_token = Some(page.to_be_bytes().to_vec().into());
        Ok(Response::new(response))
    }
}

/// Starts the service and returns a client for it.
fn client_for(service: FullPages) -> GrpcClient {
    let incoming = TcpIncoming::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = incoming.local_addr().unwrap();
    tokio::spawn(
        Server::builder()
            .add_service(MovePackageServiceServer::new(service))
            .serve_with_incoming(incoming),
    );
    GrpcClient::new(format!("http://{address}")).unwrap()
}

#[tokio::test]
async fn collect_stops_at_the_limit_when_pages_are_larger() {
    let service = FullPages::default();
    let client = client_for(service.clone());

    let versions = client
        .package_versions(ObjectId::ZERO)
        .collect(7)
        .await
        .unwrap()
        .into_inner();

    let numbers: Vec<_> = versions.iter().map(|v| v.version.unwrap()).collect();
    assert_eq!(numbers, (0..7).collect::<Vec<_>>());
    assert_eq!(service.requests.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn collect_with_a_zero_limit_sends_no_request() {
    let service = FullPages::default();
    let client = client_for(service.clone());

    let versions = client
        .package_versions(ObjectId::ZERO)
        .collect(0)
        .await
        .unwrap()
        .into_inner();

    assert!(versions.is_empty());
    assert_eq!(service.requests.load(Ordering::SeqCst), 0);
}
