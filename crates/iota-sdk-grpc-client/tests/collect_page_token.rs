// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! `collect` against a local service that answers every page request with the page token it was
//! sent, or with a first token if it was sent none, and with one item or none per page.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use iota_grpc_types::v1::move_package_service::{
    ListPackageVersionsRequest, ListPackageVersionsResponse, PackageVersion,
    move_package_service_server::{MovePackageService, MovePackageServiceServer},
};
use iota_sdk_grpc_client::{GrpcClient, GrpcError, ProtocolError};
use iota_types::ObjectId;
use tonic::{
    Request, Response, Status,
    codegen::async_trait,
    transport::{Server, server::TcpIncoming},
};

const FIRST_TOKEN: &[u8] = b"first";

#[derive(Clone, Default)]
struct RepeatingTokenPages {
    requests: Arc<AtomicUsize>,
    empty_pages: bool,
}

#[async_trait]
impl MovePackageService for RepeatingTokenPages {
    async fn list_package_versions(
        &self,
        request: Request<ListPackageVersionsRequest>,
    ) -> Result<Response<ListPackageVersionsResponse>, Status> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        let mut response = ListPackageVersionsResponse::default();
        if !self.empty_pages {
            let mut version = PackageVersion::default();
            version.version = Some(1);
            response.versions = vec![version];
        }
        response.next_page_token = Some(
            request
                .into_inner()
                .page_token
                .unwrap_or_else(|| FIRST_TOKEN.into()),
        );
        Ok(Response::new(response))
    }
}

/// Starts a [`RepeatingTokenPages`] service and returns a client for it and its request count.
fn repeating_service(empty_pages: bool) -> (GrpcClient, Arc<AtomicUsize>) {
    let service = RepeatingTokenPages {
        empty_pages,
        ..Default::default()
    };
    let requests = service.requests.clone();
    let incoming = TcpIncoming::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = incoming.local_addr().unwrap();
    tokio::spawn(
        Server::builder()
            .add_service(MovePackageServiceServer::new(service))
            .serve_with_incoming(incoming),
    );
    (
        GrpcClient::new(format!("http://{address}")).unwrap(),
        requests,
    )
}

fn assert_repeated_page_token(error: GrpcError) {
    assert!(
        matches!(error, GrpcError::Protocol(ProtocolError::RepeatedPageToken)),
        "unexpected error: {error:?}"
    );
}

#[tokio::test]
async fn collect_fails_when_the_server_repeats_the_page_token() {
    let (client, requests) = repeating_service(false);

    let error = client
        .package_versions(ObjectId::ZERO)
        .collect(None)
        .await
        .unwrap_err();

    assert_repeated_page_token(error);
    assert_eq!(requests.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn collect_fails_when_the_server_repeats_the_starting_page_token() {
    let (client, requests) = repeating_service(false);

    let error = client
        .package_versions(ObjectId::ZERO)
        .page_token(prost::bytes::Bytes::from_static(FIRST_TOKEN))
        .collect(None)
        .await
        .unwrap_err();

    assert_repeated_page_token(error);
    assert_eq!(requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_single_page_returns_a_repeated_page_token() {
    let (client, _requests) = repeating_service(false);

    let page = client
        .package_versions(ObjectId::ZERO)
        .page_token(prost::bytes::Bytes::from_static(FIRST_TOKEN))
        .await
        .unwrap()
        .into_inner();

    assert_eq!(page.next_page_token.as_deref(), Some(FIRST_TOKEN));
}

#[tokio::test]
async fn collect_returns_the_limit_when_the_page_that_fills_it_repeats_the_page_token() {
    let (client, requests) = repeating_service(false);

    let versions = client
        .package_versions(ObjectId::ZERO)
        .collect(2)
        .await
        .unwrap()
        .into_inner();

    assert_eq!(versions.len(), 2);
    assert_eq!(requests.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn collect_with_a_limit_fails_when_the_server_repeats_the_page_token_on_empty_pages() {
    let (client, requests) = repeating_service(true);

    let error = client
        .package_versions(ObjectId::ZERO)
        .collect(1)
        .await
        .unwrap_err();

    assert_repeated_page_token(error);
    assert_eq!(requests.load(Ordering::SeqCst), 2);
}
