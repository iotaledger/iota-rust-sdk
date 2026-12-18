// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Core client implementation for the GraphQL API.

use std::sync::{Arc, OnceLock};

use cynic::{GraphQlResponse, Operation, QueryBuilder, serde};
use reqwest::Url;
use tracing::Instrument;

use crate::{
    error::{ErrorExtensions, GraphQLError, GraphQLResult, truncated},
    pagination::{Direction, PaginationFilter, PaginationFilterResponse},
    query_types::{ServiceConfig, ServiceConfigQueryFragment},
    version_check::check_client_version,
};

pub(crate) const DEFAULT_ITEMS_PER_PAGE: i32 = 10;
pub(crate) const MAINNET_HOST: &str = "https://graphql.mainnet.iota.cafe";
pub(crate) const TESTNET_HOST: &str = "https://graphql.testnet.iota.cafe";
pub(crate) const DEVNET_HOST: &str = "https://graphql.devnet.iota.cafe";
pub(crate) const LOCAL_HOST: &str = "http://localhost:9125/graphql";
/// Connect timeout of the HTTP clients this crate builds itself.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const DEFAULT_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const DEFAULT_MAX_RESPONSE_SIZE: usize = 64 << 20;
/// Size the request and response bodies are cut to in TRACE events.
const MAX_TRACE_BODY_BYTES: usize = 4096;
/// Value this crate sends as the `User-Agent` header.
pub static USER_AGENT: &str = concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"));

/// Helper function to convert a GraphQL response to a `Result`.
///
/// A GraphQL response may carry `errors` together with (possibly partial) `data` — for example when
/// a request exceeds the server's max page size, the failing field is set to `null` in `data` and
/// the reason is reported in `errors`. In that case the errors take precedence, so any populated
/// `errors` list is surfaced as a query error rather than being treated as a success. A response
/// with neither `data` nor `errors` is reported as an empty response error instead of panicking.
pub(crate) fn response_to_result<T>(
    response: GraphQlResponse<T, ErrorExtensions>,
) -> GraphQLResult<T> {
    match (response.data, response.errors) {
        (_, Some(errors)) if !errors.is_empty() => Err(GraphQLError::Query(errors)),
        (Some(data), _) => Ok(data),
        (None, _) => Err(GraphQLError::EmptyResponse),
    }
}

crate::api::define_query! {
    /// Query for [`GraphQLClient::max_page_size`]. Await it to send the request.
    pub struct GetMaxPageSizeQuery {
        client: GraphQLClient,
    }
    output: GraphQLResult<i32>;
}

impl GetMaxPageSizeQuery {
    async fn send(self) -> GraphQLResult<i32> {
        self.client
            .service_config()
            .await
            .map(|cfg| cfg.max_page_size)
    }
}

// Copied in `iota-sdk-transaction-builder` (`gas_station.rs`) with `mask_error_url`; change both.
pub(crate) fn mask_credentials(url: &Url) -> Url {
    let mut url = url.clone();
    // Both setters fail only on URLs that cannot carry credentials at all.
    if !url.username().is_empty() {
        let _ = url.set_username("omitted");
    }
    if url.password().is_some() {
        let _ = url.set_password(Some("omitted"));
    }
    if url.query().is_some() {
        // A bare `?SECRET` parses as a name with an empty value.
        let names: Vec<String> = url
            .query_pairs()
            .map(|(name, value)| {
                if value.is_empty() {
                    "omitted".to_owned()
                } else {
                    name.into_owned()
                }
            })
            .collect();
        url.query_pairs_mut()
            .clear()
            .extend_pairs(names.iter().map(|name| (name, "omitted")));
    }
    url
}

pub(crate) fn mask_error_url(mut error: reqwest::Error) -> reqwest::Error {
    if let Some(url) = error.url_mut() {
        *url = mask_credentials(url);
    }
    error
}

/// The GraphQL client for interacting with the IOTA blockchain. By default, it uses the `reqwest`
/// crate as the HTTP client.
///
/// `Debug` leaves out the HTTP client and prints the URLs with their username, password and query
/// values replaced by `omitted`.
#[derive(Clone)]
pub struct GraphQLClient {
    /// The URL of the GraphQL server.
    pub(crate) rpc: Url,
    /// The reqwest client.
    pub(crate) inner: reqwest::Client,
    pub(crate) service_config: Arc<OnceLock<ServiceConfig>>,
    /// The URL subscriptions connect to, when set explicitly.
    pub(crate) subscription_url: Option<Url>,
    pub(crate) max_response_size: usize,
}

// The HTTP client is left out: one passed to `new_with_reqwest_client` prints its default headers.
impl std::fmt::Debug for GraphQLClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GraphQLClient")
            .field("rpc", &mask_credentials(&self.rpc))
            .field("service_config", &self.service_config)
            .field(
                "subscription_url",
                &self.subscription_url.as_ref().map(mask_credentials),
            )
            .field("max_response_size", &self.max_response_size)
            .finish_non_exhaustive()
    }
}

/// Builds a [`GraphQLClient`] on top of the default HTTP client, so that timeouts and headers can
/// be set without losing the crate's user agent and trust anchors. Created by
/// [`GraphQLClient::builder`].
///
/// `Debug` prints only the server URL, with its username, password and query values replaced by
/// `omitted`.
pub struct GraphQLClientBuilder {
    server: String,
    http: reqwest::ClientBuilder,
}

// The HTTP client builder is left out: headers added through `configure` are not marked sensitive
// and would be printed.
impl std::fmt::Debug for GraphQLClientBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("GraphQLClientBuilder");
        match Url::parse(&self.server) {
            Ok(url) => debug.field("server", &mask_credentials(&url).as_str()),
            Err(_) => debug.field("server", &"<invalid URL>"),
        };
        debug.finish_non_exhaustive()
    }
}

impl GraphQLClientBuilder {
    /// Total timeout of each request, from connecting until the response body has been read. No
    /// timeout is set by default.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn timeout(mut self, timeout: std::time::Duration) -> Self {
        self.http = self.http.timeout(timeout);
        self
    }

    /// Timeout for establishing a connection. Defaults to 5 seconds.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn connect_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.http = self.http.connect_timeout(timeout);
        self
    }

    /// Add headers sent with every request, for example an API key. A header already set under the
    /// same name is replaced.
    pub fn default_headers(mut self, mut headers: reqwest::header::HeaderMap) -> Self {
        for value in headers.values_mut() {
            value.set_sensitive(true);
        }
        self.http = self.http.default_headers(headers);
        self
    }

    /// Adjust the underlying [`reqwest::ClientBuilder`] for anything not covered by the other
    /// setters.
    pub fn configure(
        mut self,
        f: impl FnOnce(reqwest::ClientBuilder) -> reqwest::ClientBuilder,
    ) -> Self {
        self.http = f(self.http);
        self
    }

    /// Build the client.
    pub fn build(self) -> GraphQLResult<GraphQLClient> {
        GraphQLClient::new_with_reqwest_client(&self.server, self.http.build()?)
    }
}

impl GraphQLClient {
    /// Create a new GraphQL client with the provided server address.
    ///
    /// The HTTP client is built for you, trusting the platform store plus the bundled Mozilla
    /// roots. Use [`Self::new_with_reqwest_client`] to supply your own.
    pub fn new(server: &str) -> GraphQLResult<Self> {
        Self::new_with_reqwest_client(server, crate::tls::default_http_client_builder().build()?)
    }

    /// Start building a client for `server` from this crate's default HTTP client, keeping its user
    /// agent and trust anchors while letting you set timeouts and headers.
    pub fn builder(server: &str) -> GraphQLClientBuilder {
        GraphQLClientBuilder {
            server: server.to_owned(),
            http: crate::tls::default_http_client_builder(),
        }
    }

    /// Create a new GraphQL client that issues its requests through the supplied
    /// [`reqwest::Client`].
    ///
    /// This is the way to choose your own trust anchors, TLS backend, proxies or timeouts.
    ///
    /// Note that on a build with `tls-ring` or `tls-aws-lc`, `reqwest` has no crypto provider to
    /// fall back on, so building the client panics unless one has been installed for the process.
    /// See the crate README.
    ///
    /// The client is used as given: the SDK does not set its user agent, so callers who want to be
    /// identifiable should apply [`USER_AGENT`] themselves.
    ///
    /// Subscriptions do not use the client: their WebSocket is configured from this crate's TLS
    /// features. See the crate README.
    pub fn new_with_reqwest_client(server: &str, client: reqwest::Client) -> GraphQLResult<Self> {
        Ok(Self {
            rpc: reqwest::Url::parse(server)?,
            inner: client,
            service_config: Default::default(),
            subscription_url: None,
            max_response_size: DEFAULT_MAX_RESPONSE_SIZE,
        })
    }

    /// Fail a query with [`GraphQLError::ResponseTooLarge`] once its response body is larger than
    /// `limit` bytes. Defaults to 64 MiB. Subscriptions are not affected.
    pub fn with_max_response_size(mut self, limit: usize) -> Self {
        self.max_response_size = limit;
        self
    }

    /// Connect subscriptions to `url` instead of the `subscriptions` endpoint under the RPC URL. An
    /// `http` or `https` URL is upgraded to `ws` or `wss`.
    pub fn with_subscription_url(mut self, url: &str) -> GraphQLResult<Self> {
        self.subscription_url = Some(Url::parse(url)?);
        Ok(self)
    }

    /// Create a new GraphQL client connected to the `mainnet` GraphQL server:
    /// <https://graphql.mainnet.iota.cafe>.
    pub fn new_mainnet() -> GraphQLResult<Self> {
        Self::new(MAINNET_HOST)
    }

    /// Create a new GraphQL client connected to the `testnet` GraphQL server:
    /// <https://graphql.testnet.iota.cafe>.
    pub fn new_testnet() -> GraphQLResult<Self> {
        Self::new(TESTNET_HOST)
    }

    /// Create a new GraphQL client connected to the `devnet` GraphQL server:
    /// <https://graphql.devnet.iota.cafe>.
    pub fn new_devnet() -> GraphQLResult<Self> {
        Self::new(DEVNET_HOST)
    }

    /// Create a new GraphQL client connected to a `localnet` GraphQL server:
    /// <http://localhost:9125/graphql>.
    pub fn new_localnet() -> GraphQLResult<Self> {
        Self::new(LOCAL_HOST)
    }

    /// Return the URL for the GraphQL server.
    pub(crate) fn rpc_server(&self) -> &Url {
        &self.rpc
    }

    /// Get the GraphQL service configuration, including complexity limits, read and mutation
    /// limits, supported versions, and others.
    pub async fn service_config(&self) -> GraphQLResult<&ServiceConfig> {
        // If the value is already initialized, return it
        if let Some(service_config) = self.service_config.get() {
            return Ok(service_config);
        }

        // Otherwise, fetch and initialize it
        let operation = ServiceConfigQueryFragment::build(());
        let response = self.run_query(&operation).await?;

        let service_config = self
            .service_config
            .get_or_init(move || response.service_config);

        Ok(service_config)
    }

    /// Run a query on the GraphQL server and return the response.
    /// This method returns [`cynic::GraphQlResponse`]  over the query type `T`, and it is intended
    /// to be used with custom queries.
    pub async fn run_query<T, V>(&self, operation: &Operation<T, V>) -> GraphQLResult<T>
    where
        T: serde::de::DeserializeOwned,
        V: serde::Serialize,
    {
        self.post_query(operation.operation_name.as_deref(), operation)
            .await
    }

    /// POST a JSON-serializable GraphQL request body and decode the data of the JSON response,
    /// surfacing the HTTP status and a truncated body on any non-2xx response or on a decode
    /// failure.
    ///
    /// Fails with [`GraphQLError::OutdatedClient`] first when the indexer requires a newer client.
    async fn post_query<T>(
        &self,
        operation_name: Option<&str>,
        body: &impl serde::Serialize,
    ) -> GraphQLResult<T>
    where
        T: serde::de::DeserializeOwned,
    {
        let span = tracing::debug_span!(
            "graphql_request",
            "graphql.operation.name" = operation_name,
            "url.full" = %mask_credentials(self.rpc_server()),
            "http.response.status_code" = tracing::field::Empty,
        );
        let request = async {
            tracing::trace!(
                body = %truncated(&serde_json::to_vec(body).unwrap_or_default(), MAX_TRACE_BODY_BYTES),
                "request body"
            );
            let resp = self
                .inner
                .post(self.rpc_server().clone())
                .json(body)
                .send()
                .await?;
            let status = resp.status();
            span.record("http.response.status_code", status.as_u16());
            check_client_version(resp.headers())?;
            let url = mask_credentials(resp.url());
            let bytes = read_body(resp, self.max_response_size).await?;
            tracing::trace!(
                body = %truncated(&bytes, MAX_TRACE_BODY_BYTES),
                "response body"
            );
            let target_type = std::any::type_name::<GraphQlResponse<T, ErrorExtensions>>();
            if !status.is_success() {
                return Err(GraphQLError::http(url, status, &bytes, target_type));
            }
            serde_json::from_slice::<GraphQlResponse<T, ErrorExtensions>>(&bytes)
                .map_err(|e| GraphQLError::json(url, status, &bytes, target_type, e))
                .and_then(response_to_result)
        };
        async {
            let start = crate::wait::Instant::now();
            let result = request.await;
            let elapsed_ms = start.elapsed().as_millis() as u64;
            match &result {
                Ok(_) => tracing::debug!(elapsed_ms, "ok"),
                Err(error) => {
                    tracing::debug!(elapsed_ms, %error, "failed")
                }
            }
            result
        }
        .instrument(span.clone())
        .await
    }

    /// Run a JSON query on the GraphQL server and return the response data. This method expects a
    /// JSON map holding the GraphQL query string and matching GraphQL variables. Any GraphQL error
    /// in the response is returned as an error, even if partial data is present. In general, it is
    /// recommended to use [`run_query`](`Self::run_query`) which guarantees valid GraphQL query
    /// syntax and returns a proper response type.
    pub async fn run_query_from_json(
        &self,
        json: serde_json::Map<String, serde_json::Value>,
    ) -> GraphQLResult<serde_json::Value> {
        self.post_query(
            json.get("operationName").and_then(|name| name.as_str()),
            &json,
        )
        .await
    }

    /// Handle pagination filters and return the appropriate values. If limit is omitted, it will
    /// use the max page size from the service config.
    pub async fn pagination_filter(
        &self,
        pagination_filter: PaginationFilter,
    ) -> PaginationFilterResponse {
        let limit = match pagination_filter.limit {
            Some(limit) => limit,
            None => self.max_page_size().await.unwrap_or(DEFAULT_ITEMS_PER_PAGE),
        };

        let (after, before, first, last) = match pagination_filter.direction {
            Direction::Forward => (pagination_filter.cursor, None, Some(limit), None),
            Direction::Backward => (None, pagination_filter.cursor, None, Some(limit)),
        };
        PaginationFilterResponse {
            after,
            before,
            first,
            last,
        }
    }

    /// Lazily fetch the max page size
    pub fn max_page_size(&self) -> GetMaxPageSizeQuery {
        GetMaxPageSizeQuery {
            client: self.clone(),
        }
    }
}

async fn read_body(resp: reqwest::Response, limit: usize) -> GraphQLResult<Vec<u8>> {
    let too_large = || GraphQLError::ResponseTooLarge { limit };
    let declared = resp.content_length();
    if declared.is_some_and(|len| usize::try_from(len).map_or(true, |len| len > limit)) {
        return Err(too_large());
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut resp = resp;
        let mut body = Vec::with_capacity(
            declared
                .and_then(|len| usize::try_from(len).ok())
                .unwrap_or(0),
        );
        while let Some(chunk) = resp.chunk().await? {
            if body.len() + chunk.len() > limit {
                return Err(too_large());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
    // On wasm, reqwest has no `chunk` and `bytes_stream` needs its `stream` feature; `bytes` reads
    // the whole body through `arrayBuffer()`, so an undeclared length is checked afterwards.
    #[cfg(target_arch = "wasm32")]
    {
        let body = resp.bytes().await?;
        if body.len() > limit {
            return Err(too_large());
        }
        Ok(Vec::from(body))
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::time::Duration;

    use reqwest::header::{HeaderMap, HeaderValue};
    use serde_json::json;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;
    use crate::test_utils::{scripted, service_config_body};

    #[test]
    fn test_rpc_server() {
        let client = GraphQLClient::new_localnet().unwrap();
        assert_eq!(client.rpc_server(), &LOCAL_HOST.parse().unwrap());
        let client = GraphQLClient::new_mainnet().unwrap();
        assert_eq!(client.rpc_server(), &MAINNET_HOST.parse().unwrap());
    }

    // A response carrying both partial `data` and a populated `errors` list (e.g. an oversized page
    // request) must surface the errors instead of panicking on the unreachable arm.
    #[test]
    fn test_response_to_result_data_and_errors() {
        let response: GraphQlResponse<serde_json::Value, ErrorExtensions> =
            serde_json::from_value(json!({
                "data": { "epoch": null },
                "errors": [{
                    "message": "Page size 75 exceeds the max page size of 50",
                    "path": ["events"],
                    "extensions": { "code": "BAD_USER_INPUT", "other": 1 },
                }],
            }))
            .unwrap();

        let GraphQLError::Query(errors) = response_to_result(response).unwrap_err() else {
            panic!("expected GraphQLError::Query");
        };
        assert_eq!(errors.len(), 1);
        assert_eq!(
            errors[0].message,
            "Page size 75 exceeds the max page size of 50"
        );
        assert_eq!(
            errors[0].extensions.as_ref().unwrap().code.as_deref(),
            Some("BAD_USER_INPUT")
        );
    }

    #[test]
    fn test_response_to_result_data_pruned() {
        let response: GraphQlResponse<serde_json::Value, ErrorExtensions> =
            serde_json::from_value(json!({
                "data": null,
                "errors": [{
                    "message": "Requested data has been pruned: checkpoint 0 has been pruned",
                    "path": ["checkpoint"],
                    "extensions": { "code": "DATA_PRUNED", "oldestAvailableCheckpoint": 7 },
                }],
            }))
            .unwrap();

        let GraphQLError::Query(errors) = response_to_result(response).unwrap_err() else {
            panic!("expected GraphQLError::Query");
        };
        let extensions = errors[0].extensions.as_ref().unwrap();
        assert_eq!(extensions.code.as_deref(), Some("DATA_PRUNED"));
        assert_eq!(extensions.oldest_available_checkpoint, Some(7));
    }

    #[test]
    fn test_response_to_result_data_only() {
        let response: GraphQlResponse<serde_json::Value, ErrorExtensions> =
            serde_json::from_value(json!({ "data": { "epoch": 1 } })).unwrap();

        let data = response_to_result(response).unwrap();
        assert_eq!(data, json!({ "epoch": 1 }));
    }

    #[test]
    fn test_response_to_result_errors_only() {
        let response: GraphQlResponse<serde_json::Value, ErrorExtensions> =
            serde_json::from_value(json!({
                "data": null,
                "errors": [{ "message": "boom" }],
            }))
            .unwrap();

        let GraphQLError::Query(errors) = response_to_result(response).unwrap_err() else {
            panic!("expected GraphQLError::Query");
        };
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].message, "boom");
    }

    #[tokio::test]
    async fn max_page_size_reads_the_service_config() {
        let (requests, max_page_size) =
            scripted(vec![service_config_body(50)], |client| async move {
                client.max_page_size().await
            })
            .await;
        assert_eq!(max_page_size.unwrap(), 50);
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].operation, "ServiceConfigQueryFragment");
    }

    #[tokio::test]
    async fn max_page_size_fails_without_a_service_config() {
        let (_, max_page_size) =
            scripted(
                Vec::new(),
                |client| async move { client.max_page_size().await },
            )
            .await;
        assert!(matches!(max_page_size, Err(GraphQLError::Json { .. })));
    }

    #[tokio::test]
    async fn pagination_filter_without_a_limit_uses_the_max_page_size() {
        let (_, pagination) = scripted(vec![service_config_body(50)], |client| async move {
            client.pagination_filter(PaginationFilter::default()).await
        })
        .await;
        assert_eq!(pagination.first, Some(50));
    }

    #[tokio::test]
    async fn pagination_filter_without_a_limit_or_service_config_uses_the_default_page_size() {
        let (_, pagination) = scripted(Vec::new(), |client| async move {
            client.pagination_filter(PaginationFilter::default()).await
        })
        .await;
        assert_eq!(pagination.first, Some(DEFAULT_ITEMS_PER_PAGE));
    }

    /// Without a provider feature `reqwest` may have no TLS, and would then send an `https` request
    /// to a proxy unencrypted.
    #[cfg(not(any(feature = "tls-ring", feature = "tls-aws-lc")))]
    #[tokio::test]
    async fn https_skips_the_environment_proxy_without_tls() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        // SAFETY: nextest runs each test in its own process, so no other thread reads the
        // environment meanwhile.
        unsafe {
            std::env::set_var(
                "HTTPS_PROXY",
                format!("http://{}", listener.local_addr().unwrap()),
            )
        };

        let client = GraphQLClient::new("https://graphql.testnet.iota.cafe").unwrap();
        // The listener never answers, so a request that reached it would hang.
        let _ = tokio::time::timeout(
            Duration::from_millis(500),
            client.run_query_from_json(Default::default()),
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(200), listener.accept())
                .await
                .is_err(),
            "the request went to the proxy"
        );
    }

    async fn bind() -> (TcpListener, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/graphql", listener.local_addr().unwrap());
        (listener, url)
    }

    #[tokio::test]
    async fn pagination_filter_with_a_limit_sends_no_request() {
        let (listener, url) = bind().await;
        let client = GraphQLClient::new(&url).unwrap();
        for (direction, expected) in [
            (Direction::Forward, (Some(7), None)),
            (Direction::Backward, (None, Some(7))),
        ] {
            let pagination = tokio::time::timeout(
                Duration::from_secs(5),
                client.pagination_filter(PaginationFilter {
                    direction,
                    cursor: None,
                    limit: Some(7),
                }),
            )
            .await
            .expect("a service config request was sent");
            assert_eq!((pagination.first, pagination.last), expected);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(200), listener.accept())
                .await
                .is_err(),
            "a request was sent"
        );
    }

    /// Answers one request with an empty GraphQL response and returns the request, lowercased.
    fn capture_request(listener: TcpListener) -> tokio::task::JoinHandle<String> {
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 13\r\n\r\n{\"data\":null}",
                )
                .await
                .unwrap();
            String::from_utf8_lossy(&buf[..n]).to_lowercase()
        })
    }

    #[tokio::test]
    async fn builder_sends_default_headers_and_keeps_user_agent() {
        let (listener, url) = bind().await;
        let server = capture_request(listener);

        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", HeaderValue::from_static("secret"));
        let client = GraphQLClient::builder(&url)
            .default_headers(headers)
            .build()
            .unwrap();
        let _ = client.run_query_from_json(Default::default()).await;

        let request = server.await.unwrap();
        assert!(request.contains("x-api-key: secret"), "{request}");
        assert!(
            request.contains(&format!("user-agent: {}", USER_AGENT.to_lowercase())),
            "{request}"
        );
    }

    #[tokio::test]
    async fn builder_timeout_applies() {
        let (listener, url) = bind().await;
        // Accept the connection but never answer.
        let _server = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });

        let client = GraphQLClient::builder(&url)
            .timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        let err = client
            .run_query_from_json(Default::default())
            .await
            .unwrap_err();
        let GraphQLError::Request(err) = err else {
            panic!("expected a request error, got {err:?}");
        };
        assert!(err.is_timeout(), "{err:?}");
    }

    const SMALL_BODY: &str = r#"{"data":{"a":1}}"#;

    async fn query_with_small_limit(response: String) -> GraphQLResult<serde_json::Value> {
        let (listener, url) = bind().await;
        let _server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0; 4096];
            let _ = socket.read(&mut buf).await.unwrap();
            socket.write_all(response.as_bytes()).await.unwrap();
        });

        GraphQLClient::new(&url)
            .unwrap()
            .with_max_response_size(SMALL_BODY.len())
            .run_query_from_json(Default::default())
            .await
    }

    fn with_content_length(body: &str, content_length: usize) -> String {
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {content_length}\r\n\r\n{body}"
        )
    }

    /// A response without a declared length, so only the bytes read can exceed the limit. The body
    /// is sent in two chunks, each within the limit.
    fn chunked(body: &str) -> String {
        let (first, second) = body.split_at(body.len() / 2);
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n{first}\r\n{:x}\r\n{second}\r\n0\r\n\r\n",
            first.len(),
            second.len()
        )
    }

    fn assert_too_large(result: GraphQLResult<serde_json::Value>) {
        let err = result.unwrap_err();
        let GraphQLError::ResponseTooLarge { limit } = err else {
            panic!("expected a response too large error, got {err:?}");
        };
        assert_eq!(limit, SMALL_BODY.len());
    }

    #[tokio::test]
    async fn a_response_of_the_maximum_size_is_read() {
        for response in [
            with_content_length(SMALL_BODY, SMALL_BODY.len()),
            chunked(SMALL_BODY),
        ] {
            let data = query_with_small_limit(response).await.unwrap();
            assert_eq!(data, json!({ "a": 1 }));
        }
    }

    /// The server closes the connection before the declared length is reached, so only the declared
    /// length can exceed the limit.
    #[tokio::test]
    async fn a_declared_length_over_the_maximum_response_size_fails() {
        let response = with_content_length(SMALL_BODY, SMALL_BODY.len() + 1);
        assert_too_large(query_with_small_limit(response).await);
    }

    #[tokio::test]
    async fn a_body_over_the_maximum_response_size_without_a_declared_length_fails() {
        let body = r#"{"data":{"a":12}}"#;
        assert_too_large(query_with_small_limit(chunked(body)).await);
    }

    /// Runs a query against an indexer answering with `response` and asserts that it fails because
    /// the indexer requires `iota-sdk-graphql-client` 999.0.0.
    async fn assert_query_rejected_for_newer_sdk(response: &'static [u8]) {
        let (listener, url) = bind().await;
        let _server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0; 4096];
            let _ = socket.read(&mut buf).await.unwrap();
            socket.write_all(response).await.unwrap();
        });

        let client = GraphQLClient::new(&url).unwrap();
        let err = client
            .run_query_from_json(Default::default())
            .await
            .unwrap_err();
        let GraphQLError::OutdatedClient { minimum, current } = err else {
            panic!("expected an outdated client error, got {err:?}");
        };
        assert_eq!(minimum, "999.0.0");
        assert_eq!(current, crate::CRATE_VERSION);
    }

    #[tokio::test]
    async fn rejects_response_from_indexer_requiring_newer_sdk() {
        // The body is not JSON, so decoding it would fail differently.
        assert_query_rejected_for_newer_sdk(
            b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
              x-iota-sdk-graphql-client-version-min: 999.0.0\r\n\
              content-length: 3\r\n\r\nnot",
        )
        .await;
    }

    #[tokio::test]
    async fn rejects_error_response_from_indexer_requiring_newer_sdk() {
        // Without the check, the status would fail the query with `GraphQLError::Http`.
        assert_query_rejected_for_newer_sdk(
            b"HTTP/1.1 500 Internal Server Error\r\ncontent-type: text/plain\r\n\
              x-iota-sdk-graphql-client-version-min: 999.0.0\r\n\
              content-length: 4\r\n\r\nboom",
        )
        .await;
    }

    #[tokio::test]
    async fn accepts_response_from_indexer_supporting_this_sdk() {
        let (listener, url) = bind().await;
        let _server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0; 4096];
            let _ = socket.read(&mut buf).await.unwrap();
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                 x-iota-sdk-graphql-client-version-min: {}\r\n\
                 content-length: 11\r\n\r\n{{\"data\":{{}}}}",
                crate::CRATE_VERSION
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });

        let client = GraphQLClient::new(&url).unwrap();
        let data = client
            .run_query_from_json(Default::default())
            .await
            .unwrap();
        assert_eq!(data, json!({}));
    }

    #[test]
    fn builder_rejects_invalid_url() {
        assert!(GraphQLClient::builder("not a url").build().is_err());
    }

    #[test]
    fn debug_hides_credentials() {
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", HeaderValue::from_static("header-secret"));
        let builder = GraphQLClient::builder(
            "http://user:url-secret@127.0.0.1:9999/graphql?key=query-secret",
        )
        .default_headers(headers);
        let http = format!("{:?}", builder.http);
        assert!(!http.contains("header-secret"), "{http}");
        let debug = format!("{builder:?}");
        assert!(debug.contains("omitted:omitted@127.0.0.1:9999"), "{debug}");
        assert!(!debug.contains("secret"), "{debug}");

        let client = builder
            .build()
            .unwrap()
            .with_subscription_url("wss://user:sub-secret@127.0.0.1:9999/live?key=sub-secret")
            .unwrap();
        let debug = format!("{client:?}");
        assert!(debug.contains("subscription_url: Some("), "{debug}");
        assert!(debug.contains(r#"username: "omitted""#), "{debug}");
        assert!(debug.contains(r#"password: Some("omitted")"#), "{debug}");
        assert!(debug.contains(r#"query: Some("key=omitted")"#), "{debug}");
        assert!(!debug.contains("secret"), "{debug}");

        let debug = format!("{:?}", GraphQLClient::builder("http://127.0.0.1:9999"));
        assert!(!debug.contains("omitted"), "{debug}");

        let debug = format!(
            "{:?}",
            GraphQLClient::builder("http://user:url-secret@[bad")
        );
        assert!(debug.contains("<invalid URL>"), "{debug}");
        assert!(!debug.contains("secret"), "{debug}");
    }

    #[test]
    fn mask_credentials_masks_query_values() {
        for (url, expected) in [
            (
                "http://127.0.0.1/graphql?key=secret&network=testnet",
                "http://127.0.0.1/graphql?key=omitted&network=omitted",
            ),
            (
                "http://127.0.0.1/graphql?secret",
                "http://127.0.0.1/graphql?omitted=omitted",
            ),
            ("http://127.0.0.1/graphql", "http://127.0.0.1/graphql"),
        ] {
            let masked = mask_credentials(&url.parse().unwrap());
            assert_eq!(masked.as_str(), expected, "{url}");
        }
    }

    #[tokio::test]
    async fn request_errors_hide_query_values() {
        // Nothing listens on port 1, so the request fails.
        let client = GraphQLClient::new("http://127.0.0.1:1/graphql?key=query-secret").unwrap();
        let err = client
            .run_query_from_json(Default::default())
            .await
            .unwrap_err();
        assert!(matches!(err, GraphQLError::Request(_)), "{err:?}");
        let display = err.to_string();
        assert!(display.contains("key=omitted"), "{display}");
        assert!(!display.contains("secret"), "{display}");
        assert!(!format!("{err:?}").contains("secret"), "{err:?}");
    }

    #[tokio::test]
    async fn http_errors_hide_query_values() {
        let (listener, url) = bind().await;
        let _server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0; 4096];
            let _ = socket.read(&mut buf).await.unwrap();
            socket
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 4\r\n\r\nboom")
                .await
                .unwrap();
        });

        let client = GraphQLClient::new(&format!("{url}?key=query-secret")).unwrap();
        let err = client
            .run_query_from_json(Default::default())
            .await
            .unwrap_err();
        assert!(matches!(err, GraphQLError::Http { .. }), "{err:?}");
        let display = err.to_string();
        assert!(display.contains("key=omitted"), "{display}");
        assert!(!display.contains("secret"), "{display}");
        assert!(!format!("{err:?}").contains("secret"), "{err:?}");
    }

    #[tokio::test]
    async fn url_credentials_are_still_sent_as_basic_auth() {
        let (listener, url) = bind().await;
        let server = capture_request(listener);

        let url = url.replace("http://", "http://user:secret@");
        let client = GraphQLClient::builder(&url).build().unwrap();
        let _ = client.run_query_from_json(Default::default()).await;

        let request = server.await.unwrap();
        // base64 of `user:secret`, lowercased with the rest of the request
        assert!(
            request.contains("authorization: basic dxnlcjpzzwnyzxq="),
            "{request}"
        );
    }
}
