// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Live `events` / `transactions` streams backed by GraphQL subscriptions over a WebSocket
//! (`graphql-transport-ws`).
//!
//! Unlike the paginated `events` / `transactions` page methods, these stream data as it arrives.
//! The stream transparently reconnects on disconnect, resuming from the last item it delivered via
//! the subscription's `startAfter` cursor. It only ends after yielding
//! [`GraphQLError::OutdatedClient`] or [`GraphQLError::SubscriptionTls`], since reconnecting would
//! fail the same way until the SDK is upgraded or the build or system is fixed.

use std::{future::Future, time::Duration};

use cynic::SubscriptionBuilder;
use futures::{Stream, StreamExt};
use iota_types::{SignedTransaction, TransactionDigest};
use reqwest::Url;

use crate::{
    GraphQLClient,
    client::{mask_credentials, response_to_result},
    error::{GraphQLError, GraphQLResult, query_error},
    query_types::{
        Event, EventSubscriptionPayload, EventsSubscription, EventsSubscriptionArgs,
        SubscriptionEventFilter, SubscriptionTransactionFilter,
        TransactionBlockSubscriptionPayload, TransactionsSubscription,
        TransactionsSubscriptionArgs,
    },
};

/// Backoff applied before the first reconnect attempt, doubled on each consecutive failure up to
/// [`MAX_BACKOFF`] and reset once an item is received.
const INITIAL_BACKOFF: Duration = Duration::from_millis(250);
/// Upper bound on the reconnect backoff.
const MAX_BACKOFF: Duration = Duration::from_secs(5);
/// The WebSocket subprotocol subscriptions are served over.
const WS_PROTOCOL: &str = "graphql-transport-ws";

/// The result of decoding a single subscription payload.
enum Outcome<T> {
    /// A delivered item, along with the resume cursor to use should the connection drop after this
    /// item (`None` leaves the cursor unchanged).
    Item { value: T, cursor: Option<String> },
    /// The server dropped `count` payloads before this one.
    Lagged(i32),
    /// A payload that carries nothing to yield (unknown union variant or an empty response).
    Skip,
}

/// Convert a subscription response to a `Result`, surfacing any `errors` as a query error. The
/// server sends no error extensions on subscriptions, so the errors carry no `code`.
fn subscription_response_to_result<T>(response: cynic::GraphQlResponse<T>) -> GraphQLResult<T> {
    response_to_result(cynic::GraphQlResponse {
        data: response.data,
        errors: response
            .errors
            .map(|errors| errors.into_iter().map(query_error).collect()),
    })
}

/// Subscription for [`GraphQLClient::events_subscription`]. Call [`subscribe`](Self::subscribe) to
/// open it.
#[must_use]
pub struct EventsSubscriptionBuilder {
    client: GraphQLClient,
    filter: Option<SubscriptionEventFilter>,
    start_after: Option<String>,
}

impl EventsSubscriptionBuilder {
    /// Only stream the events that match `filter`.
    pub fn filter(mut self, filter: SubscriptionEventFilter) -> Self {
        self.filter = Some(filter);
        self
    }

    /// Resume from the transaction immediately following the given transaction digest; thereafter
    /// the stream tracks its own resume point.
    pub fn start_after(mut self, start_after: TransactionDigest) -> Self {
        self.start_after = Some(start_after.to_string());
        self
    }

    /// Open the subscription. The stream yields events as they arrive and reconnects automatically
    /// on disconnect. It ends after yielding [`GraphQLError::OutdatedClient`] or
    /// [`GraphQLError::SubscriptionTls`].
    pub fn subscribe(self) -> impl Stream<Item = GraphQLResult<Event>> + Unpin {
        let Self {
            client,
            filter,
            start_after,
        } = self;
        let url = client.ws_url().ok().map(|url| mask_credentials(&url));
        reconnecting_subscription(
            "EventsSubscription",
            url,
            move |cursor| {
                let filter = filter.clone().map(Into::into);
                let client = client.clone();
                async move {
                    let operation = EventsSubscription::build(EventsSubscriptionArgs {
                        start_after: cursor,
                        filter,
                    });
                    let subscription = client.open_subscription(operation).await?;

                    // Events from a single transaction arrive contiguously, so a transaction is
                    // only fully received once an event from the next one shows up. Advance the
                    // resume cursor to the previous transaction's digest only when the digest
                    // changes.
                    let mut current_tx: Option<String> = None;
                    let mapped = subscription.map(move |item| -> GraphQLResult<Outcome<Event>> {
                        let data = subscription_response_to_result(
                            item.map_err(GraphQLError::subscription)?,
                        )?;
                        Ok(match data.events {
                            EventSubscriptionPayload::Event(event) => {
                                let digest = event.transaction_digest();
                                let mut cursor = None;
                                if let Some(new) = &digest
                                    && current_tx.as_deref() != Some(new.as_str())
                                {
                                    cursor = current_tx.take();
                                    current_tx = Some(new.clone());
                                }
                                Outcome::Item {
                                    value: Event::from(*event),
                                    cursor,
                                }
                            }
                            EventSubscriptionPayload::Lagged(lagged) => {
                                Outcome::Lagged(lagged.count)
                            }
                            EventSubscriptionPayload::Unknown => Outcome::Skip,
                        })
                    });
                    Ok(mapped.boxed())
                }
            },
            start_after,
        )
    }
}

/// Subscription for [`GraphQLClient::transactions_subscription`]. Call
/// [`subscribe`](Self::subscribe) to open it.
#[must_use]
pub struct TransactionsSubscriptionBuilder {
    client: GraphQLClient,
    filter: Option<SubscriptionTransactionFilter>,
    start_after: Option<String>,
}

impl TransactionsSubscriptionBuilder {
    /// Only stream the transactions that match `filter`.
    pub fn filter(mut self, filter: SubscriptionTransactionFilter) -> Self {
        self.filter = Some(filter);
        self
    }

    /// Resume from the transaction immediately following the given digest; thereafter the stream
    /// tracks its own resume point.
    pub fn start_after(mut self, start_after: TransactionDigest) -> Self {
        self.start_after = Some(start_after.to_string());
        self
    }

    /// Open the subscription. The stream yields transactions as they arrive and reconnects
    /// automatically on disconnect. It ends after yielding [`GraphQLError::OutdatedClient`] or
    /// [`GraphQLError::SubscriptionTls`].
    pub fn subscribe(self) -> impl Stream<Item = GraphQLResult<SignedTransaction>> + Unpin {
        let Self {
            client,
            filter,
            start_after,
        } = self;
        let url = client.ws_url().ok().map(|url| mask_credentials(&url));
        reconnecting_subscription(
            "TransactionsSubscription",
            url,
            move |cursor| {
                let filter = filter.clone().map(Into::into);
                let client = client.clone();
                async move {
                    let operation = TransactionsSubscription::build(TransactionsSubscriptionArgs {
                        start_after: cursor,
                        filter,
                    });
                    let subscription = client.open_subscription(operation).await?;

                    let mapped =
                        subscription.map(|item| -> GraphQLResult<Outcome<SignedTransaction>> {
                            let data = subscription_response_to_result(
                                item.map_err(GraphQLError::subscription)?,
                            )?;
                            Ok(match data.transactions {
                                TransactionBlockSubscriptionPayload::TransactionBlock(block) => {
                                    let cursor = block.digest.clone();
                                    Outcome::Item {
                                        value: SignedTransaction::try_from(block)?,
                                        cursor,
                                    }
                                }
                                TransactionBlockSubscriptionPayload::Lagged(lagged) => {
                                    Outcome::Lagged(lagged.count)
                                }
                                TransactionBlockSubscriptionPayload::Unknown => Outcome::Skip,
                            })
                        });
                    Ok(mapped.boxed())
                }
            },
            start_after,
        )
    }
}

impl GraphQLClient {
    /// Subscribe to a live stream of events.
    ///
    /// Note: subscriptions are served over a WebSocket, which the node has to have enabled:
    /// `serviceConfig.enabledFeatures` includes `SUBSCRIPTIONS` when it is available.
    pub fn events_subscription(&self) -> EventsSubscriptionBuilder {
        EventsSubscriptionBuilder {
            client: self.clone(),
            filter: None,
            start_after: None,
        }
    }

    /// Subscribe to a live stream of transactions.
    ///
    /// Note: subscriptions are served over a WebSocket, which the node has to have enabled:
    /// `serviceConfig.enabledFeatures` includes `SUBSCRIPTIONS` when it is available.
    pub fn transactions_subscription(&self) -> TransactionsSubscriptionBuilder {
        TransactionsSubscriptionBuilder {
            client: self.clone(),
            filter: None,
            start_after: None,
        }
    }

    /// The WebSocket URL for subscriptions, upgrading the scheme (`http` → `ws`, `https` → `wss`).
    ///
    /// Unless one was set with [`with_subscription_url`](Self::with_subscription_url), it is the
    /// `subscriptions` endpoint under the RPC URL, as the server routes it, keeping the query:
    /// `https://host/graphql` subscribes at `wss://host/graphql/subscriptions`.
    fn ws_url(&self) -> GraphQLResult<Url> {
        let mut url = match &self.subscription_url {
            Some(url) => url.clone(),
            None => {
                let mut url = self.rpc.clone();
                url.set_path(&format!(
                    "{}/subscriptions",
                    self.rpc.path().trim_end_matches('/')
                ));
                url
            }
        };
        match url.scheme() {
            "https" => url.set_scheme("wss"),
            "http" => url.set_scheme("ws"),
            "ws" | "wss" => Ok(()),
            other => {
                return Err(GraphQLError::UnsupportedSubscriptionScheme(
                    other.to_owned(),
                ));
            }
        }
        .map_err(|_| GraphQLError::subscription("failed to derive the WebSocket URL"))?;
        Ok(url)
    }

    /// Open a WebSocket and start `operation`, returning the response stream.
    async fn open_subscription<Operation>(
        &self,
        operation: Operation,
    ) -> GraphQLResult<graphql_ws_client::Subscription<Operation>>
    where
        Operation: graphql_ws_client::graphql::GraphqlOperation + Unpin + Send + 'static,
    {
        let connection = connect(&self.ws_url()?).await?;
        graphql_ws_client::Client::build(connection)
            .subscribe(operation)
            .await
            .map_err(GraphQLError::subscription)
    }
}

/// Open a WebSocket to `url`, negotiating the `graphql-transport-ws` subprotocol.
///
/// The two transports negotiate it differently: tungstenite sets it as a header on the upgrade
/// request, while a browser `WebSocket` rejects arbitrary headers and takes the subprotocol as a
/// constructor argument instead.
#[cfg(not(target_arch = "wasm32"))]
async fn connect(url: &Url) -> GraphQLResult<impl graphql_ws_client::Connection + Send + 'static> {
    use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest, http::HeaderValue};

    use crate::version_check::check_client_version;

    let mut request = url
        .as_str()
        .into_client_request()
        .map_err(GraphQLError::subscription)?;
    request.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static(WS_PROTOCOL),
    );
    #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc"))]
    let connector = if url.scheme() == "wss" {
        let tls = crate::tls::websocket_tls_config()
            .map_err(|error| GraphQLError::SubscriptionTls(error.into()))?;
        Some(tokio_tungstenite::Connector::Rustls(std::sync::Arc::new(
            tls,
        )))
    } else {
        None
    };
    // Without a provider feature `tokio-tungstenite` builds its own rustls
    // configuration with `ClientConfig::builder()`, which installs the provider
    // named by rustls's crate features and panics when there is none to pick.
    #[cfg(not(any(feature = "tls-ring", feature = "tls-aws-lc")))]
    let connector = {
        if url.scheme() == "wss"
            && rustls::crypto::CryptoProvider::get_default().is_none()
            && std::panic::catch_unwind(rustls::ClientConfig::builder).is_err()
        {
            return Err(GraphQLError::SubscriptionTls(
                "`wss` needs a rustls crypto provider: enable the `tls-ring` or `tls-aws-lc` \
                 feature, or install one for the process"
                    .into(),
            ));
        }
        None
    };
    let (connection, response) =
        tokio_tungstenite::connect_async_tls_with_config(request, None, false, connector)
            .await
            .map_err(|error| {
                // A refused upgrade can still name a minimum SDK version, and reconnecting would
                // not get past it either.
                if let tungstenite::Error::Http(response) = &error
                    && let Err(outdated) = check_client_version(response.headers())
                {
                    return outdated;
                }
                GraphQLError::subscription(error)
            })?;
    check_client_version(response.headers())?;
    Ok(connection)
}

#[cfg(target_arch = "wasm32")]
async fn connect(url: &Url) -> GraphQLResult<impl graphql_ws_client::Connection + Send + 'static> {
    let connection = ws_stream_wasm::WsMeta::connect(url.as_str(), Some(vec![WS_PROTOCOL]))
        .await
        .map_err(GraphQLError::subscription)?;
    Ok(graphql_ws_client::ws_stream_wasm::Connection::new(connection).await)
}

/// Wrap a connect-and-subscribe closure in an auto-reconnecting stream.
///
/// `connect` is called with the current resume cursor on every (re)connection and must yield a
/// stream of decoded [`Outcome`]s. Connection and transport errors are surfaced to the consumer and
/// then trigger a backed-off reconnect. The stream only ends after yielding
/// [`GraphQLError::OutdatedClient`] or [`GraphQLError::SubscriptionTls`].
fn reconnecting_subscription<'a, T, C, Fut, S>(
    operation: &'static str,
    url: Option<Url>,
    connect: C,
    initial_cursor: Option<String>,
) -> impl Stream<Item = GraphQLResult<T>> + Unpin + 'a
where
    T: 'a,
    C: Fn(Option<String>) -> Fut + 'a,
    Fut: Future<Output = GraphQLResult<S>> + 'a,
    S: Stream<Item = GraphQLResult<Outcome<T>>> + Unpin + 'a,
{
    Box::pin(async_stream::stream! {
        let span = tracing::debug_span!(
            "subscription",
            "graphql.operation.name" = operation,
            "url.full" = url.map(tracing::field::display),
        );
        let mut cursor = initial_cursor;
        let mut backoff = INITIAL_BACKOFF;
        loop {
            match connect(cursor.clone()).await {
                Ok(mut subscription) => {
                    span.in_scope(|| tracing::debug!(cursor = cursor.as_deref(), "connected"));
                    loop {
                        match subscription.next().await {
                            Some(Ok(Outcome::Item { value, cursor: next })) => {
                                if next.is_some() {
                                    cursor = next;
                                }
                                backoff = INITIAL_BACKOFF;
                                yield Ok(value);
                            }
                            Some(Ok(Outcome::Lagged(count))) => {
                                span.in_scope(|| tracing::debug!(count, "lagged"));
                                // A negative count cannot happen; report 0 rather than its magnitude.
                                yield Err(GraphQLError::Lagged {
                                    count: u32::try_from(count).unwrap_or(0),
                                });
                            }
                            Some(Ok(Outcome::Skip)) => {}
                            Some(Err(error)) => {
                                span.in_scope(|| tracing::debug!(%error, "failed"));
                                yield Err(error);
                                break;
                            }
                            None => {
                                span.in_scope(|| tracing::debug!("closed by server"));
                                break;
                            }
                        }
                    }
                }
                Err(error) => {
                    span.in_scope(|| tracing::debug!(%error, "connect failed"));
                    let fatal = matches!(
                        error,
                        GraphQLError::OutdatedClient { .. } | GraphQLError::SubscriptionTls(_)
                    );
                    yield Err(error);
                    if fatal {
                        return;
                    }
                }
            }
            span.in_scope(|| {
                tracing::debug!(
                    backoff_ms = backoff.as_millis() as u64,
                    "reconnecting after backoff"
                )
            });
            crate::wait::sleep(backoff).await;
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use cynic::{GraphQlError as CynicError, GraphQlErrorPathSegment, GraphQlResponse};
    use tokio_tungstenite::tungstenite::{
        handshake::server::{Callback, ErrorResponse, Request, Response},
        http::{HeaderValue, StatusCode},
    };

    use super::*;

    fn client(rpc: &str) -> GraphQLClient {
        let http = crate::tls::default_http_client_builder().build().unwrap();
        GraphQLClient::new_with_reqwest_client(rpc, http).unwrap()
    }

    #[test]
    fn ws_url_sits_under_the_rpc_url() {
        for (rpc, expected) in [
            (
                "https://graphql.testnet.iota.cafe",
                "wss://graphql.testnet.iota.cafe/subscriptions",
            ),
            (
                "http://127.0.0.1:9125/graphql",
                "ws://127.0.0.1:9125/graphql/subscriptions",
            ),
            (
                "http://127.0.0.1:9125/graphql/",
                "ws://127.0.0.1:9125/graphql/subscriptions",
            ),
            (
                "https://example.com/graphql/v1",
                "wss://example.com/graphql/v1/subscriptions",
            ),
            (
                "https://example.com/iota/graphql?key=abc",
                "wss://example.com/iota/graphql/subscriptions?key=abc",
            ),
        ] {
            assert_eq!(
                client(rpc).ws_url().unwrap().as_str(),
                expected,
                "rpc {rpc}"
            );
        }
    }

    #[test]
    fn ws_url_uses_the_url_set() {
        let client = client("https://example.com/graphql")
            .with_subscription_url("https://ws.example.com/live")
            .unwrap();
        assert_eq!(
            client.ws_url().unwrap().as_str(),
            "wss://ws.example.com/live"
        );
    }

    #[test]
    fn ws_url_rejects_other_schemes() {
        let client = client("https://example.com/graphql")
            .with_subscription_url("ftp://example.com/live")
            .unwrap();
        assert!(matches!(
            client.ws_url(),
            Err(GraphQLError::UnsupportedSubscriptionScheme(scheme)) if scheme == "ftp"
        ));
    }

    #[test]
    fn errors_surface_as_query_errors_without_a_code() {
        let response = GraphQlResponse {
            data: None::<()>,
            errors: Some(vec![CynicError::new(
                "boom".to_owned(),
                None,
                Some(vec![GraphQlErrorPathSegment::Field("events".to_owned())]),
                Some(Default::default()),
            )]),
        };

        let GraphQLError::Query(errors) = subscription_response_to_result(response).unwrap_err()
        else {
            panic!("expected GraphQLError::Query");
        };
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].message, "boom");
        assert_eq!(
            errors[0].path,
            Some(vec![GraphQlErrorPathSegment::Field("events".to_owned())])
        );
        assert_eq!(errors[0].extensions, None);
    }

    /// Server side of the WebSocket handshake: accepts the subprotocol and sends its minimum SDK
    /// version.
    struct IndexerWithMinimum(&'static str);

    impl Callback for IndexerWithMinimum {
        fn on_request(
            self,
            _request: &Request,
            mut response: Response,
        ) -> Result<Response, ErrorResponse> {
            let headers = response.headers_mut();
            headers.insert(
                "Sec-WebSocket-Protocol",
                HeaderValue::from_static(WS_PROTOCOL),
            );
            headers.insert(
                crate::X_IOTA_SDK_GRAPHQL_CLIENT_VERSION_MIN,
                HeaderValue::from_static(self.0),
            );
            Ok(response)
        }
    }

    /// Server side of the WebSocket handshake: refuses the upgrade with a 503, sending its minimum
    /// SDK version if it has one.
    struct IndexerRefusingUpgrade(Option<&'static str>);

    impl Callback for IndexerRefusingUpgrade {
        fn on_request(
            self,
            _request: &Request,
            _response: Response,
        ) -> Result<Response, ErrorResponse> {
            let mut response = ErrorResponse::new(Some("unavailable".to_owned()));
            *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
            if let Some(minimum) = self.0 {
                response.headers_mut().insert(
                    crate::X_IOTA_SDK_GRAPHQL_CLIENT_VERSION_MIN,
                    HeaderValue::from_static(minimum),
                );
            }
            Err(response)
        }
    }

    /// Opens a WebSocket to an indexer answering the handshake with `indexer`.
    async fn connect_to_indexer(
        indexer: impl Callback + Send + Unpin + 'static,
    ) -> GraphQLResult<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
        let _server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let _ = tokio_tungstenite::accept_hdr_async(socket, indexer).await;
        });

        connect(&url).await.map(drop)
    }

    /// Opens a WebSocket to an indexer whose handshake response carries `minimum` in the minimum
    /// SDK version header.
    async fn connect_to_indexer_with_minimum(minimum: &'static str) -> GraphQLResult<()> {
        connect_to_indexer(IndexerWithMinimum(minimum)).await
    }

    #[tokio::test]
    async fn handshake_rejects_indexer_requiring_newer_sdk() {
        let err = connect_to_indexer_with_minimum("999.0.0")
            .await
            .unwrap_err();
        let GraphQLError::OutdatedClient { minimum, current } = err else {
            panic!("expected an outdated client error, got {err:?}");
        };
        assert_eq!(minimum, "999.0.0");
        assert_eq!(current, crate::CRATE_VERSION);
    }

    #[tokio::test]
    async fn handshake_accepts_indexer_supporting_this_sdk() {
        connect_to_indexer_with_minimum(crate::CRATE_VERSION)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn refused_handshake_rejects_indexer_requiring_newer_sdk() {
        let err = connect_to_indexer(IndexerRefusingUpgrade(Some("999.0.0")))
            .await
            .unwrap_err();
        assert!(
            matches!(err, GraphQLError::OutdatedClient { .. }),
            "expected an outdated client error, got {err:?}"
        );
    }

    #[tokio::test]
    async fn refused_handshake_is_a_subscription_error_otherwise() {
        for minimum in [None, Some(crate::CRATE_VERSION)] {
            let err = connect_to_indexer(IndexerRefusingUpgrade(minimum))
                .await
                .unwrap_err();
            assert!(
                matches!(err, GraphQLError::Subscription(_)),
                "expected a subscription error, got {err:?}"
            );
        }
    }

    /// Runs a reconnecting subscription whose every connection attempt fails with `error`. Returns
    /// its first two items, or fewer if it ends first, and how often it tried to connect.
    async fn subscription_failing_to_connect(
        error: fn() -> GraphQLError,
    ) -> (Vec<GraphQLError>, usize) {
        let attempts = std::cell::Cell::new(0);
        let stream = reconnecting_subscription(
            "Test",
            None,
            |_| {
                attempts.set(attempts.get() + 1);
                async move { Err::<futures::stream::Empty<GraphQLResult<Outcome<()>>>, _>(error()) }
            },
            None,
        );
        // Only stops a stream that neither ends nor yields; two items take one backoff.
        let errors = tokio::time::timeout(
            Duration::from_secs(5),
            stream
                .take(2)
                .map(|item| item.unwrap_err())
                .collect::<Vec<_>>(),
        )
        .await
        .expect("the subscription neither ended nor yielded two items");
        (errors, attempts.get())
    }

    #[tokio::test]
    async fn subscription_ends_when_indexer_requires_newer_sdk() {
        let (errors, attempts) = subscription_failing_to_connect(|| GraphQLError::OutdatedClient {
            minimum: "999.0.0".to_owned(),
            current: crate::CRATE_VERSION.to_owned(),
        })
        .await;
        assert_eq!(attempts, 1);
        assert!(
            matches!(errors[..], [GraphQLError::OutdatedClient { .. }]),
            "{errors:?}"
        );
    }

    #[tokio::test]
    async fn subscription_ends_when_tls_setup_fails() {
        let (errors, attempts) = subscription_failing_to_connect(|| {
            GraphQLError::SubscriptionTls("no crypto provider".into())
        })
        .await;
        assert_eq!(attempts, 1);
        assert!(
            matches!(errors[..], [GraphQLError::SubscriptionTls(_)]),
            "{errors:?}"
        );
    }

    #[tokio::test]
    async fn subscription_reconnects_after_other_connection_errors() {
        let (errors, attempts) =
            subscription_failing_to_connect(|| GraphQLError::subscription("connection refused"))
                .await;
        assert_eq!(attempts, 2);
        assert_eq!(errors.len(), 2, "{errors:?}");
    }

    #[test]
    fn data_without_errors_is_returned() {
        let response = GraphQlResponse {
            data: Some(1),
            errors: None,
        };
        assert_eq!(subscription_response_to_result(response).unwrap(), 1);
    }
}
