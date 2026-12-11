// Copyright (c) 2025 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! A [`GasSponsor`] implementation for the IOTA gas station.

use std::{str::FromStr, sync::OnceLock, time::Duration};

use base64ct::Encoding;
use iota_types::{
    Address, ObjectDigest, ObjectId, ObjectReference, Transaction, TransactionDigest,
    UserSignature, Version,
};
use reqwest::{
    Url,
    header::{HeaderMap, HeaderName, HeaderValue},
};
use serde::{Deserialize, Serialize};

use crate::builder::{
    gas_sponsor::{GasSponsor, SponsoredGas},
    span::in_span,
};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
enum VersionParsingErrorKind {
    #[error("failed to parse {} version into a number", idx_to_segment_name(*segment_idx))]
    InvalidVersionSegment {
        segment_idx: usize,
        source: std::num::ParseIntError,
    },
    #[error(
        "invalid amount of version segments. A valid SemVer has exactly three: \"<major>.<minor>.<patch>\""
    )]
    InvalidNumberOfSegments,
    #[error("an empty string cannot be a valid SemVer")]
    Empty,
}

/// Parsing a [GasStationVersion] out of a string failed.
#[derive(Debug, thiserror::Error)]
#[error("failed to parse a valid SemVer out of `{input}`")]
pub struct VersionParsingError {
    /// The input string.
    input: String,
    #[source]
    kind: VersionParsingErrorKind,
}

// Copied in `iota-sdk-graphql-client` (`client.rs`) with `mask_error_url`; change both.
fn mask_credentials(url: &Url) -> Url {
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

fn mask_error_url(mut error: reqwest::Error) -> reqwest::Error {
    if let Some(url) = error.url_mut() {
        *url = mask_credentials(url);
    }
    error
}

fn idx_to_segment_name(idx: usize) -> &'static str {
    assert!(idx < 3);

    ["major", "minor", "patch"][idx]
}

/// Errors returned by the [`GasStation`] sponsor.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GasStationError {
    /// A request path could not be joined onto the configured base URL.
    #[error(transparent)]
    InvalidUrl(<Url as FromStr>::Err),
    /// A request to the gas station could not be completed.
    #[error("request to gas station `{gas_station_url}` failed: {source}")]
    Request {
        /// The underlying transport error.
        source: reqwest::Error,
        /// The URL that was requested, with its username, password and query values replaced by
        /// `omitted`.
        gas_station_url: Url,
    },
    /// The gas station answered with something unusable.
    #[
        error("invalid gas station response from {gas_station_url}{}",
        .message.as_deref().map(|msg| format!(": {msg}")).unwrap_or_default())
    ]
    Response {
        /// The error the gas station reported, when it reported one.
        message: Option<String>,
        /// The URL that was requested, with its username, password and query values replaced by
        /// `omitted`.
        gas_station_url: Url,
    },
    /// The gas station is too old for this client.
    #[error(
        "invalid gas-station version: got version `{version}`, but at least version `{min_required_version}` is required"
    )]
    UnsupportedVersion {
        /// The minimum IOTA gas-station version needed for this operation.
        min_required_version: GasStationVersion,
        /// The actual IOTA gas-station's version.
        version: GasStationVersion,
    },
    /// The version the gas station reported could not be parsed.
    #[error(transparent)]
    VersionParsing(VersionParsingError),
    /// The transaction could not be serialized for the gas station.
    #[error("BCS serialization error: {0}")]
    Bcs(iota_types::BcsError),
    /// The default HTTP client could not be built.
    #[error("failed to build the gas station HTTP client: {0}")]
    HttpClient(reqwest::Error),
}

/// The IOTA gas station, sponsoring transactions over its HTTP API.
///
/// A station is configured once and reused for any number of transactions; build one with
/// [`GasStation::builder`].
///
/// `Debug` prints the URL with its username, password and query values replaced by `omitted`, shows
/// the values of headers added through [`GasStationBuilder::header`] or
/// [`GasStationBuilder::headers`] as `Sensitive`, and leaves out the HTTP client.
///
/// # Example
///
/// ```no_run
/// # use std::time::Duration;
/// use iota_sdk_transaction_builder::GasStation;
/// use reqwest::header::{AUTHORIZATION, HeaderValue};
///
/// # fn main() -> eyre::Result<()> {
/// let station = GasStation::builder("http://0.0.0.0:9527".parse()?)
///     .header(AUTHORIZATION, HeaderValue::from_static("Bearer token"))
///     .reservation_duration(Duration::from_secs(60))
///     .build();
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct GasStation {
    url: Url,
    http_client: reqwest::Client,
    headers: HeaderMap<HeaderValue>,
    reservation_duration: Duration,
    /// The version check result, kept so the station is probed once rather than once per
    /// reservation. Racing callers may both probe, which is harmless.
    checked_version: OnceLock<GasStationVersion>,
}

// The HTTP client is left out: one passed to `http_client` prints its default headers.
impl std::fmt::Debug for GasStation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GasStation")
            .field("url", &mask_credentials(&self.url))
            .field("headers", &self.headers)
            .field("reservation_duration", &self.reservation_duration)
            .field("checked_version", &self.checked_version)
            .finish_non_exhaustive()
    }
}

impl GasStation {
    /// Start configuring a gas station reachable at `url`.
    ///
    /// Request paths are appended to the path of `url`, so a station served under a path prefix is
    /// reached through that prefix. The query of `url` is sent with every request.
    pub fn builder(url: Url) -> GasStationBuilder {
        GasStationBuilder {
            url,
            http_client: None,
            headers: HeaderMap::default(),
            reservation_duration: DEFAULT_RESERVATION_DURATION,
        }
    }

    /// A gas station at `url` with no headers and a default HTTP client.
    ///
    /// # Panics
    ///
    /// Panics where [`try_new`](Self::try_new) returns an error.
    pub fn new(url: Url) -> Self {
        Self::builder(url).build()
    }

    /// A gas station at `url` with no headers and a default HTTP client, or an error if the default
    /// client cannot be built.
    ///
    /// See [`GasStationBuilder::try_build`].
    pub fn try_new(url: Url) -> Result<Self, GasStationError> {
        Self::builder(url).try_build()
    }

    /// The URL this station is reached at, including any username, password and query values it
    /// was configured with.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// The HTTP client this station sends its requests with.
    pub fn http_client(&self) -> &reqwest::Client {
        &self.http_client
    }
}

/// Duration of the gas allocation when the caller sets none.
const DEFAULT_RESERVATION_DURATION: Duration = Duration::from_secs(60);

/// Configures a [`GasStation`].
///
/// `Debug` prints the URL with its username, password and query values replaced by `omitted`, shows
/// the values of headers added through [`Self::header`] or [`Self::headers`] as `Sensitive`, and
/// leaves out the HTTP client.
#[derive(Clone)]
pub struct GasStationBuilder {
    url: Url,
    http_client: Option<reqwest::Client>,
    headers: HeaderMap<HeaderValue>,
    reservation_duration: Duration,
}

// The HTTP client is left out, as for `GasStation`.
impl std::fmt::Debug for GasStationBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GasStationBuilder")
            .field("url", &mask_credentials(&self.url))
            .field("headers", &self.headers)
            .field("reservation_duration", &self.reservation_duration)
            .finish_non_exhaustive()
    }
}

impl GasStationBuilder {
    /// Send requests with this HTTP client instead of a default one.
    ///
    /// Set this to control timeouts, proxies, TLS roots or connection pooling; without it the
    /// station builds a [`reqwest::Client`] from this crate's `tls-*` features.
    pub fn http_client(mut self, client: reqwest::Client) -> Self {
        self.http_client = Some(client);
        self
    }

    /// Add a header sent with every request to the gas station.
    pub fn header(mut self, name: HeaderName, mut value: HeaderValue) -> Self {
        value.set_sensitive(true);
        self.headers.append(name, value);
        self
    }

    /// Add headers sent with every request to the gas station.
    pub fn headers(mut self, headers: impl IntoIterator<Item = (HeaderName, HeaderValue)>) -> Self {
        for (name, mut value) in headers {
            value.set_sensitive(true);
            self.headers.append(name, value);
        }
        self
    }

    /// How long the station should hold the gas it reserves. Defaults to 60 seconds.
    pub fn reservation_duration(mut self, duration: Duration) -> Self {
        self.reservation_duration = duration;
        self
    }

    /// Build the gas station.
    ///
    /// # Panics
    ///
    /// Panics where [`try_build`](Self::try_build) returns an error.
    pub fn build(self) -> GasStation {
        self.try_build()
            .expect("failed to build the default gas station HTTP client")
    }

    /// Build the gas station, or return an error if no [`http_client`](Self::http_client) was set
    /// and the default one cannot be built.
    ///
    /// Building the default client fails when its certificate verifier cannot be created, such as
    /// with `tls-ring` or `tls-aws-lc` but without `tls-webpki-roots` on a system whose trust store
    /// is empty. This happens for `http` stations too.
    ///
    /// # Panics
    ///
    /// Panics when no `http_client` was set, another crate in the build enables `reqwest`'s
    /// `rustls-no-provider` feature, neither `tls-ring` nor `tls-aws-lc` is enabled and no
    /// `rustls` crypto provider is installed for the process.
    pub fn try_build(self) -> Result<GasStation, GasStationError> {
        let Self {
            url,
            http_client,
            mut headers,
            reservation_duration,
        } = self;
        headers
            .entry(reqwest::header::CONTENT_TYPE)
            .or_insert_with(|| HeaderValue::from_static("application/json"));

        let http_client = match http_client {
            Some(client) => client,
            None => crate::builder::tls::default_http_client_builder()
                .build()
                .map_err(GasStationError::HttpClient)?,
        };

        Ok(GasStation {
            url,
            http_client,
            headers,
            reservation_duration,
            checked_version: OnceLock::new(),
        })
    }
}

/// The version of an IOTA gas station.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct GasStationVersion {
    version_core: [u8; 3],
    // Suffix without leading '-'.
    suffix: Option<String>,
}

impl GasStationVersion {
    const MIN: Self = Self::new(0, 3, 0);

    const fn new(major: u8, minor: u8, patch: u8) -> Self {
        Self {
            version_core: [major, minor, patch],
            suffix: None,
        }
    }
}

impl PartialOrd for GasStationVersion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for GasStationVersion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.version_core.cmp(&other.version_core)
    }
}

impl std::fmt::Display for GasStationVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let v = self.version_core;
        write!(f, "{}.{}.{}", v[0], v[1], v[2])?;
        if let Some(suffix) = self.suffix.as_deref() {
            write!(f, "-{suffix}")?;
        }

        Ok(())
    }
}

impl FromStr for GasStationVersion {
    type Err = VersionParsingError;

    // Disable this lint as looping over a range allows for checking that we have at least 3
    // segments.
    #[allow(clippy::needless_range_loop)]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err(VersionParsingError {
                input: String::default(),
                kind: VersionParsingErrorKind::Empty,
            });
        }

        let (version_core_str, maybe_suffix) = if let Some((version, suffix)) = s.split_once('-') {
            (version, Some(suffix))
        } else {
            (s, None)
        };

        let mut segments = version_core_str.split('.');
        let mut version_core = [0; 3];
        for i in 0..3 {
            let segment = segments.next().ok_or_else(|| VersionParsingError {
                input: s.to_owned(),
                kind: VersionParsingErrorKind::InvalidNumberOfSegments,
            })?;
            let parsed_segment = segment.parse().map_err(|parse_int_e| VersionParsingError {
                input: s.to_owned(),
                kind: VersionParsingErrorKind::InvalidVersionSegment {
                    segment_idx: i,
                    source: parse_int_e,
                },
            })?;
            version_core[i] = parsed_segment;
        }
        // Check if there would be more segments than 3.
        if segments.next().is_some() {
            return Err(VersionParsingError {
                input: s.to_owned(),
                kind: VersionParsingErrorKind::InvalidNumberOfSegments,
            });
        }

        Ok(Self {
            version_core,
            suffix: maybe_suffix.map(String::from),
        })
    }
}

#[derive(Debug, Serialize)]
struct ReserveGasRequest {
    gas_budget: u64,
    reserve_duration_secs: u64,
}

#[derive(Debug, Deserialize)]
struct ReserveGasResponse {
    result: Option<GasReservation>,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GasReservation {
    pub sponsor_address: Address,
    pub reservation_id: u64,
    pub gas_coins: Vec<GasObjectRef>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GasObjectRef {
    /// The object id of this object.
    pub object_id: ObjectId,
    /// The version of this object.
    #[serde(deserialize_with = "deserialize_readable_u64")]
    pub version: u64,
    /// The digest of this object.
    pub digest: ObjectDigest,
}

fn deserialize_readable_u64<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum NumOrString {
        Num(i64),
        String(String),
    }

    match NumOrString::deserialize(deserializer)? {
        NumOrString::Num(num) => num
            .try_into()
            .map_err(|e: std::num::TryFromIntError| serde::de::Error::custom(e.to_string())),
        NumOrString::String(s) => s
            .parse()
            .map_err(|e: std::num::ParseIntError| serde::de::Error::custom(e.to_string())),
    }
}

#[derive(Debug, Serialize)]
struct ExecuteTxRequest {
    reservation_id: u64,
    tx_bytes: String,
    user_sig: String,
    request_type: String,
}

#[derive(Debug, Deserialize)]
struct ExecuteTxResponse {
    effects: Option<serde_json::Value>,
    error: Option<String>,
}

/// Decode the JSON `body` of a response from `url`, the URL with its credentials masked.
fn decode<T: serde::de::DeserializeOwned>(url: &Url, body: &[u8]) -> Result<T, GasStationError> {
    serde_json::from_slice(body).map_err(|e| GasStationError::Response {
        message: Some(e.to_string()),
        gas_station_url: url.clone(),
    })
}

/// Render the first [`MAX_TRACE_BODY_BYTES`] of `bytes` as a UTF-8-lossy string.
fn truncated(bytes: &[u8]) -> String {
    let slice = &bytes[..bytes.len().min(MAX_TRACE_BODY_BYTES)];
    let mut body = String::from_utf8_lossy(slice).into_owned();
    if bytes.len() > MAX_TRACE_BODY_BYTES {
        body.push_str("… (truncated)");
    }
    body
}

/// Longest prefix of a request or response body logged in a TRACE event.
const MAX_TRACE_BODY_BYTES: usize = 4096;

impl GasStation {
    fn endpoint(&self, kind: &GasStationRequestKind) -> Result<Url, GasStationError> {
        kind.url(&self.url).map_err(GasStationError::InvalidUrl)
    }

    /// Send a `kind` request with `body` as JSON, returning the URL with its credentials masked
    /// and the body of a successful response.
    async fn send<B: Serialize>(
        &self,
        kind: GasStationRequestKind,
        body: Option<&B>,
    ) -> Result<(Url, Vec<u8>), GasStationError> {
        let url = self.endpoint(&kind)?;
        let masked_url = mask_credentials(&url);
        let method = kind.method();
        let span = tracing::debug_span!(
            "gas_station_request",
            "http.request.method" = %method,
            "url.full" = %masked_url,
            "http.response.status_code" = tracing::field::Empty,
        );
        let request_error = |e| GasStationError::Request {
            source: mask_error_url(e),
            gas_station_url: masked_url.clone(),
        };
        let response = in_span(span.clone(), async {
            let mut request = self
                .http_client
                .request(method, url)
                .headers(self.headers.clone());
            if let Some(body) = body {
                if tracing::enabled!(tracing::Level::TRACE) {
                    tracing::trace!(
                        body = %truncated(&serde_json::to_vec(body).unwrap_or_default()),
                        "request body"
                    );
                }
                request = request.json(body);
            }
            let response = request.send().await.map_err(request_error)?;
            span.record("http.response.status_code", response.status().as_u16());
            let status_error = response.error_for_status_ref().err();
            let body = response.bytes().await.map_err(request_error)?;
            if tracing::enabled!(tracing::Level::TRACE) {
                tracing::trace!(body = %truncated(&body), "response body");
            }
            if let Some(error) = status_error {
                return Err(request_error(error));
            }
            Ok(body.to_vec())
        })
        .await?;
        Ok((masked_url, response))
    }

    async fn gas_station_version(&self) -> Result<GasStationVersion, GasStationError> {
        let (url, body) = self
            .send::<()>(GasStationRequestKind::Version, None)
            .await?;

        // A string in the format <PKG VERSION>-<GIT REVISION>.
        let mut version_info = String::from_utf8(body).map_err(|_| GasStationError::Response {
            message: None,
            gas_station_url: url.clone(),
        })?;

        // We only care about the version.
        // Using `rfind` instead of `find` because the pkg's version might have a suffix like
        // "-alpha".
        let separator_idx = version_info
            .rfind('-')
            .ok_or_else(|| GasStationError::Response {
                message: None,
                gas_station_url: url,
            })?;
        version_info.truncate(separator_idx);

        let version = version_info
            .parse()
            .map_err(GasStationError::VersionParsing)?;

        Ok(version)
    }

    /// Check that the station is new enough, probing it only the first time.
    async fn check_version(&self) -> Result<(), GasStationError> {
        if self.checked_version.get().is_some() {
            return Ok(());
        }

        let version = self.gas_station_version().await?;
        if version < GasStationVersion::MIN {
            return Err(GasStationError::UnsupportedVersion {
                min_required_version: GasStationVersion::MIN,
                version,
            });
        }
        let _ = self.checked_version.set(version);

        Ok(())
    }

    async fn reserve(&self, gas_budget: u64) -> Result<GasReservation, GasStationError> {
        self.check_version().await?;

        let request = ReserveGasRequest {
            gas_budget,
            reserve_duration_secs: self.reservation_duration.as_secs(),
        };
        let (url, body) = self
            .send(GasStationRequestKind::ReserveGas, Some(&request))
            .await?;
        let res: ReserveGasResponse = decode(&url, &body)?;

        res.result.ok_or(GasStationError::Response {
            message: res.error,
            gas_station_url: url,
        })
    }

    /// Execute a transaction against a reservation and return the gas station's own JSON effects.
    ///
    /// The station reports effects in a JSON-RPC shape that cannot be turned back into
    /// [`TransactionEffects`](iota_types::TransactionEffects); use this when that JSON is what you
    /// want, and [`execute_with_gas_sponsor`](crate::TransactionBuilder::execute_with_gas_sponsor)
    /// when you want typed effects.
    pub async fn execute_reserved_json(
        &self,
        reservation_id: u64,
        transaction: &Transaction,
        signature: &UserSignature,
    ) -> Result<serde_json::Value, GasStationError> {
        let tx_bytes = base64ct::Base64::encode_string(
            &bcs::to_bytes(transaction)
                .map_err(|e| GasStationError::Bcs(iota_types::BcsError::new(e)))?,
        );
        let request = ExecuteTxRequest {
            reservation_id,
            tx_bytes,
            user_sig: signature.to_base64(),
            request_type: "waitForLocalExecution".to_owned(),
        };
        let (url, body) = self
            .send(GasStationRequestKind::ExecuteTx, Some(&request))
            .await?;
        let res: ExecuteTxResponse = decode(&url, &body)?;

        res.effects.ok_or(GasStationError::Response {
            message: res.error,
            gas_station_url: url,
        })
    }
}

impl GasSponsor for GasStation {
    type Error = GasStationError;
    type Reservation = u64;

    async fn reserve_gas(
        &self,
        transaction: &Transaction,
    ) -> Result<(Self::Reservation, SponsoredGas), Self::Error> {
        let Transaction::V1(v1) = transaction else {
            unimplemented!("a new Transaction enum variant was added and needs to be handled")
        };
        let GasReservation {
            sponsor_address,
            reservation_id,
            gas_coins,
        } = self.reserve(v1.gas_payment.budget).await?;

        let gas = SponsoredGas {
            owner: sponsor_address,
            objects: gas_coins
                .into_iter()
                .map(|obj_ref| ObjectReference {
                    object_id: obj_ref.object_id,
                    version: Version::from_u64(obj_ref.version),
                    digest: obj_ref.digest,
                })
                .collect(),
        };

        Ok((reservation_id, gas))
    }

    async fn execute_reserved(
        &self,
        reservation: Self::Reservation,
        transaction: &Transaction,
        signature: &UserSignature,
    ) -> Result<TransactionDigest, Self::Error> {
        let effects = self
            .execute_reserved_json(reservation, transaction, signature)
            .await?;

        effects
            .get("transactionDigest")
            .ok_or_else(|| GasStationError::Response {
                message: Some("Missing transaction digest".to_owned()),
                gas_station_url: mask_credentials(&self.url),
            })
            .and_then(|v| {
                TransactionDigest::deserialize(v).map_err(|e| GasStationError::Response {
                    message: Some(e.to_string()),
                    gas_station_url: mask_credentials(&self.url),
                })
            })
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub(crate) enum GasStationRequestKind {
    #[non_exhaustive]
    ReserveGas,
    #[non_exhaustive]
    ExecuteTx,
    Version,
}

impl GasStationRequestKind {
    fn method(&self) -> reqwest::Method {
        match self {
            Self::ReserveGas | Self::ExecuteTx => reqwest::Method::POST,
            Self::Version => reqwest::Method::GET,
        }
    }

    const fn as_path(&self) -> &str {
        match self {
            Self::ReserveGas => "v1/reserve_gas",
            Self::ExecuteTx => "v1/execute_tx",
            Self::Version => "version",
        }
    }

    /// The URL of this request to a station reachable at `base`.
    fn url(&self, base: &Url) -> Result<Url, <Url as FromStr>::Err> {
        let mut base = base.clone();
        if !base.path().ends_with('/') {
            base.set_path(&format!("{}/", base.path()));
        }
        let mut url = base.join(self.as_path())?;
        url.set_query(base.query());
        Ok(url)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_keep_the_base_path() {
        for (base, expected) in [
            ("http://0.0.0.0:9527", "http://0.0.0.0:9527/v1/reserve_gas"),
            ("http://0.0.0.0:9527/", "http://0.0.0.0:9527/v1/reserve_gas"),
            (
                "https://example.com/gas",
                "https://example.com/gas/v1/reserve_gas",
            ),
            (
                "https://example.com/gas/",
                "https://example.com/gas/v1/reserve_gas",
            ),
            (
                "https://example.com/gas?key=abc",
                "https://example.com/gas/v1/reserve_gas?key=abc",
            ),
        ] {
            let url = GasStationRequestKind::ReserveGas
                .url(&base.parse().unwrap())
                .unwrap();
            assert_eq!(url.as_str(), expected, "base {base}");
        }
    }

    /// Without an installed provider, building a `reqwest` client with `rustls-no-provider` panics,
    /// so this covers the station installing one.
    #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc"))]
    #[test]
    fn default_client_builds_without_an_installed_provider() {
        GasStation::new("https://example.com/gas".parse().unwrap());
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod credential_tests {
    use reqwest::header::AUTHORIZATION;

    use super::*;

    /// Building the station's HTTP client needs a crypto provider when the workspace enables
    /// `rustls-no-provider`.
    fn station_builder() -> GasStationBuilder {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        GasStation::builder(
            "http://user:url-secret@127.0.0.1:1?key=query-secret"
                .parse()
                .unwrap(),
        )
    }

    #[test]
    fn debug_hides_credentials() {
        let builder = station_builder()
            .header(
                AUTHORIZATION,
                HeaderValue::from_static("Bearer header-secret"),
            )
            .headers([(
                HeaderName::from_static("x-api-key"),
                HeaderValue::from_static("header-secret"),
            )]);
        let debug = format!("{builder:?}");
        assert!(debug.contains(r#"username: "omitted""#), "{debug}");
        assert!(debug.contains(r#"password: Some("omitted")"#), "{debug}");
        assert!(!debug.contains("secret"), "{debug}");

        let debug = format!("{:?}", builder.build());
        assert!(debug.contains(r#"username: "omitted""#), "{debug}");
        assert!(!debug.contains("secret"), "{debug}");

        let debug = format!(
            "{:?}",
            GasStation::builder("http://127.0.0.1:1".parse().unwrap())
        );
        assert!(!debug.contains("omitted"), "{debug}");
    }

    #[tokio::test]
    async fn errors_hide_url_credentials() {
        // Nothing listens on port 1, so the request fails.
        let err = station_builder()
            .build()
            .gas_station_version()
            .await
            .unwrap_err();
        assert!(matches!(err, GasStationError::Request { .. }), "{err:?}");
        let display = err.to_string();
        assert!(display.contains("omitted:omitted@127.0.0.1"), "{display}");
        assert!(display.contains("key=omitted"), "{display}");
        assert!(!display.contains("secret"), "{display}");
        let debug = format!("{err:?}");
        assert!(!debug.contains("secret"), "{debug}");
    }

    #[derive(Clone, Default)]
    struct Logs(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Logs {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn logs_hide_credentials() {
        let logs = Logs::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        // Nothing listens on port 1, so the request fails.
        let station = station_builder()
            .header(
                AUTHORIZATION,
                HeaderValue::from_static("Bearer header-secret"),
            )
            .build();
        let request = ReserveGasRequest {
            gas_budget: 1,
            reserve_duration_secs: 1,
        };
        station
            .send(GasStationRequestKind::ReserveGas, Some(&request))
            .await
            .unwrap_err();

        let logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("gas_station_request"), "{logs}");
        assert!(logs.contains("request body"), "{logs}");
        assert!(logs.contains("omitted:omitted@127.0.0.1"), "{logs}");
        assert!(!logs.contains("secret"), "{logs}");
    }
}
