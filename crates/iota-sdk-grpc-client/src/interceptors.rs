// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

/// Interceptor used to add additional headers to a Request
///
/// `Debug` prints only the header names.
#[derive(Clone, Default)]
pub struct HeadersInterceptor {
    headers: tonic::metadata::MetadataMap,
}

// Values added through `headers_mut` are not marked sensitive.
impl std::fmt::Debug for HeadersInterceptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names = self
            .headers
            .as_ref()
            .keys()
            .map(http::HeaderName::as_str)
            .collect::<Vec<_>>();
        f.debug_struct("HeadersInterceptor")
            .field("header_names", &names)
            .finish()
    }
}

impl HeadersInterceptor {
    /// Create a new, empty `HeadersInterceptor`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return reference to the internal `MetadataMap`.
    pub fn headers(&self) -> &tonic::metadata::MetadataMap {
        &self.headers
    }

    /// Get mutable access to the internal `MetadataMap` for modification.
    pub fn headers_mut(&mut self) -> &mut tonic::metadata::MetadataMap {
        &mut self.headers
    }

    /// Enable HTTP basic authentication with a username and optional password.
    pub fn basic_auth<U, P>(&mut self, username: U, password: Option<P>)
    where
        U: std::fmt::Display,
        P: std::fmt::Display,
    {
        use std::io::Write;

        use base64::{prelude::BASE64_STANDARD, write::EncoderWriter};

        let mut buf = b"Basic ".to_vec();
        {
            let mut encoder = EncoderWriter::new(&mut buf, &BASE64_STANDARD);
            let _ = write!(encoder, "{username}:");
            if let Some(password) = password {
                let _ = write!(encoder, "{password}");
            }
        }
        let mut header = tonic::metadata::MetadataValue::try_from(buf)
            .expect("base64 is always valid HeaderValue");
        header.set_sensitive(true);

        self.headers
            .insert(http::header::AUTHORIZATION.as_str(), header);
    }

    /// Enable HTTP bearer authentication.
    ///
    /// Returns an error if the token contains characters that are invalid in HTTP header values
    /// (e.g. control characters).
    pub fn bearer_auth<T>(
        &mut self,
        token: T,
    ) -> Result<(), tonic::metadata::errors::InvalidMetadataValue>
    where
        T: std::fmt::Display,
    {
        let header_value = format!("Bearer {token}");
        let mut header = tonic::metadata::MetadataValue::try_from(header_value)?;
        header.set_sensitive(true);

        self.headers
            .insert(http::header::AUTHORIZATION.as_str(), header);
        Ok(())
    }
}

impl tonic::service::Interceptor for &HeadersInterceptor {
    fn call(
        &mut self,
        mut request: tonic::Request<()>,
    ) -> std::result::Result<tonic::Request<()>, tonic::Status> {
        if let Some(method) = request.extensions().get::<tonic::GrpcMethod<'static>>() {
            crate::api::record_rpc(method);
        }
        if !self.headers.is_empty() {
            let mut headers = self.headers.clone().into_headers();
            for value in headers.values_mut() {
                value.set_sensitive(true);
            }
            request.metadata_mut().as_mut().extend(headers);
        }
        Ok(request)
    }
}

impl tonic::service::Interceptor for HeadersInterceptor {
    fn call(
        &mut self,
        request: tonic::Request<()>,
    ) -> std::result::Result<tonic::Request<()>, tonic::Status> {
        (&*self).call(request)
    }
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, prelude::BASE64_STANDARD};
    use tonic::service::Interceptor as _;

    use super::*;

    fn intercepted_authorization(mut interceptor: HeadersInterceptor) -> String {
        let request = interceptor
            .call(tonic::Request::new(()))
            .expect("interceptor should not fail");
        request
            .metadata()
            .get(http::header::AUTHORIZATION.as_str())
            .expect("authorization header should be set")
            .to_str()
            .expect("authorization header should be valid ASCII")
            .to_string()
    }

    #[test]
    fn debug_prints_only_header_names() {
        let mut interceptor = HeadersInterceptor::new();
        interceptor
            .headers_mut()
            .insert("x-api-key", "header-secret".parse().unwrap());

        let debug = format!("{interceptor:?}");
        assert!(debug.contains("x-api-key"), "{debug}");
        assert!(!debug.contains("header-secret"), "{debug}");
    }

    #[test]
    fn call_hides_header_values_in_request_debug() {
        let mut interceptor = HeadersInterceptor::new();
        interceptor
            .headers_mut()
            .insert("x-api-key", "header-secret".parse().unwrap());

        let request = interceptor.call(tonic::Request::new(())).unwrap();
        let debug = format!("{:?}", request.metadata());
        assert!(debug.contains("x-api-key"), "{debug}");
        assert!(!debug.contains("header-secret"), "{debug}");
    }

    #[test]
    fn basic_auth_sets_authorization_header() {
        let mut interceptor = HeadersInterceptor::new();
        interceptor.basic_auth("alice", Some("hunter2"));

        let header = intercepted_authorization(interceptor);
        let encoded = header
            .strip_prefix("Basic ")
            .expect("basic auth header should start with 'Basic '");
        let decoded = BASE64_STANDARD
            .decode(encoded)
            .expect("payload should be valid base64");
        assert_eq!(decoded, b"alice:hunter2");
    }

    #[test]
    fn basic_auth_without_password_emits_trailing_colon() {
        let mut interceptor = HeadersInterceptor::new();
        interceptor.basic_auth("alice", None::<&str>);

        let header = intercepted_authorization(interceptor);
        let encoded = header.strip_prefix("Basic ").unwrap();
        let decoded = BASE64_STANDARD.decode(encoded).unwrap();
        assert_eq!(decoded, b"alice:");
    }

    #[test]
    fn bearer_auth_sets_authorization_header() {
        let mut interceptor = HeadersInterceptor::new();
        interceptor
            .bearer_auth("my-token")
            .expect("bearer_auth should succeed");

        let header = intercepted_authorization(interceptor);
        assert_eq!(header, "Bearer my-token");
    }

    #[test]
    fn empty_interceptor_does_not_set_authorization_header() {
        let mut interceptor = HeadersInterceptor::new();
        let request = interceptor.call(tonic::Request::new(())).unwrap();
        assert!(
            request
                .metadata()
                .get(http::header::AUTHORIZATION.as_str())
                .is_none()
        );
    }
}
