// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Running build steps and gas station requests in tracing spans.

use std::fmt::Display;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;

use tracing::Instrument;

/// `std::time::Instant` panics on wasm32, so the wall clock stands in for it.
#[cfg(target_arch = "wasm32")]
struct Instant(f64);

#[cfg(target_arch = "wasm32")]
impl Instant {
    fn now() -> Self {
        Self(js_sys::Date::now())
    }

    fn elapsed(&self) -> std::time::Duration {
        std::time::Duration::from_secs_f64((js_sys::Date::now() - self.0).max(0.0) / 1000.0)
    }
}

/// Run `step` in `span` and log a DEBUG event when it completes.
pub(crate) async fn in_span<T, E: Display>(
    span: tracing::Span,
    step: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    async {
        let start = Instant::now();
        let result = step.await;
        let elapsed_ms = start.elapsed().as_millis() as u64;
        match &result {
            Ok(_) => tracing::debug!(elapsed_ms, "ok"),
            Err(error) => tracing::debug!(elapsed_ms, %error, "failed"),
        }
        result
    }
    .instrument(span)
    .await
}
