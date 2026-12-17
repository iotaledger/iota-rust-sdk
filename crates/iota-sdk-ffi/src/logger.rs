// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::{
    cell::Cell,
    collections::HashMap,
    fmt::{Debug, Write},
    sync::{
        Arc, Once,
        atomic::{AtomicU8, Ordering},
    },
};

use tracing::{
    Event, Level, Metadata, Subscriber,
    field::{Field, Visit},
    level_filters::LevelFilter,
    span,
    subscriber::Interest,
};
use tracing_subscriber::{Layer, layer::Context, prelude::*, registry::LookupSpan};

use crate::helpers::ThreadSafety;

/// The severity of a log event.
#[derive(Clone, Copy, Debug, Eq, PartialEq, uniffi::Enum)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl From<&Level> for LogLevel {
    fn from(level: &Level) -> Self {
        match *level {
            Level::ERROR => Self::Error,
            Level::WARN => Self::Warn,
            Level::INFO => Self::Info,
            Level::DEBUG => Self::Debug,
            Level::TRACE => Self::Trace,
        }
    }
}

impl From<LogLevel> for LevelFilter {
    fn from(level: LogLevel) -> Self {
        match level {
            LogLevel::Error => Self::ERROR,
            LogLevel::Warn => Self::WARN,
            LogLevel::Info => Self::INFO,
            LogLevel::Debug => Self::DEBUG,
            LogLevel::Trace => Self::TRACE,
        }
    }
}

/// The span an event was emitted in.
#[derive(Clone, Debug, uniffi::Record)]
pub struct LogSpan {
    /// The span's name, such as the RPC or the transaction builder step.
    pub name: String,
    /// The span's fields, formatted as strings.
    pub fields: HashMap<String, String>,
}

/// A log event emitted by the SDK.
#[derive(Clone, Debug, uniffi::Record)]
pub struct LogEvent {
    pub level: LogLevel,
    /// The module path of the code that emitted the event, such as
    /// `iota_sdk_grpc_client`.
    pub target: String,
    pub message: String,
    /// The event's fields other than the message, formatted as strings.
    pub fields: HashMap<String, String>,
    /// The spans the event was emitted in, outermost first.
    pub spans: Vec<LogSpan>,
}

/// Error a `Logger` fails to handle an event with. The SDK drops the event and
/// carries on with the call that emitted it.
#[derive(Debug, uniffi::Error)]
#[non_exhaustive]
pub enum LoggerError {
    /// Any failure.
    // Not `message`, which the Kotlin bindings cannot compile: it collides with
    // `Throwable.message`.
    Other { reason: String },
}

impl std::fmt::Display for LoggerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Other { reason } => f.write_str(reason),
        }
    }
}

impl std::error::Error for LoggerError {}

// uniffi reports any other exception a logger throws through this.
impl From<uniffi::UnexpectedUniFFICallbackError> for LoggerError {
    fn from(error: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Other {
            reason: error.reason,
        }
    }
}

/// Receives the SDK's log events. Install one with `set_logger`.
///
/// `log` is called on whichever thread emits the event, so an implementation
/// must be safe to call from any thread and should return quickly. An error
/// or exception from `log` drops that event only, and the logger then receives
/// an error event from target `iota_sdk_ffi::logger` reporting the failure.
#[uniffi::export(with_foreign)]
pub trait Logger: ThreadSafety + Debug {
    fn log(&self, event: LogEvent) -> Result<(), LoggerError>;
}

/// Forwards the SDK's log events at `max_level` and more severe to `logger`,
/// replacing any logger installed before. Passing no logger stops forwarding.
/// Events from the SDK's dependencies are not forwarded.
///
/// If the process already has a global `tracing` subscriber, this does
/// nothing: that subscriber keeps receiving the events and `logger` gets none.
#[uniffi::export]
pub fn set_logger(logger: Option<Arc<dyn Logger>>, max_level: LogLevel) {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::registry().with(ForwardLayer),
        );
    });

    let max_level = match &logger {
        Some(_) => LevelFilter::from(max_level),
        None => LevelFilter::OFF,
    };
    store_logger(logger);
    MAX_LEVEL.store(level_filter_to_u8(max_level), Ordering::Relaxed);
    tracing::callsite::rebuild_interest_cache();
}

/// The most verbose level forwarded to the logger, encoded by `level_filter_to_u8`; 0 forwards
/// nothing.
static MAX_LEVEL: AtomicU8 = AtomicU8::new(0);

/// Encodes a level filter for `MAX_LEVEL`, from 0 for `OFF` up to 5 for `TRACE`.
fn level_filter_to_u8(filter: LevelFilter) -> u8 {
    match filter.into_level() {
        None => 0,
        Some(Level::ERROR) => 1,
        Some(Level::WARN) => 2,
        Some(Level::INFO) => 3,
        Some(Level::DEBUG) => 4,
        Some(Level::TRACE) => 5,
    }
}

/// Decodes the level filter stored in `MAX_LEVEL`.
fn max_level() -> LevelFilter {
    match MAX_LEVEL.load(Ordering::Relaxed) {
        0 => LevelFilter::OFF,
        1 => LevelFilter::ERROR,
        2 => LevelFilter::WARN,
        3 => LevelFilter::INFO,
        4 => LevelFilter::DEBUG,
        _ => LevelFilter::TRACE,
    }
}

/// The installed logger, shared by all threads.
#[cfg(not(target_arch = "wasm32"))]
static LOGGER: std::sync::RwLock<Option<Arc<dyn Logger>>> = std::sync::RwLock::new(None);

/// Replaces the installed logger.
#[cfg(not(target_arch = "wasm32"))]
fn store_logger(logger: Option<Arc<dyn Logger>>) {
    *LOGGER.write().unwrap_or_else(|e| e.into_inner()) = logger;
}

/// Returns the installed logger, if any.
#[cfg(not(target_arch = "wasm32"))]
fn current_logger() -> Option<Arc<dyn Logger>> {
    LOGGER.read().unwrap_or_else(|e| e.into_inner()).clone()
}

#[cfg(target_arch = "wasm32")]
thread_local! {
    /// The installed logger. wasm32 has a single thread, so a thread local holds it.
    static LOGGER: std::cell::RefCell<Option<Arc<dyn Logger>>> = const { std::cell::RefCell::new(None) };
}

/// Replaces the installed logger.
#[cfg(target_arch = "wasm32")]
fn store_logger(logger: Option<Arc<dyn Logger>>) {
    LOGGER.with(|cell| *cell.borrow_mut() = logger);
}

/// Returns the installed logger, if any.
#[cfg(target_arch = "wasm32")]
fn current_logger() -> Option<Arc<dyn Logger>> {
    LOGGER.with(|cell| cell.borrow().clone())
}

thread_local! {
    /// Set while a logger runs, so events the logger itself causes are dropped
    /// instead of recursing.
    static IN_LOGGER: Cell<bool> = const { Cell::new(false) };
}

/// Fields of a span, stored in its extensions.
struct SpanFields(HashMap<String, String>);

/// Collects the fields of an event or span as strings, keeping the event's
/// `message` field apart.
#[derive(Default)]
struct FieldVisitor {
    message: Option<String>,
    fields: HashMap<String, String>,
}

impl FieldVisitor {
    /// Stores `value` as the message or as a field, depending on the field's name.
    fn insert(&mut self, field: &Field, value: String) {
        if field.name() == "message" {
            self.message = Some(value);
        } else {
            self.fields.insert(field.name().to_owned(), value);
        }
    }

    /// Returns the fields of a span, where `message` is an ordinary field.
    fn into_span_fields(mut self) -> HashMap<String, String> {
        if let Some(message) = self.message {
            self.fields.insert("message".to_owned(), message);
        }
        self.fields
    }
}

impl Visit for FieldVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert(field, value.to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.insert(field, format!("{value:?}"));
    }
}

/// A `tracing-subscriber` layer that turns each event at or above `MAX_LEVEL`
/// into a `LogEvent` and passes it to the installed logger. It stores each
/// span's fields in the span's extensions so events can carry them.
struct ForwardLayer;

impl ForwardLayer {
    /// Whether a span or event with this metadata comes from the SDK and passes
    /// `MAX_LEVEL`.
    fn is_enabled(metadata: &Metadata<'_>) -> bool {
        metadata.target().starts_with("iota_sdk") && *metadata.level() <= max_level()
    }
}

impl<S> Layer<S> for ForwardLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        if Self::is_enabled(metadata) {
            Interest::always()
        } else {
            Interest::never()
        }
    }

    fn enabled(&self, metadata: &Metadata<'_>, _ctx: Context<'_, S>) -> bool {
        Self::is_enabled(metadata)
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(max_level())
    }

    fn on_new_span(&self, attrs: &span::Attributes<'_>, id: &span::Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        let mut visitor = FieldVisitor::default();
        attrs.record(&mut visitor);
        span.extensions_mut()
            .insert(SpanFields(visitor.into_span_fields()));
    }

    fn on_record(&self, id: &span::Id, values: &span::Record<'_>, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        let mut visitor = FieldVisitor::default();
        values.record(&mut visitor);
        let mut extensions = span.extensions_mut();
        if let Some(SpanFields(fields)) = extensions.get_mut::<SpanFields>() {
            fields.extend(visitor.into_span_fields());
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        if IN_LOGGER.with(Cell::get) {
            return;
        }
        let Some(logger) = current_logger() else {
            return;
        };

        let metadata = event.metadata();
        let mut visitor = FieldVisitor::default();
        event.record(&mut visitor);
        let spans = ctx
            .event_scope(event)
            .map(|scope| {
                scope
                    .from_root()
                    .map(|span| LogSpan {
                        name: span.name().to_owned(),
                        fields: span
                            .extensions()
                            .get::<SpanFields>()
                            .map(|SpanFields(fields)| fields.clone())
                            .unwrap_or_default(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let event = LogEvent {
            level: metadata.level().into(),
            target: metadata.target().to_owned(),
            message: visitor.message.unwrap_or_default(),
            fields: visitor.fields,
            spans,
        };

        let _guard = InLoggerGuard::enter();
        forward(logger.as_ref(), event);
    }
}

/// Passes `event` to `logger`. If the logger fails, passes it one error event
/// reporting the failure, and drops that event's own failure.
fn forward(logger: &dyn Logger, event: LogEvent) {
    let level = event.level;
    let target = event.target.clone();
    let message = event.message.clone();
    let Err(error) = logger.log(event) else {
        return;
    };
    let _ = logger.log(LogEvent {
        level: LogLevel::Error,
        target: module_path!().to_owned(),
        message: format!("Logger failed: {error}"),
        fields: HashMap::from([
            ("event.level".to_owned(), format!("{level:?}")),
            ("event.target".to_owned(), target),
            ("event.message".to_owned(), message),
        ]),
        spans: Vec::new(),
    });
}

/// Sets `IN_LOGGER` while alive and clears it on drop, including when the
/// logger panics.
struct InLoggerGuard;

impl InLoggerGuard {
    fn enter() -> Self {
        IN_LOGGER.with(|flag| flag.set(true));
        Self
    }
}

impl Drop for InLoggerGuard {
    fn drop(&mut self) {
        IN_LOGGER.with(|flag| flag.set(false));
    }
}

/// Returns a `Logger` that writes each event as one line to stderr, or on WASM
/// to the JS console method matching the event's level.
#[uniffi::export]
pub fn console_logger() -> Arc<dyn Logger> {
    Arc::new(ConsoleLogger)
}

#[derive(Debug)]
struct ConsoleLogger;

impl Logger for ConsoleLogger {
    fn log(&self, event: LogEvent) -> Result<(), LoggerError> {
        write_line(event.level, &format_line(&event));
        Ok(())
    }
}

fn format_line(event: &LogEvent) -> String {
    let mut line = format!(
        "{} {}: {}",
        level_name(event.level),
        event.target,
        event.message
    );
    if !event.fields.is_empty() {
        line.push(' ');
        write_fields(&mut line, &event.fields);
    }
    for span in &event.spans {
        let _ = write!(line, " {}{{", span.name);
        write_fields(&mut line, &span.fields);
        line.push('}');
    }
    line
}

fn write_fields(line: &mut String, fields: &HashMap<String, String>) {
    let mut fields: Vec<_> = fields.iter().collect();
    fields.sort();
    for (i, (key, value)) in fields.into_iter().enumerate() {
        if i > 0 {
            line.push(' ');
        }
        let _ = write!(line, "{key}={value}");
    }
}

fn level_name(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Error => "ERROR",
        LogLevel::Warn => "WARN",
        LogLevel::Info => "INFO",
        LogLevel::Debug => "DEBUG",
        LogLevel::Trace => "TRACE",
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn write_line(_level: LogLevel, line: &str) {
    use std::io::Write as _;

    let _ = writeln!(std::io::stderr(), "{line}");
}

// std's stderr on wasm32-unknown-unknown discards what is written.
#[cfg(target_arch = "wasm32")]
fn write_line(level: LogLevel, line: &str) {
    match level {
        LogLevel::Error => console::error(line),
        LogLevel::Warn => console::warn(line),
        LogLevel::Info => console::info(line),
        LogLevel::Debug | LogLevel::Trace => console::debug(line),
    }
}

#[cfg(target_arch = "wasm32")]
mod console {
    use wasm_bindgen::prelude::wasm_bindgen;

    #[wasm_bindgen]
    unsafe extern "C" {
        #[wasm_bindgen(js_namespace = console)]
        pub fn error(line: &str);
        #[wasm_bindgen(js_namespace = console)]
        pub fn warn(line: &str);
        #[wasm_bindgen(js_namespace = console)]
        pub fn info(line: &str);
        #[wasm_bindgen(js_namespace = console)]
        pub fn debug(line: &str);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[derive(Debug, Default)]
    struct Recorder(Mutex<Vec<LogEvent>>);

    impl Logger for Recorder {
        fn log(&self, event: LogEvent) -> Result<(), LoggerError> {
            self.0.lock().unwrap().push(event);
            Ok(())
        }
    }

    #[test]
    fn forwards_filters_and_clears() {
        let recorder = Arc::new(Recorder::default());
        set_logger(Some(recorder.clone()), LogLevel::Debug);

        let outer = tracing::debug_span!("wait", digest = "abc");
        let inner = tracing::debug_span!(
            parent: &outer,
            "request",
            rpc.method = "GetObject",
            message = "hello"
        );
        inner.in_scope(|| {
            tracing::debug!(elapsed_ms = 3, "done");
            tracing::trace!("dropped");
            tracing::error!(target: "h2::proto", "not from the sdk");
        });

        {
            let events = recorder.0.lock().unwrap();
            assert_eq!(events.len(), 1);
            let event = &events[0];
            assert_eq!(event.level, LogLevel::Debug);
            assert_eq!(event.message, "done");
            assert_eq!(event.fields["elapsed_ms"], "3");
            assert_eq!(event.spans.len(), 2);
            assert_eq!(event.spans[0].name, "wait");
            assert_eq!(event.spans[0].fields["digest"], "abc");
            assert_eq!(event.spans[1].name, "request");
            assert_eq!(event.spans[1].fields["rpc.method"], "GetObject");
            assert_eq!(event.spans[1].fields["message"], "hello");
        }

        set_logger(None, LogLevel::Trace);
        tracing::error!("not forwarded");
        assert_eq!(recorder.0.lock().unwrap().len(), 1);

        let recorder = Arc::new(Recorder::default());
        set_logger(Some(recorder.clone()), LogLevel::Info);
        emit_debug();
        assert_eq!(recorder.0.lock().unwrap().len(), 0);

        set_logger(Some(recorder.clone()), LogLevel::Debug);
        emit_debug();
        assert_eq!(recorder.0.lock().unwrap().len(), 1);

        set_logger(Some(recorder.clone()), LogLevel::Info);
        emit_debug();
        assert_eq!(recorder.0.lock().unwrap().len(), 1);
    }

    /// One callsite, so the test hits it again after a level change.
    fn emit_debug() {
        tracing::debug!("from one callsite");
    }

    /// Rejects events whose message is `"bad"` and records the rest.
    #[derive(Debug, Default)]
    struct Picky(Recorder);

    impl Logger for Picky {
        fn log(&self, event: LogEvent) -> Result<(), LoggerError> {
            if event.message == "bad" {
                return Err(LoggerError::Other {
                    reason: "cannot format".to_owned(),
                });
            }
            self.0.log(event)
        }
    }

    fn event(level: LogLevel, message: &str) -> LogEvent {
        LogEvent {
            level,
            target: "iota_sdk_test".to_owned(),
            message: message.to_owned(),
            fields: HashMap::new(),
            spans: Vec::new(),
        }
    }

    #[test]
    fn console_logger_formats_one_line() {
        let mut logged = event(LogLevel::Debug, "ok");
        logged.fields = HashMap::from([
            ("elapsed_ms".to_owned(), "1".to_owned()),
            ("attempt".to_owned(), "9".to_owned()),
        ]);
        logged.spans = vec![
            LogSpan {
                name: "wait".to_owned(),
                fields: HashMap::new(),
            },
            LogSpan {
                name: "request".to_owned(),
                fields: HashMap::from([
                    ("url".to_owned(), "a".to_owned()),
                    ("method".to_owned(), "z".to_owned()),
                ]),
            },
        ];
        assert_eq!(
            format_line(&logged),
            "DEBUG iota_sdk_test: ok attempt=9 elapsed_ms=1 wait{} request{method=z url=a}"
        );
        for (level, line) in [
            (LogLevel::Error, "ERROR iota_sdk_test: bare"),
            (LogLevel::Warn, "WARN iota_sdk_test: bare"),
            (LogLevel::Info, "INFO iota_sdk_test: bare"),
            (LogLevel::Debug, "DEBUG iota_sdk_test: bare"),
            (LogLevel::Trace, "TRACE iota_sdk_test: bare"),
        ] {
            assert_eq!(format_line(&event(level, "bare")), line);
        }
    }

    #[test]
    fn reports_logger_failure_to_the_logger() {
        let logger = Picky::default();
        forward(&logger, event(LogLevel::Info, "bad"));
        forward(&logger, event(LogLevel::Info, "good"));

        let events = logger.0.0.lock().unwrap();
        assert_eq!(events.len(), 2);
        let report = &events[0];
        assert_eq!(report.level, LogLevel::Error);
        assert_eq!(report.target, "iota_sdk_ffi::logger");
        assert_eq!(report.message, "Logger failed: cannot format");
        assert_eq!(report.fields["event.level"], "Info");
        assert_eq!(report.fields["event.target"], "iota_sdk_test");
        assert_eq!(report.fields["event.message"], "bad");
        assert_eq!(events[1].message, "good");
    }
}
