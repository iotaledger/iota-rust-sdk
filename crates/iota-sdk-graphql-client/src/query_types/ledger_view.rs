// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use crate::query_types::schema;

// ===========================================================================
// Ledger View Query
// ===========================================================================

#[derive(cynic::QueryFragment, Debug)]
#[cynic(schema = "rpc", graphql_type = "Query")]
pub(crate) struct LedgerViewQueryFragment {
    pub ledger_view: LedgerViewFragment,
}

#[derive(cynic::QueryFragment, Debug)]
#[cynic(schema = "rpc", graphql_type = "LedgerView")]
pub(crate) struct LedgerViewFragment {
    pub kind: LedgerViewKind,
    pub min: Option<CheckpointNumber>,
    pub max: Option<CheckpointNumber>,
}

#[derive(cynic::QueryFragment, Debug)]
#[cynic(schema = "rpc", graphql_type = "Checkpoint")]
pub(crate) struct CheckpointNumber {
    pub sequence_number: u64,
}

impl From<LedgerViewFragment> for LedgerView {
    fn from(view: LedgerViewFragment) -> Self {
        Self {
            kind: view.kind,
            min: view.min.map(|c| c.sequence_number),
            max: view.max.map(|c| c.sequence_number),
        }
    }
}

// ===========================================================================
// Ledger View Types
// ===========================================================================

/// View on the ledger that object queries (objects, coins, balances, dynamic fields and name
/// registrations) read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct LedgerView {
    /// Whether the view is live or consistent.
    pub kind: LedgerViewKind,
    /// The sequence number of the lowest checkpoint of a consistent view, or `None` for a live
    /// view.
    pub min: Option<u64>,
    /// The sequence number of the latest fully indexed checkpoint when the view is live, or of the
    /// highest checkpoint of a consistent view.
    pub max: Option<u64>,
}

/// The kind of a view on the ledger.
#[derive(Clone, Copy, cynic::Enum, Debug, Eq, Hash, PartialEq)]
#[cynic(
    schema = "rpc",
    graphql_type = "LedgerViewKind",
    rename_all = "SCREAMING_SNAKE_CASE"
)]
#[non_exhaustive]
pub enum LedgerViewKind {
    /// Reads the latest state of objects, so consecutive pages of results might not reflect the
    /// same state of the ledger.
    Live,
    /// Reads a pinned snapshot of objects at any checkpoint from `min` to `max`.
    Consistent,
}
