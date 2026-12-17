// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! High-level API for StateService operations.
//!
//! Provides ergonomic methods for querying owned objects, dynamic fields, coin information, and the
//! smart accounts of a public key.

pub mod coin_info;
pub mod coins;
pub mod dynamic_fields;
#[cfg(feature = "move-types")]
pub mod move_objects;
pub mod owned_objects;
pub mod smart_accounts_by_key;
