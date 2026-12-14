// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

pub(crate) trait SetIfSome: Sized {
    fn set_if_some<T>(self, value: Option<T>, set: impl FnOnce(Self, T) -> Self) -> Self {
        match value {
            Some(value) => set(self, value),
            None => self,
        }
    }
}

impl<Q> SetIfSome for Q {}

// Supertrait for foreign-implementable traits that requires Send+Sync everywhere except wasm32,
// where uniffi's `wasm-unstable-single-threaded` feature doesn't generate them for callback
// handlers.
#[cfg(not(target_arch = "wasm32"))]
pub trait ThreadSafety: Send + Sync {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + Sync> ThreadSafety for T {}
#[cfg(target_arch = "wasm32")]
pub trait ThreadSafety {}
#[cfg(target_arch = "wasm32")]
impl<T> ThreadSafety for T {}
