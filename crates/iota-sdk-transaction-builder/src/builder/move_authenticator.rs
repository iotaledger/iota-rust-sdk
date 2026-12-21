// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Defines the [`MoveAuthenticator`] builder that represents a call to an authenticator function in
//! move which can authorize a transaction as part of Account Abstraction.

use iota_types::{
    Input, MoveAuthenticator, MoveAuthenticatorV1, ObjectId, ObjectReference, Owner,
    SharedObjectReference, TypeTag,
};

use crate::{
    PTBArgumentList, TransactionBuilderLedgerClient,
    builder::{client::check_object_identity, span::in_span},
    error::TransactionBuilderError,
    types::MoveTypes,
    unresolved::InputKind,
};

/// A function call to authorize a transaction via move.
#[derive(Clone, Debug)]
pub struct MoveAuthenticatorBuilder {
    /// Input objects or primitive values
    call_args: Vec<InputKind>,
    /// Type arguments for the Move authenticate function
    type_args: Vec<TypeTag>,
    /// The account ID, which is the sender of the transaction.
    account_id: ObjectId,
}

impl MoveAuthenticatorBuilder {
    /// Create a new Move Authenticator builder from an account ID, which is the sender of a
    /// transaction that this will be used to authenticate.
    pub fn new(account_id: ObjectId) -> Self {
        Self {
            call_args: Default::default(),
            type_args: Default::default(),
            account_id,
        }
    }

    /// Set the move authenticator call inputs.
    pub fn call_args<I: PTBArgumentList>(mut self, call_args: I) -> Self {
        self.call_args = call_args.inputs();
        self
    }

    /// Set the move authenticator call type parameters.
    pub fn generics<G: MoveTypes>(mut self) -> Self {
        self.type_args = G::type_tags();
        self
    }

    /// Set the move authenticator call type parameters manually.
    pub fn type_args(mut self, tags: impl IntoIterator<Item = TypeTag>) -> Self {
        self.type_args = tags.into_iter().collect();
        self
    }

    /// Resolve this move authenticator builder into a [`MoveAuthenticator`] which can be used to
    /// execute the given transaction.
    pub async fn finish(
        self,
        client: impl TransactionBuilderLedgerClient,
    ) -> Result<MoveAuthenticator, TransactionBuilderError> {
        let span = tracing::debug_span!(
            "move_authenticator",
            account_id = %self.account_id,
            call_args = self.call_args.len(),
        );
        in_span(span, async move {
            let account = client
                .object(self.account_id, None)
                .await
                .map_err(TransactionBuilderError::client)?
                .ok_or_else(|| {
                    TransactionBuilderError::Input(format!("missing account {}", self.account_id))
                })?;
            check_object_identity(self.account_id, &account)?;

            let mut call_args = Vec::new();
            for input in self.call_args {
                call_args.push(match input {
                    InputKind::ImmutableOrOwned(object_id)
                    | InputKind::Input(Input::ImmutableOrOwned(ObjectReference {
                        object_id,
                        ..
                    })) => {
                        let obj = client
                            .object(object_id, None)
                            .await
                            .map_err(TransactionBuilderError::client)?
                            .ok_or_else(|| {
                                TransactionBuilderError::InvalidMoveAuthArg(format!(
                                    "missing object {object_id}"
                                ))
                            })?;
                        check_object_identity(object_id, &obj)?;
                        if !obj.owner().is_immutable() {
                            return Err(TransactionBuilderError::InvalidMoveAuthArg(
                                "call arguments must not be owned".to_owned(),
                            ));
                        }
                        Input::ImmutableOrOwned(obj.object_ref())
                    }
                    InputKind::Shared { object_id, mutable }
                    | InputKind::Input(Input::Shared(SharedObjectReference {
                        object_id,
                        mutable,
                        ..
                    })) => {
                        let obj = client
                            .object(object_id, None)
                            .await
                            .map_err(TransactionBuilderError::client)?
                            .ok_or_else(|| {
                                TransactionBuilderError::InvalidMoveAuthArg(format!(
                                    "missing object {object_id}"
                                ))
                            })?;
                        check_object_identity(object_id, &obj)?;

                        let Owner::Shared(version) = obj.owner() else {
                            return Err(TransactionBuilderError::InvalidMoveAuthArg(format!(
                                "object {object_id} was passed as shared, but is not"
                            )));
                        };

                        Input::Shared(SharedObjectReference {
                            object_id,
                            initial_shared_version: *version,
                            mutable,
                        })
                    }
                    InputKind::Receiving(_) | InputKind::Input(Input::Receiving(_)) => {
                        return Err(TransactionBuilderError::InvalidMoveAuthArg(
                            "call arguments must not be receiving".to_owned(),
                        ));
                    }
                    #[cfg(feature = "unstable")]
                    InputKind::Input(Input::TransactionDependency(_)) => {
                        return Err(TransactionBuilderError::InvalidMoveAuthArg(
                            "call arguments must not be a transaction dependency".to_owned(),
                        ));
                    }
                    InputKind::Input(input) => input,
                })
            }
            let Owner::Shared(version) = account.owner() else {
                return Err(TransactionBuilderError::InvalidMoveAuthAccount(
                    "account must be shared".to_owned(),
                ));
            };
            Ok(MoveAuthenticator::V1(MoveAuthenticatorV1::new(
                call_args,
                self.type_args,
                SharedObjectReference {
                    object_id: account.id(),
                    initial_shared_version: *version,
                    mutable: false,
                },
            )))
        })
        .await
    }
}

#[cfg(all(test, feature = "test-client"))]
mod tests {
    use std::collections::HashMap;

    use iota_types::Version;

    use super::*;
    use crate::{
        Receiving, RecordingClient, Shared, SharedMut, TestClient, test_utils::ScriptedClient,
    };

    /// An object [`TestClient`] reports as shared.
    const ACCOUNT: ObjectId = ObjectId::SYSTEM_STATE;

    fn object_id(seed: u8) -> ObjectId {
        ObjectId::new([seed; ObjectId::LENGTH])
    }

    fn shared(object_id: ObjectId, mutable: bool) -> SharedObjectReference {
        SharedObjectReference {
            object_id,
            initial_shared_version: Version::from_u64(1),
            mutable,
        }
    }

    /// The message of the error a call argument is rejected with.
    async fn rejected_call_arg(
        client: impl TransactionBuilderLedgerClient,
        call_args: impl PTBArgumentList,
    ) -> String {
        let err = MoveAuthenticatorBuilder::new(ACCOUNT)
            .call_args(call_args)
            .finish(client)
            .await
            .unwrap_err();
        assert!(
            matches!(err, TransactionBuilderError::InvalidMoveAuthArg(_)),
            "{err}"
        );
        err.to_string()
    }

    #[tokio::test]
    async fn call_arguments_and_the_account_are_resolved_through_the_client() {
        let immutable = object_id(1);
        let client = ScriptedClient {
            owners: HashMap::from([(immutable, Owner::Immutable)]),
            ..Default::default()
        };
        let immutable_ref = client
            .object(immutable, None)
            .await
            .unwrap()
            .unwrap()
            .object_ref();

        let authenticator = MoveAuthenticatorBuilder::new(ACCOUNT)
            .call_args((immutable, SharedMut(ObjectId::CLOCK), 5u64))
            .generics::<u64>()
            .finish(&client)
            .await
            .unwrap();

        assert_eq!(
            authenticator,
            MoveAuthenticator::V1(MoveAuthenticatorV1::new(
                vec![
                    Input::ImmutableOrOwned(immutable_ref),
                    Input::Shared(shared(ObjectId::CLOCK, true)),
                    Input::Pure(5u64.to_le_bytes().to_vec()),
                ],
                vec![TypeTag::U64],
                shared(ACCOUNT, false),
            ))
        );
    }

    /// The client's answer replaces the version and digest a reference was given with.
    #[tokio::test]
    async fn references_are_refreshed_from_the_client() {
        let immutable = object_id(1);
        let client = ScriptedClient {
            owners: HashMap::from([(immutable, Owner::Immutable)]),
            ..Default::default()
        };
        let current = client
            .object(immutable, None)
            .await
            .unwrap()
            .unwrap()
            .object_ref();
        let stale = ObjectReference::new(
            immutable,
            Version::from_u64(99),
            iota_types::ObjectDigest::ZERO,
        );
        let stale_clock = SharedObjectReference {
            initial_shared_version: Version::from_u64(99),
            ..shared(ObjectId::CLOCK, true)
        };

        let authenticator = MoveAuthenticatorBuilder::new(ACCOUNT)
            .call_args((stale, Input::Shared(stale_clock)))
            .type_args([TypeTag::Bool])
            .finish(&client)
            .await
            .unwrap();

        assert_eq!(
            authenticator,
            MoveAuthenticator::V1(MoveAuthenticatorV1::new(
                vec![
                    Input::ImmutableOrOwned(current),
                    Input::Shared(shared(ObjectId::CLOCK, true)),
                ],
                vec![TypeTag::Bool],
                shared(ACCOUNT, false),
            ))
        );
    }

    #[tokio::test]
    async fn an_owned_call_argument_is_rejected() {
        let message = rejected_call_arg(TestClient, [object_id(1)]).await;
        assert!(message.contains("must not be owned"), "{message}");
    }

    #[tokio::test]
    async fn a_shared_call_argument_naming_an_owned_object_is_rejected() {
        let message = rejected_call_arg(TestClient, [Shared(object_id(1))]).await;
        assert!(
            message.contains("was passed as shared, but is not"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn a_receiving_call_argument_is_rejected() {
        let message = rejected_call_arg(TestClient, [Receiving(object_id(1))]).await;
        assert!(message.contains("must not be receiving"), "{message}");
    }

    #[tokio::test]
    async fn a_call_argument_the_client_does_not_know_is_rejected() {
        let missing = object_id(1);
        let client = RecordingClient {
            missing: vec![missing],
            ..Default::default()
        };
        let expected = format!("missing object {missing}");

        let message = rejected_call_arg(&client, [missing]).await;
        assert!(message.contains(&expected), "{message}");
        let message = rejected_call_arg(&client, [Shared(missing)]).await;
        assert!(message.contains(&expected), "{message}");
    }

    #[tokio::test]
    async fn an_account_the_client_does_not_know_is_rejected() {
        let client = RecordingClient {
            missing: vec![ACCOUNT],
            ..Default::default()
        };

        let err = MoveAuthenticatorBuilder::new(ACCOUNT)
            .finish(client)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, TransactionBuilderError::Input(message)
                if *message == format!("missing account {ACCOUNT}")),
            "{err}"
        );
    }

    #[tokio::test]
    async fn an_account_that_is_not_shared_is_rejected() {
        let err = MoveAuthenticatorBuilder::new(object_id(1))
            .finish(TestClient)
            .await
            .unwrap_err();
        assert!(
            matches!(err, TransactionBuilderError::InvalidMoveAuthAccount(_)),
            "{err}"
        );
    }
}
