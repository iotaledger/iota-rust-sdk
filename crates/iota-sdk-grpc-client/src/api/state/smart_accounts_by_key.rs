// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! High-level API for listing the `SmartAccount`s a public key is attached to.
//!
//! # Read Mask
//!
//! Without [`read_mask`](ListSmartAccountsByKeyQuery::read_mask), the default mask is used. Pass
//! an [`OwnedObjectReadMask`] built from an [`OwnedObjectField`] (or any slice/array/vec of
//! fields) to choose the returned fields.
//!
//! [`GrpcClient::smart_account_ids_by_key`] and
//! [`GrpcClient::smart_account_ids_by_multisig_committee`] request only the object IDs.

use iota_grpc_types::{
    proto::TryFromProtoError,
    read_mask_fields::{IntoReadMask, OwnedObjectField, OwnedObjectReadMask},
    v1::{
        bcs::BcsData,
        object::Object,
        state_service::{ListSmartAccountsByKeyRequest, state_service_client::StateServiceClient},
    },
};
use iota_types::{MultisigCommittee, ObjectId, PublicKey, SignatureScheme};

use crate::{
    GrpcClient, InterceptedChannel,
    api::{GrpcError, GrpcResult, define_list_query},
};

define_list_query! {
    /// Builder for listing the `SmartAccount`s a public key is attached to.
    ///
    /// Created by [`GrpcClient::smart_accounts_by_key`]. Await directly for a single page, or call
    /// [`.collect(limit)`](Self::collect) to auto-paginate.
    pub struct ListSmartAccountsByKeyQuery {
        service_client: StateServiceClient<InterceptedChannel>,
        request: ListSmartAccountsByKeyRequest,
        item: Object,
        rpc_method: list_smart_accounts_by_key,
        items_field: smart_accounts,
    }
}

impl ListSmartAccountsByKeyQuery {
    /// Set the field mask controlling the returned fields.
    pub fn read_mask(mut self, read_mask: impl IntoReadMask<OwnedObjectReadMask>) -> Self {
        self.base_request.read_mask = Some(read_mask.into_read_mask().into());
        self
    }
}

define_list_query! {
    /// Builder for listing the object IDs of the `SmartAccount`s a public key is attached to.
    ///
    /// Created by [`GrpcClient::smart_account_ids_by_key`]. Await directly for a single page, or
    /// call [`.collect(limit)`](Self::collect) to auto-paginate.
    pub struct ListSmartAccountIdsByKeyQuery {
        service_client: StateServiceClient<InterceptedChannel>,
        request: ListSmartAccountsByKeyRequest,
        item: ObjectId,
        rpc_method: list_smart_accounts_by_key,
        items_field: smart_accounts,
        map_item: smart_account_id,
    }
}

fn smart_account_id(object: &Object) -> GrpcResult<ObjectId> {
    let id = object
        .reference
        .as_ref()
        .ok_or_else(|| TryFromProtoError::missing(Object::REFERENCE_FIELD.name))?
        .object_identifier()
        .map_err(|e| e.nested(Object::REFERENCE_FIELD.name))?;
    Ok(id)
}

impl GrpcClient {
    /// List the `SmartAccount`s `public_key` is attached to, so a wallet can find accounts whose
    /// address it cannot compute from its keys.
    ///
    /// The node answers from an index, as of its latest indexed checkpoint. Read each returned
    /// account to check that it still holds the key.
    ///
    /// Returns a query builder. Await it directly for a single page (with access to
    /// `next_page_token`), or call `.collect(limit)` to auto-paginate through all results. Choose
    /// the returned fields with [`read_mask`](ListSmartAccountsByKeyQuery::read_mask), and page
    /// with [`page_size`](ListSmartAccountsByKeyQuery::page_size) and
    /// [`page_token`](ListSmartAccountsByKeyQuery::page_token). To get only the object IDs, use
    /// [`smart_account_ids_by_key`](Self::smart_account_ids_by_key).
    ///
    /// # Parameters
    ///
    /// - `public_key` - The public key whose `SmartAccount`s to list.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use iota_sdk_grpc_client::GrpcClient;
    /// # use iota_types::PublicKey;
    /// # async fn example(public_key: PublicKey) -> Result<(), Box<dyn std::error::Error>> {
    /// let client = GrpcClient::new_localnet()?;
    ///
    /// let accounts = client
    ///     .smart_accounts_by_key(&public_key)
    ///     .collect(100)
    ///     .await?;
    /// for account in accounts.body() {
    ///     println!("Account: {account:?}");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn smart_accounts_by_key(&self, public_key: &PublicKey) -> ListSmartAccountsByKeyQuery {
        ListSmartAccountsByKeyQuery::new(
            self.state_service_client(),
            key_request(public_key).with_read_mask(OwnedObjectReadMask::default()),
            self.max_decoding_message_size(),
        )
    }

    /// List the `SmartAccount`s the multisig `committee` is attached to.
    ///
    /// Works like [`smart_accounts_by_key`](Self::smart_accounts_by_key), for an account
    /// controlled by a multisig committee instead of a single public key.
    ///
    /// The node matches the committee's exact BCS encoding, so `committee` must have the same
    /// members in the same order, with the same weights and threshold, as the committee attached
    /// to the account. A committee that differs in any of these returns no accounts.
    ///
    /// # Errors
    ///
    /// Returns an error if `committee` cannot be BCS-encoded.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use iota_sdk_grpc_client::GrpcClient;
    /// # use iota_types::MultisigCommittee;
    /// # async fn example(committee: MultisigCommittee) -> Result<(), Box<dyn std::error::Error>> {
    /// let client = GrpcClient::new_localnet()?;
    ///
    /// let accounts = client
    ///     .smart_accounts_by_multisig_committee(&committee)?
    ///     .collect(100)
    ///     .await?;
    /// for account in accounts.body() {
    ///     println!("Account: {account:?}");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn smart_accounts_by_multisig_committee(
        &self,
        committee: &MultisigCommittee,
    ) -> GrpcResult<ListSmartAccountsByKeyQuery> {
        Ok(ListSmartAccountsByKeyQuery::new(
            self.state_service_client(),
            committee_request(committee)?.with_read_mask(OwnedObjectReadMask::default()),
            self.max_decoding_message_size(),
        ))
    }

    /// List the object IDs of the `SmartAccount`s `public_key` is attached to.
    ///
    /// Works like [`smart_accounts_by_key`](Self::smart_accounts_by_key), but requests and returns
    /// only the object IDs.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use iota_sdk_grpc_client::GrpcClient;
    /// # use iota_types::PublicKey;
    /// # async fn example(public_key: PublicKey) -> Result<(), Box<dyn std::error::Error>> {
    /// let client = GrpcClient::new_localnet()?;
    ///
    /// let account_ids = client
    ///     .smart_account_ids_by_key(&public_key)
    ///     .collect(100)
    ///     .await?;
    /// for id in account_ids.body() {
    ///     println!("Account: {id}");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn smart_account_ids_by_key(
        &self,
        public_key: &PublicKey,
    ) -> ListSmartAccountIdsByKeyQuery {
        ListSmartAccountIdsByKeyQuery::new(
            self.state_service_client(),
            key_request(public_key).with_read_mask(object_id_read_mask()),
            self.max_decoding_message_size(),
        )
    }

    /// List the object IDs of the `SmartAccount`s the multisig `committee` is attached to.
    ///
    /// Works like [`smart_account_ids_by_key`](Self::smart_account_ids_by_key), for an account
    /// controlled by a multisig committee instead of a single public key.
    ///
    /// The node matches the committee's exact BCS encoding, so `committee` must have the same
    /// members in the same order, with the same weights and threshold, as the committee attached
    /// to the account. A committee that differs in any of these returns no accounts.
    ///
    /// # Errors
    ///
    /// Returns an error if `committee` cannot be BCS-encoded.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use iota_sdk_grpc_client::GrpcClient;
    /// # use iota_types::MultisigCommittee;
    /// # async fn example(committee: MultisigCommittee) -> Result<(), Box<dyn std::error::Error>> {
    /// let client = GrpcClient::new_localnet()?;
    ///
    /// let account_ids = client
    ///     .smart_account_ids_by_multisig_committee(&committee)?
    ///     .collect(100)
    ///     .await?;
    /// for id in account_ids.body() {
    ///     println!("Account: {id}");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn smart_account_ids_by_multisig_committee(
        &self,
        committee: &MultisigCommittee,
    ) -> GrpcResult<ListSmartAccountIdsByKeyQuery> {
        Ok(ListSmartAccountIdsByKeyQuery::new(
            self.state_service_client(),
            committee_request(committee)?.with_read_mask(object_id_read_mask()),
            self.max_decoding_message_size(),
        ))
    }
}

fn object_id_read_mask() -> OwnedObjectReadMask {
    OwnedObjectField::REFERENCE_OBJECT_ID.into_read_mask()
}

fn key_request(public_key: &PublicKey) -> ListSmartAccountsByKeyRequest {
    request(public_key.scheme(), public_key.as_ref().to_vec())
}

fn committee_request(committee: &MultisigCommittee) -> GrpcResult<ListSmartAccountsByKeyRequest> {
    let committee = BcsData::serialize(committee)
        .map_err(|e| GrpcError::from(TryFromProtoError::invalid("committee", e)))?;
    Ok(request(SignatureScheme::Multisig, committee.into()))
}

fn request(scheme: SignatureScheme, public_key: Vec<u8>) -> ListSmartAccountsByKeyRequest {
    ListSmartAccountsByKeyRequest::default()
        .with_scheme(scheme.to_u8().into())
        .with_public_key(public_key)
}

#[cfg(test)]
mod tests {
    use iota_grpc_types::{
        read_mask_fields::{OwnedObjectField, OwnedObjectReadMask},
        v1::{
            bcs::BcsData,
            object::Object,
            types::{ObjectId as ProtoObjectId, ObjectReference as ProtoObjectReference},
        },
    };
    use iota_types::{
        Ed25519PublicKey, MultisigCommittee, MultisigMember, ObjectId, PublicKey, SignatureScheme,
    };

    use super::smart_account_id;
    use crate::GrpcClient;

    #[tokio::test]
    async fn smart_accounts_by_key_sends_the_scheme_flag_and_the_key_bytes() {
        let client = GrpcClient::new("http://localhost")
            .unwrap()
            .with_max_decoding_message_size(1024);
        let key = Ed25519PublicKey::new([7; 32]);
        let (_, request) = client
            .smart_accounts_by_key(&PublicKey::Ed25519(key))
            .read_mask(OwnedObjectField::BCS)
            .page_size(10)
            .page_token(prost::bytes::Bytes::from_static(b"next"))
            .into_request();
        assert_eq!(
            request.scheme,
            Some(SignatureScheme::Ed25519.to_u8().into())
        );
        assert_eq!(request.public_key.as_deref(), Some(&[7; 32][..]));
        assert_eq!(
            request.read_mask,
            Some(OwnedObjectReadMask::from(OwnedObjectField::BCS).into())
        );
        assert_eq!(request.page_size, Some(10));
        assert_eq!(request.page_token.as_deref(), Some(&b"next"[..]));
        assert_eq!(request.max_message_size_bytes, Some(1024));
    }

    #[tokio::test]
    async fn smart_accounts_by_key_defaults_to_the_owned_object_mask() {
        let client = GrpcClient::new("http://localhost").unwrap();
        let key = Ed25519PublicKey::new([7; 32]);
        let query = client.smart_accounts_by_key(&PublicKey::Ed25519(key));
        assert_eq!(
            query.base_request.read_mask,
            Some(OwnedObjectReadMask::default().into())
        );
        assert_eq!(query.page_size, None);
        assert_eq!(query.page_token, None);
    }

    #[tokio::test]
    async fn smart_accounts_by_multisig_committee_sends_the_bcs_encoded_committee() {
        let client = GrpcClient::new("http://localhost").unwrap();
        let committee = committee();
        let (_, request) = client
            .smart_accounts_by_multisig_committee(&committee)
            .unwrap()
            .into_request();
        assert_eq!(
            request.scheme,
            Some(SignatureScheme::Multisig.to_u8().into())
        );
        assert_eq!(
            request.public_key.map(Vec::from),
            Some(BcsData::serialize(&committee).unwrap().into())
        );
        assert_eq!(
            request.read_mask,
            Some(OwnedObjectReadMask::default().into())
        );
    }

    #[tokio::test]
    async fn smart_account_ids_by_key_requests_only_the_object_id() {
        let client = GrpcClient::new("http://localhost")
            .unwrap()
            .with_max_decoding_message_size(1024);
        let key = Ed25519PublicKey::new([7; 32]);
        let (_, request) = client
            .smart_account_ids_by_key(&PublicKey::Ed25519(key))
            .page_size(10)
            .page_token(prost::bytes::Bytes::from_static(b"next"))
            .into_request();
        assert_eq!(
            request.scheme,
            Some(SignatureScheme::Ed25519.to_u8().into())
        );
        assert_eq!(request.public_key.as_deref(), Some(&[7; 32][..]));
        assert_eq!(
            request.read_mask,
            Some(OwnedObjectReadMask::from(OwnedObjectField::REFERENCE_OBJECT_ID).into())
        );
        assert_eq!(request.page_size, Some(10));
        assert_eq!(request.page_token.as_deref(), Some(&b"next"[..]));
        assert_eq!(request.max_message_size_bytes, Some(1024));
    }

    #[tokio::test]
    async fn smart_account_ids_by_multisig_committee_requests_only_the_object_id() {
        let client = GrpcClient::new("http://localhost").unwrap();
        let committee = committee();
        let (_, request) = client
            .smart_account_ids_by_multisig_committee(&committee)
            .unwrap()
            .into_request();
        assert_eq!(
            request.scheme,
            Some(SignatureScheme::Multisig.to_u8().into())
        );
        assert_eq!(
            request.public_key.map(Vec::from),
            Some(BcsData::serialize(&committee).unwrap().into())
        );
        assert_eq!(
            request.read_mask,
            Some(OwnedObjectReadMask::from(OwnedObjectField::REFERENCE_OBJECT_ID).into())
        );
    }

    #[test]
    fn smart_account_id_reads_the_object_id_from_the_reference() {
        let id = ObjectId::new([9; 32]);
        let mut object = Object::default();
        object.reference =
            Some(ProtoObjectReference::default().with_object_id(ProtoObjectId::from(id)));
        assert_eq!(smart_account_id(&object).unwrap(), id);
    }

    #[test]
    fn smart_account_id_fails_without_a_reference() {
        assert!(smart_account_id(&Object::default()).is_err());
    }

    fn committee() -> MultisigCommittee {
        MultisigCommittee::new(
            vec![MultisigMember::new(Ed25519PublicKey::new([7; 32]), 1)],
            1,
        )
        .unwrap()
    }
}
