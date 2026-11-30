// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! High-level API for listing the accounts a public key is attached to.
//!
//! # Read Mask
//!
//! Without [`read_mask`](ListAccountsByKeyQuery::read_mask), the default mask is used. Pass an
//! [`OwnedObjectReadMask`] built from an
//! [`OwnedObjectField`](iota_grpc_types::read_mask_fields::OwnedObjectField) (or any
//! slice/array/vec of fields) to choose the returned fields.

use iota_grpc_types::{
    proto::TryFromProtoError,
    read_mask_fields::{IntoReadMask, OwnedObjectReadMask},
    v1::{
        bcs::BcsData,
        object::Object,
        state_service::{ListAccountsByKeyRequest, state_service_client::StateServiceClient},
    },
};
use iota_types::{MultisigCommittee, PublicKey, SignatureScheme};

use crate::{
    GrpcClient, InterceptedChannel,
    api::{GrpcError, GrpcResult, define_list_query},
};

define_list_query! {
    /// Builder for listing the accounts a public key is attached to.
    ///
    /// Created by [`GrpcClient::accounts_by_key`]. Await directly for a single page, or call
    /// [`.collect(limit)`](Self::collect) to auto-paginate.
    pub struct ListAccountsByKeyQuery {
        service_client: StateServiceClient<InterceptedChannel>,
        request: ListAccountsByKeyRequest,
        item: Object,
        rpc_method: list_accounts_by_key,
        items_field: accounts,
    }
}

impl ListAccountsByKeyQuery {
    /// Set the field mask controlling the returned fields.
    pub fn read_mask(mut self, read_mask: impl IntoReadMask<OwnedObjectReadMask>) -> Self {
        self.base_request.read_mask = Some(read_mask.into_read_mask().into());
        self
    }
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
    /// the returned fields with [`read_mask`](ListAccountsByKeyQuery::read_mask), and page with
    /// [`page_size`](ListAccountsByKeyQuery::page_size) and
    /// [`page_token`](ListAccountsByKeyQuery::page_token).
    ///
    /// # Parameters
    ///
    /// - `public_key` - The public key whose accounts to list.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use iota_sdk_grpc_client::GrpcClient;
    /// # use iota_types::PublicKey;
    /// # async fn example(public_key: PublicKey) -> Result<(), Box<dyn std::error::Error>> {
    /// let client = GrpcClient::new_localnet()?;
    ///
    /// let accounts = client.accounts_by_key(&public_key).collect(100).await?;
    /// for account in accounts.body() {
    ///     println!("Account: {:?}", account);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn accounts_by_key(&self, public_key: &PublicKey) -> ListAccountsByKeyQuery {
        self.list_accounts_by_key(public_key.scheme(), public_key.as_ref().to_vec())
    }

    /// List the `SmartAccount`s the multisig `committee` is attached to.
    ///
    /// Works like [`accounts_by_key`](Self::accounts_by_key), for an account controlled by a
    /// multisig committee instead of a single public key.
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
    ///     .accounts_by_multisig_committee(&committee)?
    ///     .collect(100)
    ///     .await?;
    /// for account in accounts.body() {
    ///     println!("Account: {:?}", account);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn accounts_by_multisig_committee(
        &self,
        committee: &MultisigCommittee,
    ) -> GrpcResult<ListAccountsByKeyQuery> {
        let committee = BcsData::serialize(committee)
            .map_err(|e| GrpcError::from(TryFromProtoError::invalid("committee", e)))?;
        Ok(self.list_accounts_by_key(SignatureScheme::Multisig, committee.into()))
    }

    fn list_accounts_by_key(
        &self,
        scheme: SignatureScheme,
        public_key: Vec<u8>,
    ) -> ListAccountsByKeyQuery {
        let base_request = ListAccountsByKeyRequest::default()
            .with_scheme(scheme.to_u8().into())
            .with_public_key(public_key)
            .with_read_mask(OwnedObjectReadMask::default());

        ListAccountsByKeyQuery::new(
            self.state_service_client(),
            base_request,
            self.max_decoding_message_size(),
        )
    }
}

#[cfg(test)]
mod tests {
    use iota_grpc_types::{
        read_mask_fields::{OwnedObjectField, OwnedObjectReadMask},
        v1::bcs::BcsData,
    };
    use iota_types::{
        Ed25519PublicKey, MultisigCommittee, MultisigMember, PublicKey, SignatureScheme,
    };

    use crate::GrpcClient;

    #[tokio::test]
    async fn accounts_by_key_sends_the_scheme_flag_and_the_key_bytes() {
        let client = GrpcClient::new("http://localhost")
            .unwrap()
            .with_max_decoding_message_size(1024);
        let key = Ed25519PublicKey::new([7; 32]);
        let (_, request) = client
            .accounts_by_key(&PublicKey::Ed25519(key))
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
    async fn accounts_by_key_defaults_to_the_owned_object_mask() {
        let client = GrpcClient::new("http://localhost").unwrap();
        let key = Ed25519PublicKey::new([7; 32]);
        let query = client.accounts_by_key(&PublicKey::Ed25519(key));
        assert_eq!(
            query.base_request.read_mask,
            Some(OwnedObjectReadMask::default().into())
        );
        assert_eq!(query.page_size, None);
        assert_eq!(query.page_token, None);
    }

    #[tokio::test]
    async fn accounts_by_multisig_committee_sends_the_bcs_encoded_committee() {
        let client = GrpcClient::new("http://localhost").unwrap();
        let committee = MultisigCommittee::new(
            vec![MultisigMember::new(Ed25519PublicKey::new([7; 32]), 1)],
            1,
        )
        .unwrap();
        let (_, request) = client
            .accounts_by_multisig_committee(&committee)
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
}
