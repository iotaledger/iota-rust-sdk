// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2025 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use iota_types::{
    Address, MultisigAggregatedSignature, MultisigCommittee, MultisigMemberSignature, PublicKey,
    SignatureScheme, SimpleSignature, UserSignature,
    crypto::{MULTISIG_COMMITTEE_SIZE_MAX, MultisigError, ThresholdUnit},
};

use crate::{SignatureError, Verifier};

#[derive(Clone, Debug, PartialEq)]
pub struct MultisigVerifier {
    address: Option<Address>,
    #[cfg(feature = "passkey")]
    passkey_verifier: Option<crate::passkey::PasskeyVerifier>,
    accept_passkey_in_multisig: bool,
    additional_multisig_checks: bool,
    reject_partially_signed_mixed_ed25519: bool,
    #[cfg(feature = "secp256r1")]
    secp256r1_strict_public_keys: bool,
}

impl Default for MultisigVerifier {
    fn default() -> Self {
        Self {
            address: None,
            #[cfg(feature = "passkey")]
            passkey_verifier: None,
            accept_passkey_in_multisig: false,
            additional_multisig_checks: false,
            reject_partially_signed_mixed_ed25519: true,
            #[cfg(feature = "secp256r1")]
            secp256r1_strict_public_keys: false,
        }
    }
}

impl MultisigVerifier {
    pub fn new() -> Self {
        Default::default()
    }

    pub fn with_address(mut self, address: Address) -> Self {
        self.address = Some(address);
        self
    }

    pub fn with_accept_passkey_in_multisig(mut self, accept: bool) -> Self {
        self.accept_passkey_in_multisig = accept;
        self
    }

    /// Reject a member signature whose scheme differs from its member's public key before verifying
    /// it. Such a signature fails verification either way, so this only changes the error returned.
    ///
    /// Disabled by default.
    pub fn with_additional_multisig_checks(mut self, additional_checks: bool) -> Self {
        self.additional_multisig_checks = additional_checks;
        self
    }

    /// Reject partially signed multisigs whose committee mixes Ed25519 with other key schemes, by
    /// validating the aggregated signature with [`MultisigAggregatedSignature::validate`] instead
    /// of [`MultisigAggregatedSignature::validate_allow_partially_signed_mixed_ed25519`].
    ///
    /// Such a multisig is still accepted when every member has signed.
    /// [`MultisigAggregator::finish`] applies the same rule through its verifier.
    ///
    /// Enabled by default. The network accepted such multisigs before protocol version 39 (node
    /// release 1.35), so disabling it accepts them again, but a partially signed one can then not
    /// be told apart from one forged through a committee whose address collides with the signer's.
    pub fn with_reject_partially_signed_mixed_ed25519(mut self, reject: bool) -> Self {
        self.reject_partially_signed_mixed_ed25519 = reject;
        self
    }

    pub fn verify_member_signature(
        &self,
        message: &[u8],
        member_public_key: &PublicKey,
        signature: &MultisigMemberSignature,
    ) -> Result<(), SignatureError> {
        match (member_public_key, signature) {
            #[cfg(not(feature = "ed25519"))]
            (PublicKey::Ed25519(_), MultisigMemberSignature::Ed25519(_)) => Err(
                SignatureError::from_source("support for ed25519 is not enabled"),
            ),
            #[cfg(feature = "ed25519")]
            (
                PublicKey::Ed25519(ed25519_public_key),
                MultisigMemberSignature::Ed25519(ed25519_signature),
            ) => crate::ed25519::Ed25519VerifyingKey::new(ed25519_public_key)?
                .verify(message, ed25519_signature),
            #[cfg(not(feature = "secp256k1"))]
            (PublicKey::Secp256k1(_), MultisigMemberSignature::Secp256k1(_)) => Err(
                SignatureError::from_source("support for secp256k1 is not enabled"),
            ),
            #[cfg(feature = "secp256k1")]
            (
                PublicKey::Secp256k1(k1_public_key),
                MultisigMemberSignature::Secp256k1(k1_signature),
            ) => crate::secp256k1::Secp256k1VerifyingKey::new(k1_public_key)?
                .verify(message, k1_signature),
            #[cfg(not(feature = "secp256r1"))]
            (PublicKey::Secp256r1(_), MultisigMemberSignature::Secp256r1(_)) => Err(
                SignatureError::from_source("support for secp256r1 is not enabled"),
            ),
            #[cfg(feature = "secp256r1")]
            (
                PublicKey::Secp256r1(r1_public_key),
                MultisigMemberSignature::Secp256r1(r1_signature),
            ) => {
                if self.secp256r1_strict_public_keys {
                    crate::secp256r1::reject_compact_encoding(r1_public_key)?;
                }
                crate::secp256r1::Secp256r1VerifyingKey::new(r1_public_key)?
                    .verify(message, r1_signature)
            }
            #[cfg(not(feature = "passkey"))]
            (PublicKey::Passkey(_), MultisigMemberSignature::Passkey(_)) => Err(
                SignatureError::from_source("support for passkey is not enabled"),
            ),
            #[cfg(feature = "passkey")]
            (
                PublicKey::Passkey(passkey_public_key),
                MultisigMemberSignature::Passkey(passkey_authenticator),
            ) => {
                let mut passkey_verifier = self.passkey_verifier().cloned().unwrap_or_default();
                if self.secp256r1_strict_public_keys {
                    passkey_verifier = passkey_verifier.with_secp256r1_strict_public_keys(true);
                }

                // verify that the member public key and the authenticator's key match
                if passkey_public_key != &passkey_authenticator.public_key() {
                    return Err(SignatureError::from_source(
                        "member passkey public key does not match signature",
                    ));
                }

                passkey_verifier.verify(message, passkey_authenticator)
            }
            _ => Err(SignatureError::from_source(
                "member and signature scheme do not match",
            )),
        }
    }

    fn validate(&self, signature: &MultisigAggregatedSignature) -> Result<(), SignatureError> {
        if self.reject_partially_signed_mixed_ed25519 {
            signature.validate()
        } else {
            signature.validate_allow_partially_signed_mixed_ed25519()
        }
        .map_err(|e| SignatureError::from_source(format!("invalid multisig: {e}")))
    }
}

#[cfg(feature = "secp256r1")]
impl MultisigVerifier {
    /// Reject a signing secp256r1 or passkey member whose public key is in the SEC1 compact
    /// encoding (first byte `0x05`), which the network rejects from protocol version 42. Members
    /// that don't sign are not checked. Passkey members are checked even if the passkey verifier
    /// set with `with_passkey_verifier` doesn't enable this.
    ///
    /// Disabled by default.
    pub fn with_secp256r1_strict_public_keys(mut self, strict: bool) -> Self {
        self.secp256r1_strict_public_keys = strict;
        self
    }
}

#[cfg(feature = "passkey")]
impl MultisigVerifier {
    /// The verifier used for every passkey member. An address set on it must match each passkey
    /// member, so leave it unset for a multisig with passkey members of different addresses.
    pub fn with_passkey_verifier(
        mut self,
        passkey_verifier: crate::passkey::PasskeyVerifier,
    ) -> Self {
        self.passkey_verifier = Some(passkey_verifier);
        self
    }

    pub fn passkey_verifier(&self) -> Option<&crate::passkey::PasskeyVerifier> {
        self.passkey_verifier.as_ref()
    }

    pub fn passkey_verifier_mut(&mut self) -> Option<&mut crate::passkey::PasskeyVerifier> {
        self.passkey_verifier.as_mut()
    }
}

impl Verifier<MultisigAggregatedSignature> for MultisigVerifier {
    fn verify(
        &self,
        message: &[u8],
        signature: &MultisigAggregatedSignature,
    ) -> Result<(), SignatureError> {
        self.validate(signature)?;

        if let Some(address) = &self.address
            && signature.committee().derive_address() != *address
        {
            return Err(SignatureError::from_source(
                "Invalid address derived from pks",
            ));
        }

        if !self.accept_passkey_in_multisig
            && signature.contains_signature_scheme(SignatureScheme::PasskeyAuthenticator)
        {
            return Err(SignatureError::from_source(
                "Passkey sig not supported inside multisig",
            ));
        }

        let indices = signature
            .indices()
            .map_err(|e| SignatureError::from_source(format!("invalid multisig: {e}")))?;

        let mut weight: ThresholdUnit = 0;
        for (member_idx, member_signature) in indices.into_iter().zip(signature.signatures()) {
            let member = signature
                .committee()
                .members()
                .get(member_idx as usize)
                .ok_or_else(|| SignatureError::from_source("Invalid public keys index"))?;

            if self.additional_multisig_checks
                && member.public_key().scheme() != member_signature.scheme()
            {
                return Err(SignatureError::from_source(format!(
                    "Invalid sig for pk={} address={:?} error=signature/pubkey type mismatch",
                    member.public_key().to_base64(),
                    member.public_key().derive_address(),
                )));
            }

            self.verify_member_signature(message, member.public_key(), member_signature)
                .map_err(|e| {
                    SignatureError::from_source(format!(
                        "Invalid sig for pk={} address={:?} error={e}",
                        member.public_key().to_base64(),
                        member.public_key().derive_address(),
                    ))
                })?;

            weight = weight
                .checked_add(member.weight() as ThresholdUnit)
                .ok_or(SignatureError::from_source("Weight overflow"))?;
        }

        if weight >= signature.committee().threshold() {
            Ok(())
        } else {
            Err(SignatureError::from_source(format!(
                "Insufficient weight={weight:?} threshold={:?}",
                signature.committee().threshold()
            )))
        }
    }
}

impl Verifier<UserSignature> for MultisigVerifier {
    fn verify(&self, message: &[u8], signature: &UserSignature) -> Result<(), SignatureError> {
        let UserSignature::Multisig(signature) = signature else {
            return Err(SignatureError::from_source("not a multisig signature"));
        };

        self.verify(message, signature)
    }
}

crate::impl_iota_verifier!(MultisigVerifier);

/// Verifier that will verify all UserSignature variants
#[derive(Clone, Debug, Default, PartialEq)]
pub struct UserSignatureVerifier {
    multisig_verifier: MultisigVerifier,
    #[cfg(feature = "passkey")]
    passkey_verifier: Option<crate::passkey::PasskeyVerifier>,
    #[cfg(feature = "secp256r1")]
    secp256r1_strict_public_keys: bool,
}

impl UserSignatureVerifier {
    pub fn new() -> Self {
        Default::default()
    }

    /// See [`MultisigVerifier::with_reject_partially_signed_mixed_ed25519`].
    pub fn with_reject_partially_signed_mixed_ed25519(mut self, reject: bool) -> Self {
        self.multisig_verifier = self
            .multisig_verifier
            .with_reject_partially_signed_mixed_ed25519(reject);
        self
    }

    /// Replaces the verifier used for multisig signatures, including the setting from
    /// [`Self::with_reject_partially_signed_mixed_ed25519`].
    pub fn with_multisig_verifier(mut self, multisig_verifier: MultisigVerifier) -> Self {
        self.multisig_verifier = multisig_verifier;
        self
    }

    pub fn multisig_verifier(&self) -> &MultisigVerifier {
        &self.multisig_verifier
    }

    pub fn multisig_verifier_mut(&mut self) -> &mut MultisigVerifier {
        &mut self.multisig_verifier
    }
}

#[cfg(feature = "secp256r1")]
impl UserSignatureVerifier {
    /// Reject secp256r1 and passkey signatures whose public key is in the SEC1 compact encoding
    /// (first byte `0x05`), which the network rejects from protocol version 42. Applies to simple
    /// and passkey signatures, and through
    /// [`MultisigVerifier::with_secp256r1_strict_public_keys`] to multisig signatures.
    ///
    /// Disabled by default. [`Self::with_multisig_verifier`] replaces the setting for multisig
    /// signatures.
    pub fn with_secp256r1_strict_public_keys(mut self, strict: bool) -> Self {
        self.secp256r1_strict_public_keys = strict;
        self.multisig_verifier = self
            .multisig_verifier
            .with_secp256r1_strict_public_keys(strict);
        self
    }
}

#[cfg(feature = "passkey")]
impl UserSignatureVerifier {
    /// The verifier used for direct passkey signatures. Passkey members of a multisig are checked
    /// by the [`MultisigVerifier`] instead.
    pub fn with_passkey_verifier(
        mut self,
        passkey_verifier: crate::passkey::PasskeyVerifier,
    ) -> Self {
        self.passkey_verifier = Some(passkey_verifier);
        self
    }

    pub fn passkey_verifier(&self) -> Option<&crate::passkey::PasskeyVerifier> {
        self.passkey_verifier.as_ref()
    }

    pub fn passkey_verifier_mut(&mut self) -> Option<&mut crate::passkey::PasskeyVerifier> {
        self.passkey_verifier.as_mut()
    }
}

impl Verifier<SimpleSignature> for UserSignatureVerifier {
    fn verify(&self, message: &[u8], signature: &SimpleSignature) -> Result<(), SignatureError> {
        #[cfg(feature = "secp256r1")]
        if self.secp256r1_strict_public_keys
            && let SimpleSignature::Secp256r1 { public_key, .. } = signature
        {
            crate::secp256r1::reject_compact_encoding(public_key)?;
        }

        crate::simple::SimpleVerifier.verify(message, signature)
    }
}

impl Verifier<UserSignature> for UserSignatureVerifier {
    fn verify(&self, message: &[u8], signature: &UserSignature) -> Result<(), SignatureError> {
        match signature {
            UserSignature::Simple(signature) => self.verify(message, signature),
            UserSignature::Multisig(signature) => self.multisig_verifier.verify(message, signature),
            #[cfg(not(feature = "passkey"))]
            UserSignature::PasskeyAuthenticator(_) => Err(SignatureError::from_source(
                "support for passkey is not enabled",
            )),
            // A configured verifier may also check the signer's address; the default one only
            // checks the signature.
            #[cfg(feature = "passkey")]
            UserSignature::PasskeyAuthenticator(authenticator) => {
                let mut passkey_verifier = self.passkey_verifier().cloned().unwrap_or_default();
                if self.secp256r1_strict_public_keys {
                    passkey_verifier = passkey_verifier.with_secp256r1_strict_public_keys(true);
                }
                passkey_verifier.verify(message, authenticator)
            }
            UserSignature::MoveAuthenticator(_) => Err(SignatureError::from_source(
                "move authenticators cannot be verified",
            )),
            _ => Err(SignatureError::from_source("unknown signature scheme")),
        }
    }
}

crate::impl_iota_verifier!(UserSignatureVerifier);

#[derive(Clone, Debug, PartialEq)]
pub struct MultisigAggregator {
    committee: MultisigCommittee,
    signatures: std::collections::BTreeMap<usize, MultisigMemberSignature>,
    signed_weight: u16,
    message: Vec<u8>,
    verifier: MultisigVerifier,
}

impl MultisigAggregator {
    pub fn new_with_transaction(
        committee: MultisigCommittee,
        transaction: &iota_types::Transaction,
    ) -> Self {
        Self {
            committee,
            signatures: Default::default(),
            signed_weight: 0,
            message: transaction.signing_digest().to_vec(),
            verifier: Default::default(),
        }
    }

    pub fn new_with_message(
        committee: MultisigCommittee,
        message: &iota_types::PersonalMessage<'_>,
    ) -> Self {
        Self {
            committee,
            signatures: Default::default(),
            signed_weight: 0,
            message: message.signing_digest().to_vec(),
            verifier: Default::default(),
        }
    }

    pub fn verifier(&self) -> &MultisigVerifier {
        &self.verifier
    }

    pub fn verifier_mut(&mut self) -> &mut MultisigVerifier {
        &mut self.verifier
    }

    pub fn add_signature(&mut self, signature: UserSignature) -> Result<(), SignatureError> {
        use std::collections::btree_map::Entry;

        let (public_key, signature) = multisig_pubkey_and_signature_from_user_signature(signature)?;
        let member_idx = self
            .committee
            .members()
            .iter()
            .position(|member| member.public_key() == &public_key)
            .ok_or_else(|| {
                SignatureError::from_source(
                    "provided signature does not belong to committee member",
                )
            })?;
        if member_idx >= MULTISIG_COMMITTEE_SIZE_MAX {
            return Err(SignatureError::from_source(format!(
                "invalid multisig: {}",
                MultisigError::CommitteeTooLarge(self.committee.members().len())
            )));
        }

        self.verifier()
            .verify_member_signature(&self.message, &public_key, &signature)?;

        match self.signatures.entry(member_idx) {
            Entry::Vacant(v) => {
                v.insert(signature);
            }
            Entry::Occupied(_) => {
                return Err(SignatureError::from_source(
                    "duplicate signature from same committee member",
                ));
            }
        }

        self.signed_weight = self
            .signed_weight
            .checked_add(self.committee.members()[member_idx].weight() as ThresholdUnit)
            .ok_or_else(|| SignatureError::from_source("signed weight overflow"))?;

        Ok(())
    }

    /// Build the aggregated signature once the signed weight reaches the threshold, verified like
    /// [`MultisigVerifier`] does, so with its default settings a committee mixing Ed25519 with
    /// other key schemes needs every member's signature and a passkey signature is rejected.
    /// [`Self::verifier_mut`] can change that.
    pub fn finish(&self) -> Result<MultisigAggregatedSignature, SignatureError> {
        if self.signed_weight < self.committee.threshold() {
            return Err(SignatureError::from_source(
                "insufficient signature weight to reach threshold",
            ));
        }

        let (signatures, bitmap) = self.signatures.clone().into_iter().fold(
            (Vec::new(), 0),
            |(mut signatures, mut bitmap), (member_idx, signature)| {
                bitmap |= 1 << member_idx;
                signatures.push(signature);
                (signatures, bitmap)
            },
        );

        let signature =
            MultisigAggregatedSignature::new_unchecked(signatures, bitmap, self.committee.clone());
        self.verifier.verify(&self.message, &signature)?;

        Ok(signature)
    }
}

fn multisig_pubkey_and_signature_from_user_signature(
    signature: UserSignature,
) -> Result<(PublicKey, MultisigMemberSignature), SignatureError> {
    use iota_types::SimpleSignature;
    match signature {
        UserSignature::Simple(SimpleSignature::Ed25519 {
            signature,
            public_key,
        }) => Ok((public_key.into(), signature.into())),
        UserSignature::Simple(SimpleSignature::Secp256k1 {
            signature,
            public_key,
        }) => Ok((public_key.into(), signature.into())),
        UserSignature::Simple(SimpleSignature::Secp256r1 {
            signature,
            public_key,
        }) => Ok((public_key.into(), signature.into())),
        UserSignature::PasskeyAuthenticator(passkey_authenticator) => Ok((
            passkey_authenticator.clone().into(),
            passkey_authenticator.into(),
        )),
        UserSignature::Multisig(_) | UserSignature::MoveAuthenticator(_) => {
            Err(SignatureError::from_source("invalid signature scheme"))
        }
        _ => Err(SignatureError::from_source("unknown signature scheme")),
    }
}

#[cfg(test)]
mod tests {
    use base64ct::{Base64, Encoding};
    use iota_types::{
        Address, MultisigAggregatedSignature, MultisigCommittee, MultisigMember,
        MultisigMemberSignature, PersonalMessage, PublicKey, Transaction, UserSignature,
    };

    use super::{MultisigAggregator, MultisigVerifier, UserSignatureVerifier};
    use crate::{
        IotaSigner, IotaVerifier, Signer, Verifier, ed25519::Ed25519PrivateKey,
        secp256k1::Secp256k1PrivateKey, secp256r1::Secp256r1PrivateKey,
    };

    /// Three deterministic private keys, one per supported signature scheme.
    fn test_keys() -> (Ed25519PrivateKey, Secp256k1PrivateKey, Secp256r1PrivateKey) {
        (
            Ed25519PrivateKey::new([1u8; 32]),
            Secp256k1PrivateKey::new([2u8; 32]).unwrap(),
            Secp256r1PrivateKey::new([3u8; 32]).unwrap(),
        )
    }

    /// Three deterministic private keys for [`committee_2_of_3`].
    fn committee_keys() -> (
        Secp256k1PrivateKey,
        Secp256k1PrivateKey,
        Secp256r1PrivateKey,
    ) {
        (
            Secp256k1PrivateKey::new([4u8; 32]).unwrap(),
            Secp256k1PrivateKey::new([2u8; 32]).unwrap(),
            Secp256r1PrivateKey::new([3u8; 32]).unwrap(),
        )
    }

    /// A 2-of-3 committee of secp256k1 and secp256r1 members, each with weight
    /// 1.
    fn committee_2_of_3(
        k0: &Secp256k1PrivateKey,
        k1: &Secp256k1PrivateKey,
        k2: &Secp256r1PrivateKey,
    ) -> MultisigCommittee {
        MultisigCommittee::new(
            vec![
                MultisigMember::new(PublicKey::Secp256k1(k0.public_key()), 1),
                MultisigMember::new(PublicKey::Secp256k1(k1.public_key()), 1),
                MultisigMember::new(PublicKey::Secp256r1(k2.public_key()), 1),
            ],
            2,
        )
        .unwrap()
    }

    /// A 2-of-3 committee with one member per scheme, each with weight 1, built unchecked since it
    /// mixes Ed25519 with other key schemes.
    fn mixed_ed25519_committee_2_of_3(
        k0: &Ed25519PrivateKey,
        k1: &Secp256k1PrivateKey,
        k2: &Secp256r1PrivateKey,
    ) -> MultisigCommittee {
        MultisigCommittee::new_unchecked(
            vec![
                MultisigMember::new(PublicKey::Ed25519(k0.public_key()), 1),
                MultisigMember::new(PublicKey::Secp256k1(k1.public_key()), 1),
                MultisigMember::new(PublicKey::Secp256r1(k2.public_key()), 1),
            ],
            2,
        )
    }

    fn message() -> PersonalMessage<'static> {
        PersonalMessage("hello multisig".as_bytes().to_vec().into())
    }

    /// Sign with two of the three members and verify the aggregated signature both with the generic
    /// verifier and with the multisig address bound.
    #[test]
    fn sign_aggregate_and_verify() {
        let (k0, k1, k2) = committee_keys();
        let committee = committee_2_of_3(&k0, &k1, &k2);
        let msg = message();

        // Members 0 and 2, provided in committee order.
        let sig0 = k0.sign_personal_message(&msg).unwrap();
        let sig2 = k2.sign_personal_message(&msg).unwrap();
        let aggregated =
            MultisigAggregatedSignature::new(vec![sig0, sig2], committee.clone()).unwrap();
        let user_signature = UserSignature::Multisig(aggregated);

        UserSignatureVerifier::new()
            .verify_personal_message(&msg, &user_signature)
            .unwrap();

        MultisigVerifier::new()
            .with_address(committee.derive_address())
            .verify_personal_message(&msg, &user_signature)
            .unwrap();
    }

    /// A signed weight below the committee threshold must be rejected.
    #[test]
    fn verify_rejects_insufficient_weight() {
        let (k0, k1, k2) = committee_keys();
        let committee = committee_2_of_3(&k0, &k1, &k2);
        let msg = message();

        // Only one of the two required signatures.
        let sig0 = k0.sign_personal_message(&msg).unwrap();
        let aggregated = MultisigAggregatedSignature::new(vec![sig0], committee).unwrap();

        let error = UserSignatureVerifier::new()
            .verify_personal_message(&msg, &UserSignature::Multisig(aggregated))
            .unwrap_err();
        assert!(
            error.to_string().contains("Insufficient weight"),
            "expected an insufficient-weight error, got {error}"
        );
    }

    /// Binding the wrong address must be rejected even when the signatures themselves are valid.
    #[test]
    fn verify_rejects_wrong_address() {
        let (k0, k1, k2) = committee_keys();
        let committee = committee_2_of_3(&k0, &k1, &k2);
        let msg = message();

        let sig0 = k0.sign_personal_message(&msg).unwrap();
        let sig2 = k2.sign_personal_message(&msg).unwrap();
        let aggregated = MultisigAggregatedSignature::new(vec![sig0, sig2], committee).unwrap();

        let error = MultisigVerifier::new()
            .with_address(Address::ZERO)
            .verify_personal_message(&msg, &UserSignature::Multisig(aggregated))
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Invalid address derived from pks"),
            "expected an invalid-address error, got {error}"
        );
    }

    /// When a member signature's scheme does not match its committee public key, the mismatch is
    /// only reported when the additional multisig checks are enabled; otherwise the failure
    /// surfaces later, during cryptographic verification.
    #[test]
    fn verify_reports_scheme_pubkey_mismatch_only_with_additional_checks() {
        let (k0, k1, _k2) = test_keys();
        let msg = message();

        // Committee with a single Ed25519 member.
        let committee = MultisigCommittee::new(
            vec![MultisigMember::new(PublicKey::Ed25519(k0.public_key()), 1)],
            1,
        )
        .unwrap();

        // ...but the accompanying member signature is Secp256k1.
        let secp_member_signature =
            MultisigMemberSignature::try_from(k1.sign_personal_message(&msg).unwrap()).unwrap();
        let aggregated =
            MultisigAggregatedSignature::new_unchecked(vec![secp_member_signature], 0b1, committee);
        let user_signature = UserSignature::Multisig(aggregated);

        let error = MultisigVerifier::new()
            .with_additional_multisig_checks(true)
            .verify_personal_message(&msg, &user_signature)
            .unwrap_err();
        assert!(
            error.to_string().contains("signature/pubkey type mismatch"),
            "expected an explicit scheme mismatch error, got {error}"
        );

        let error = MultisigVerifier::new()
            .with_additional_multisig_checks(false)
            .verify_personal_message(&msg, &user_signature)
            .unwrap_err();
        assert!(
            !error.to_string().contains("signature/pubkey type mismatch"),
            "the scheme mismatch must only be checked with additional checks enabled, got {error}"
        );
    }

    /// Drive the incremental [`MultisigAggregator`]: duplicates and non-members are rejected,
    /// `finish` enforces the threshold, and the resulting signature verifies.
    #[test]
    fn aggregator_rejects_bad_signatures_and_enforces_threshold() {
        let (k0, k1, k2) = committee_keys();
        let committee = committee_2_of_3(&k0, &k1, &k2);
        let msg = message();

        let mut aggregator = MultisigAggregator::new_with_message(committee, &msg);
        aggregator
            .add_signature(k0.sign_personal_message(&msg).unwrap())
            .unwrap();

        // The same member signing twice is rejected.
        let error = aggregator
            .add_signature(k0.sign_personal_message(&msg).unwrap())
            .unwrap_err();
        assert!(
            error.to_string().contains("duplicate signature"),
            "expected a duplicate-signature error, got {error}"
        );

        // A signer outside the committee is rejected.
        let outsider = Ed25519PrivateKey::new([9u8; 32]);
        let error = aggregator
            .add_signature(outsider.sign_personal_message(&msg).unwrap())
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("does not belong to committee member"),
            "expected a non-member error, got {error}"
        );

        // Still one short of the threshold.
        let error = aggregator.finish().unwrap_err();
        assert!(
            error.to_string().contains("insufficient signature weight"),
            "expected an insufficient-weight error, got {error}"
        );

        // Reaching the threshold yields a signature that verifies.
        aggregator
            .add_signature(k2.sign_personal_message(&msg).unwrap())
            .unwrap();
        let aggregated = aggregator.finish().unwrap();
        UserSignatureVerifier::new()
            .verify_personal_message(&msg, &UserSignature::Multisig(aggregated))
            .unwrap();
    }

    /// [`MultisigAggregator::finish`] applies the verifier's rule for a committee mixing Ed25519
    /// with other key schemes.
    #[test]
    fn aggregator_rejects_partially_signed_mixed_ed25519() {
        let (k0, k1, k2) = test_keys();
        let committee = mixed_ed25519_committee_2_of_3(&k0, &k1, &k2);
        let msg = message();

        let mut aggregator = MultisigAggregator::new_with_message(committee, &msg);
        aggregator
            .add_signature(k0.sign_personal_message(&msg).unwrap())
            .unwrap();
        aggregator
            .add_signature(k1.sign_personal_message(&msg).unwrap())
            .unwrap();

        let error = aggregator.finish().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("requires a signature from every member"),
            "expected a missing-signatures error, got {error}"
        );

        let mut lenient = aggregator.clone();
        *lenient.verifier_mut() =
            MultisigVerifier::new().with_reject_partially_signed_mixed_ed25519(false);
        lenient.finish().unwrap();

        aggregator
            .add_signature(k2.sign_personal_message(&msg).unwrap())
            .unwrap();
        let aggregated = aggregator.finish().unwrap();
        UserSignatureVerifier::new()
            .verify_personal_message(&msg, &UserSignature::Multisig(aggregated))
            .unwrap();
    }

    /// [`MultisigAggregator::finish`] rejects a committee that is not valid instead of returning a
    /// signature over it.
    #[test]
    fn aggregator_rejects_invalid_committee() {
        let msg = message();

        let (k0, k1, _k2) = committee_keys();
        let duplicate = MultisigCommittee::new_unchecked(
            vec![
                MultisigMember::new(PublicKey::Secp256k1(k0.public_key()), 1),
                MultisigMember::new(PublicKey::Secp256k1(k0.public_key()), 1),
                MultisigMember::new(PublicKey::Secp256k1(k1.public_key()), 1),
            ],
            1,
        );
        let mut aggregator = MultisigAggregator::new_with_message(duplicate, &msg);
        aggregator
            .add_signature(k0.sign_personal_message(&msg).unwrap())
            .unwrap();
        let error = aggregator.finish().unwrap_err();
        assert!(
            error.to_string().contains("Duplicate public key"),
            "expected a duplicate-public-key error, got {error}"
        );

        // A signer past the maximum committee size is rejected when added.
        let keys: Vec<_> = (1..=17u8)
            .map(|b| Ed25519PrivateKey::new([b; 32]))
            .collect();
        let too_large = MultisigCommittee::new_unchecked(
            keys.iter()
                .map(|key| MultisigMember::new(PublicKey::Ed25519(key.public_key()), 1))
                .collect(),
            1,
        );
        let mut aggregator = MultisigAggregator::new_with_message(too_large, &msg);
        let error = aggregator
            .add_signature(keys[16].sign_personal_message(&msg).unwrap())
            .unwrap_err();
        assert!(
            error.to_string().contains("exceeds maximum size"),
            "expected a committee-too-large error, got {error}"
        );
    }

    /// [`MultisigAggregator::finish`] applies the address bound on its verifier.
    #[test]
    fn aggregator_rejects_wrong_address() {
        let (k0, k1, k2) = committee_keys();
        let committee = committee_2_of_3(&k0, &k1, &k2);
        let msg = message();

        let mut aggregator = MultisigAggregator::new_with_message(committee.clone(), &msg);
        aggregator
            .add_signature(k0.sign_personal_message(&msg).unwrap())
            .unwrap();
        aggregator
            .add_signature(k2.sign_personal_message(&msg).unwrap())
            .unwrap();

        *aggregator.verifier_mut() = MultisigVerifier::new().with_address(Address::ZERO);
        let error = aggregator.finish().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Invalid address derived from pks"),
            "expected an invalid-address error, got {error}"
        );

        *aggregator.verifier_mut() =
            MultisigVerifier::new().with_address(committee.derive_address());
        aggregator.finish().unwrap();
    }

    /// [`UserSignatureVerifier`] accepts a plain simple signature, while the [`MultisigVerifier`]
    /// rejects anything that is not a multisig.
    #[test]
    fn user_signature_verifier_handles_simple_signatures() {
        let (k0, _k1, _k2) = test_keys();
        let msg = message();
        let signature = k0.sign_personal_message(&msg).unwrap();

        UserSignatureVerifier::new()
            .verify_personal_message(&msg, &signature)
            .unwrap();

        let error = MultisigVerifier::new()
            .verify_personal_message(&msg, &signature)
            .unwrap_err();
        assert!(
            error.to_string().contains("not a multisig"),
            "expected a not-a-multisig error, got {error}"
        );
    }

    /// A passkey member inside a multisig is rejected unless explicitly accepted, independent of
    /// whether its signature would verify.
    #[cfg(feature = "passkey")]
    #[test]
    fn verify_rejects_passkey_member_when_not_accepted() {
        const PASSKEY: &str = "BiVYDmenOnqS+thmz5m5SrZnWaKXZLVxgh+rri6LHXs25B0AAAAAnQF7InR5cGUiOiJ3ZWJhdXRobi5nZXQiLCAiY2hhbGxlbmdlIjoiQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQSIsIm9yaWdpbiI6Imh0dHA6Ly9sb2NhbGhvc3Q6NTE3MyIsImNyb3NzT3JpZ2luIjpmYWxzZSwgInVua25vd24iOiAidW5rbm93biJ9YgJMwqcOmZI7F/N+K5SMe4DRYCb4/cDWW68SFneSHoD2GxKKhksbpZ5rZpdrjSYABTCsFQQBpLORzTvbj4edWKd/AsEBeovrGvHR9Ku7critg6k7qvfFlPUngujXfEzXd8Eg";
        let UserSignature::PasskeyAuthenticator(authenticator) =
            UserSignature::from_base64(PASSKEY).unwrap()
        else {
            panic!("expected a passkey authenticator");
        };

        let committee = MultisigCommittee::new(
            vec![MultisigMember::new(
                PublicKey::Passkey(authenticator.public_key()),
                1,
            )],
            1,
        )
        .unwrap();
        let aggregated = MultisigAggregatedSignature::new_unchecked(
            vec![MultisigMemberSignature::Passkey(authenticator)],
            0b1,
            committee,
        );

        let error = MultisigVerifier::new()
            .verify_personal_message(&message(), &UserSignature::Multisig(aggregated))
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Passkey sig not supported inside multisig"),
            "expected a passkey-not-supported error, got {error}"
        );
    }

    /// [`UserSignatureVerifier`] applies the configured passkey verifier to direct passkey
    /// signatures.
    #[cfg(feature = "passkey")]
    #[test]
    fn user_signature_verifier_uses_passkey_verifier() {
        const TRANSACTION: &str = "AAAAACdZawPnpJRjmVcwDu6xrIumtq5NLO+6GHbs0iGdCoD7AQ0T0TolicYERdSvyCRjSSduDZLbSpBsZBoib+lF48EBcgAAAAAAAAAgpQr/Mudl9BdzyBdkbqTlqBw4/aJ21kAD/jpJKa05im4nWWsD56SUY5lXMA7usayLprauTSzvuhh27NIhnQqA++gDAAAAAAAAgIQeAAAAAAAA";
        const SIGNATURE: &str = "BiVJlg3liA6MaHQ0Fw9kdmBbj+SuuaKGMseZXPO6gx2XYx0AAAAAhgF7InR5cGUiOiJ3ZWJhdXRobi5nZXQiLCJjaGFsbGVuZ2UiOiJXellBZmVvbHcweU15bEFheDRvbzNjVC1rdEVaM0xmenZXcURqakxKZVRvIiwib3JpZ2luIjoiaHR0cDovL2xvY2FsaG9zdDo1MTczIiwiY3Jvc3NPcmlnaW4iOmZhbHNlfWICfOgpQ38QYao9Gj0/bqmWYNkuxvbuN3lz4uzFcXeVMEVivX41eC9H+tk+UnvUvKzThtf+uMLFzerU0zZLi8le4QJJsAUcyjsP/1UPAesax8UOC14M62FjAqtqaR46wR7jCg==";

        let transaction: Transaction = {
            let bytes = Base64::decode_vec(TRANSACTION).unwrap();
            bcs::from_bytes(&bytes).unwrap()
        };
        let signature = UserSignature::from_base64(SIGNATURE).unwrap();

        UserSignatureVerifier::new()
            .verify_transaction(&transaction, &signature)
            .unwrap();

        let UserSignature::PasskeyAuthenticator(authenticator) = &signature else {
            panic!("expected a passkey authenticator");
        };
        UserSignatureVerifier::new()
            .with_passkey_verifier(
                crate::passkey::PasskeyVerifier::new()
                    .with_address(authenticator.public_key().derive_address()),
            )
            .verify_transaction(&transaction, &signature)
            .unwrap();

        let error = UserSignatureVerifier::new()
            .with_passkey_verifier(
                crate::passkey::PasskeyVerifier::new().with_address(Address::ZERO),
            )
            .verify_transaction(&transaction, &signature)
            .unwrap_err();
        assert!(
            error.to_string().contains("Invalid author"),
            "expected an invalid-author error, got {error}"
        );
    }

    /// [`UserSignatureVerifier`] accepts a passkey member inside a multisig only with a multisig
    /// verifier that accepts it.
    #[cfg(feature = "passkey")]
    #[test]
    fn user_signature_verifier_uses_multisig_verifier() {
        const TRANSACTION: &str = "AAAAACdZawPnpJRjmVcwDu6xrIumtq5NLO+6GHbs0iGdCoD7AQ0T0TolicYERdSvyCRjSSduDZLbSpBsZBoib+lF48EBcgAAAAAAAAAgpQr/Mudl9BdzyBdkbqTlqBw4/aJ21kAD/jpJKa05im4nWWsD56SUY5lXMA7usayLprauTSzvuhh27NIhnQqA++gDAAAAAAAAgIQeAAAAAAAA";
        const SIGNATURE: &str = "BiVJlg3liA6MaHQ0Fw9kdmBbj+SuuaKGMseZXPO6gx2XYx0AAAAAhgF7InR5cGUiOiJ3ZWJhdXRobi5nZXQiLCJjaGFsbGVuZ2UiOiJXellBZmVvbHcweU15bEFheDRvbzNjVC1rdEVaM0xmenZXcURqakxKZVRvIiwib3JpZ2luIjoiaHR0cDovL2xvY2FsaG9zdDo1MTczIiwiY3Jvc3NPcmlnaW4iOmZhbHNlfWICfOgpQ38QYao9Gj0/bqmWYNkuxvbuN3lz4uzFcXeVMEVivX41eC9H+tk+UnvUvKzThtf+uMLFzerU0zZLi8le4QJJsAUcyjsP/1UPAesax8UOC14M62FjAqtqaR46wR7jCg==";

        let transaction: Transaction = {
            let bytes = Base64::decode_vec(TRANSACTION).unwrap();
            bcs::from_bytes(&bytes).unwrap()
        };
        let UserSignature::PasskeyAuthenticator(authenticator) =
            UserSignature::from_base64(SIGNATURE).unwrap()
        else {
            panic!("expected a passkey authenticator");
        };
        let committee = MultisigCommittee::new(
            vec![MultisigMember::new(
                PublicKey::Passkey(authenticator.public_key()),
                1,
            )],
            1,
        )
        .unwrap();
        let signature = UserSignature::Multisig(MultisigAggregatedSignature::new_unchecked(
            vec![MultisigMemberSignature::Passkey(authenticator)],
            0b1,
            committee,
        ));

        let error = UserSignatureVerifier::new()
            .verify_transaction(&transaction, &signature)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Passkey sig not supported inside multisig"),
            "expected a passkey-not-supported error, got {error}"
        );

        UserSignatureVerifier::new()
            .with_multisig_verifier(MultisigVerifier::new().with_accept_passkey_in_multisig(true))
            .verify_transaction(&transaction, &signature)
            .unwrap();
    }

    /// [`MultisigAggregator::finish`] rejects a passkey member unless its verifier accepts passkeys
    /// inside a multisig.
    #[cfg(feature = "passkey")]
    #[test]
    fn aggregator_rejects_passkey_member_unless_accepted() {
        const TRANSACTION: &str = "AAAAACdZawPnpJRjmVcwDu6xrIumtq5NLO+6GHbs0iGdCoD7AQ0T0TolicYERdSvyCRjSSduDZLbSpBsZBoib+lF48EBcgAAAAAAAAAgpQr/Mudl9BdzyBdkbqTlqBw4/aJ21kAD/jpJKa05im4nWWsD56SUY5lXMA7usayLprauTSzvuhh27NIhnQqA++gDAAAAAAAAgIQeAAAAAAAA";
        const SIGNATURE: &str = "BiVJlg3liA6MaHQ0Fw9kdmBbj+SuuaKGMseZXPO6gx2XYx0AAAAAhgF7InR5cGUiOiJ3ZWJhdXRobi5nZXQiLCJjaGFsbGVuZ2UiOiJXellBZmVvbHcweU15bEFheDRvbzNjVC1rdEVaM0xmenZXcURqakxKZVRvIiwib3JpZ2luIjoiaHR0cDovL2xvY2FsaG9zdDo1MTczIiwiY3Jvc3NPcmlnaW4iOmZhbHNlfWICfOgpQ38QYao9Gj0/bqmWYNkuxvbuN3lz4uzFcXeVMEVivX41eC9H+tk+UnvUvKzThtf+uMLFzerU0zZLi8le4QJJsAUcyjsP/1UPAesax8UOC14M62FjAqtqaR46wR7jCg==";

        let transaction: Transaction = {
            let bytes = Base64::decode_vec(TRANSACTION).unwrap();
            bcs::from_bytes(&bytes).unwrap()
        };
        let signature = UserSignature::from_base64(SIGNATURE).unwrap();
        let UserSignature::PasskeyAuthenticator(authenticator) = &signature else {
            panic!("expected a passkey authenticator");
        };
        let committee = MultisigCommittee::new(
            vec![MultisigMember::new(
                PublicKey::Passkey(authenticator.public_key()),
                1,
            )],
            1,
        )
        .unwrap();

        let mut aggregator = MultisigAggregator::new_with_transaction(committee, &transaction);
        aggregator.add_signature(signature).unwrap();
        let error = aggregator.finish().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Passkey sig not supported inside multisig"),
            "expected a passkey-not-supported error, got {error}"
        );

        *aggregator.verifier_mut() = MultisigVerifier::new().with_accept_passkey_in_multisig(true);
        let aggregated = aggregator.finish().unwrap();
        UserSignatureVerifier::new()
            .with_multisig_verifier(MultisigVerifier::new().with_accept_passkey_in_multisig(true))
            .verify_transaction(&transaction, &UserSignature::Multisig(aggregated))
            .unwrap();
    }

    /// Decode a hardcoded base64 transaction and the 2-of-3 multisig signature over it (ed25519 +
    /// secp256k1), then verify. This pins the multisig wire format and end-to-end verification,
    /// mirroring the fixtures kept for the other signature schemes.
    #[test]
    fn transaction_signing_fixture() {
        const TRANSACTION: &str = "AAAAACdZawPnpJRjmVcwDu6xrIumtq5NLO+6GHbs0iGdCoD7AQ0T0TolicYERdSvyCRjSSduDZLbSpBsZBoib+lF48EBcgAAAAAAAAAgpQr/Mudl9BdzyBdkbqTlqBw4/aJ21kAD/jpJKa05im4nWWsD56SUY5lXMA7usayLprauTSzvuhh27NIhnQqA++gDAAAAAAAAgIQeAAAAAAAA";
        const SIGNATURE: &str = "AwIAmKdbsCv3twpuIZxcthshGGTFG7hiE2fQw91w/DZrf5A+AA3e9IQckiYIX49t90Yt35TcAL+/SDn59qFGEUWFBQEylmEdd1gN3vl+qdtlk0URXk3d7olacAUBy/fqEdnfKxrQzP6ElAcVrhNLuIXC5TwRphTi7xMkuiZaWPrDlLKBAwADAIqI4910CfGV/VLbLTy6XXLKZwm/HZQSG/N0iAG0D29cAQECTUts0TYQMsqb0q652QCqTUXZ6tgKyUIzdMRRpyVNB2YBAgJZGrdx67z9bZy5CU0QZSit0aadRMLB9ifwiexYucYa3wECAA==";

        let transaction: Transaction = {
            let bytes = Base64::decode_vec(TRANSACTION).unwrap();
            bcs::from_bytes(&bytes).unwrap()
        };
        let signature = UserSignature::from_base64(SIGNATURE).unwrap();

        let UserSignature::Multisig(aggregated) = &signature else {
            panic!("expected a multisig signature");
        };
        assert_eq!(
            aggregated.committee().derive_address(),
            Address::from_hex("0x2ca61f76b5f08a1015fee1a80eb2421b604e68872d97dec2f620a4a1b34e7811")
                .unwrap(),
        );

        MultisigVerifier::new()
            .with_address(aggregated.committee().derive_address())
            .with_reject_partially_signed_mixed_ed25519(false)
            .verify_transaction(&transaction, &signature)
            .unwrap();
        UserSignatureVerifier::new()
            .with_reject_partially_signed_mixed_ed25519(false)
            .verify_transaction(&transaction, &signature)
            .unwrap();

        // The committee mixes Ed25519 with other key schemes and only two of its three members
        // signed.
        for error in [
            MultisigVerifier::new()
                .verify_transaction(&transaction, &signature)
                .unwrap_err(),
            UserSignatureVerifier::new()
                .verify_transaction(&transaction, &signature)
                .unwrap_err(),
        ] {
            assert!(
                error
                    .to_string()
                    .contains("requires a signature from every member"),
                "expected a missing-signatures error, got {error}"
            );
        }
    }

    /// A committee mixing Ed25519 with other key schemes verifies only with a signature from every
    /// member by default, and with a subset of signatures when mixed Ed25519 committees are not
    /// rejected.
    #[test]
    fn verify_mixed_ed25519_committee() {
        let (k0, k1, k2) = test_keys();
        let committee = mixed_ed25519_committee_2_of_3(&k0, &k1, &k2);
        let msg = message();
        let sig0 = k0.sign_personal_message(&msg).unwrap();
        let sig1 = k1.sign_personal_message(&msg).unwrap();
        let sig2 = k2.sign_personal_message(&msg).unwrap();
        let strict = MultisigVerifier::new().with_address(committee.derive_address());

        let partial = UserSignature::Multisig(MultisigAggregatedSignature::new_unchecked(
            vec![
                MultisigMemberSignature::try_from(sig0.clone()).unwrap(),
                MultisigMemberSignature::try_from(sig2.clone()).unwrap(),
            ],
            0b101,
            committee.clone(),
        ));
        MultisigVerifier::new()
            .with_address(committee.derive_address())
            .with_reject_partially_signed_mixed_ed25519(false)
            .verify_personal_message(&msg, &partial)
            .unwrap();
        let error = strict.verify_personal_message(&msg, &partial).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("requires a signature from every member"),
            "expected a missing-signatures error, got {error}"
        );

        let full = UserSignature::Multisig(
            MultisigAggregatedSignature::new(vec![sig0, sig1, sig2], committee).unwrap(),
        );
        strict.verify_personal_message(&msg, &full).unwrap();
    }

    fn assert_compact_encoding_error(error: crate::SignatureError) {
        assert!(
            error.to_string().contains("SEC1 compact encoding"),
            "expected a compact encoding error, got {error}"
        );
    }

    /// A simple secp256r1 signature with a public key in the compact encoding is rejected only by a
    /// strict [`UserSignatureVerifier`].
    #[test]
    fn user_signature_verifier_rejects_compact_secp256r1_key_only_when_strict() {
        let (private_key, compact_public_key) = crate::secp256r1::compact_encoding_test_key();
        let digest = [7; 32];
        let signature = UserSignature::Simple(iota_types::SimpleSignature::Secp256r1 {
            signature: private_key.sign(&digest),
            public_key: compact_public_key,
        });

        UserSignatureVerifier::new()
            .verify(&digest, &signature)
            .unwrap();
        assert_compact_encoding_error(
            UserSignatureVerifier::new()
                .with_secp256r1_strict_public_keys(true)
                .verify(&digest, &signature)
                .unwrap_err(),
        );

        let signature = private_key.sign(&digest);
        UserSignatureVerifier::new()
            .with_secp256r1_strict_public_keys(true)
            .verify(&digest, &UserSignature::Simple(signature))
            .unwrap();
    }

    /// A strict [`MultisigVerifier`] rejects a secp256r1 member in the compact encoding only if it
    /// signs.
    #[test]
    fn verify_rejects_signing_compact_secp256r1_member_only_when_strict() {
        let (_k0, k1, _k2) = test_keys();
        let (r1, compact_public_key) = crate::secp256r1::compact_encoding_test_key();
        let committee = MultisigCommittee::new(
            vec![
                MultisigMember::new(PublicKey::Secp256r1(compact_public_key), 1),
                MultisigMember::new(PublicKey::Secp256k1(k1.public_key()), 1),
            ],
            1,
        )
        .unwrap();
        let digest = [7; 32];

        let signed_by_compact_member = MultisigAggregatedSignature::new_unchecked(
            vec![MultisigMemberSignature::Secp256r1(r1.sign(&digest))],
            0b01,
            committee.clone(),
        );
        MultisigVerifier::new()
            .verify(&digest, &signed_by_compact_member)
            .unwrap();
        assert_compact_encoding_error(
            MultisigVerifier::new()
                .with_secp256r1_strict_public_keys(true)
                .verify(&digest, &signed_by_compact_member)
                .unwrap_err(),
        );

        let signed_by_other_member = MultisigAggregatedSignature::new_unchecked(
            vec![MultisigMemberSignature::Secp256k1(k1.sign(&digest))],
            0b10,
            committee,
        );
        MultisigVerifier::new()
            .with_secp256r1_strict_public_keys(true)
            .verify(&digest, &signed_by_other_member)
            .unwrap();
    }

    /// A strict [`MultisigVerifier`] rejects a signing passkey member in the compact encoding, even
    /// with a passkey verifier that is not strict, and a strict [`UserSignatureVerifier`] passes
    /// the option to both.
    #[cfg(feature = "passkey")]
    #[test]
    fn verify_rejects_compact_passkey_key_when_strict() {
        let (private_key, compact_public_key) = crate::secp256r1::compact_encoding_test_key();
        let digest = [7; 32];
        let authenticator =
            crate::passkey::test_authenticator(&private_key, compact_public_key, &digest);
        let committee = MultisigCommittee::new(
            vec![MultisigMember::new(
                PublicKey::Passkey(authenticator.public_key()),
                1,
            )],
            1,
        )
        .unwrap();
        let multisig = UserSignature::Multisig(MultisigAggregatedSignature::new_unchecked(
            vec![MultisigMemberSignature::Passkey(authenticator.clone())],
            0b1,
            committee,
        ));
        let passkey = UserSignature::PasskeyAuthenticator(authenticator);

        let multisig_verifier = MultisigVerifier::new()
            .with_accept_passkey_in_multisig(true)
            .with_passkey_verifier(crate::passkey::PasskeyVerifier::new());
        multisig_verifier.verify(&digest, &multisig).unwrap();
        assert_compact_encoding_error(
            multisig_verifier
                .clone()
                .with_secp256r1_strict_public_keys(true)
                .verify(&digest, &multisig)
                .unwrap_err(),
        );

        let verifier = UserSignatureVerifier::new().with_multisig_verifier(multisig_verifier);
        verifier.verify(&digest, &multisig).unwrap();
        verifier.verify(&digest, &passkey).unwrap();

        let verifier = verifier.with_secp256r1_strict_public_keys(true);
        assert_compact_encoding_error(verifier.verify(&digest, &multisig).unwrap_err());
        assert_compact_encoding_error(verifier.verify(&digest, &passkey).unwrap_err());
    }
}
