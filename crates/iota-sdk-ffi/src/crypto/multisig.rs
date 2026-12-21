// Copyright (c) 2025 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::{
    borrow::Cow,
    sync::{Arc, RwLock},
};

use iota_sdk::crypto::Verifier;

use crate::{
    crypto::passkey::PasskeyVerifier,
    error::Result,
    types::{
        crypto::multisig::{MultisigAggregatedSignature, MultisigCommittee},
        signature::UserSignature,
        transaction::Transaction,
    },
};

#[derive(Debug, uniffi::Object)]
#[uniffi::export(Debug)]
pub struct MultisigVerifier(pub RwLock<iota_sdk::crypto::multisig::MultisigVerifier>);

impl From<iota_sdk::crypto::multisig::MultisigVerifier> for MultisigVerifier {
    fn from(verifier: iota_sdk::crypto::multisig::MultisigVerifier) -> Self {
        Self(RwLock::new(verifier))
    }
}

#[uniffi::export]
impl MultisigVerifier {
    #[uniffi::constructor]
    pub fn new() -> Self {
        iota_sdk::crypto::multisig::MultisigVerifier::new().into()
    }

    /// Reject partially signed multisigs whose committee mixes Ed25519 with other key schemes. Such
    /// a multisig is still accepted when every member has signed. `MultisigAggregator::finish`
    /// applies the same rule through its verifier.
    ///
    /// Enabled by default. The network accepted such multisigs before protocol version 39 (node
    /// release 1.35), so disabling it accepts them again, but a partially signed one can then not
    /// be told apart from one forged through a committee whose address collides with the signer's.
    pub fn with_reject_partially_signed_mixed_ed25519(self: Arc<Self>, reject: bool) -> Arc<Self> {
        {
            let mut lock = self.0.write().expect("error writing to verifier");
            *lock = std::mem::take(&mut *lock).with_reject_partially_signed_mixed_ed25519(reject);
        }
        self
    }

    /// Reject a signing secp256r1 or passkey member whose public key is in the SEC1 compact
    /// encoding (first byte `0x05`), which the network rejects from protocol version 42. Members
    /// that don't sign are not checked. Passkey members are checked even if the passkey verifier
    /// doesn't enable this.
    ///
    /// Disabled by default.
    pub fn with_secp256r1_strict_public_keys(self: Arc<Self>, strict: bool) -> Arc<Self> {
        {
            let mut lock = self.0.write().expect("error writing to verifier");
            *lock = std::mem::take(&mut *lock).with_secp256r1_strict_public_keys(strict);
        }
        self
    }

    /// Accept passkey members inside a multisig. Disabled by default.
    pub fn with_accept_passkey_in_multisig(self: Arc<Self>, accept: bool) -> Arc<Self> {
        {
            let mut lock = self.0.write().expect("error writing to verifier");
            *lock = std::mem::take(&mut *lock).with_accept_passkey_in_multisig(accept);
        }
        self
    }

    pub fn verify(&self, message: &[u8], signature: &MultisigAggregatedSignature) -> Result<()> {
        Ok(self
            .0
            .read()
            .expect("error reading verifier")
            .verify(message, &signature.0)?)
    }
}

/// Verifier that will verify all UserSignature variants
#[derive(Debug, uniffi::Object)]
#[uniffi::export(Debug)]
pub struct UserSignatureVerifier(pub RwLock<iota_sdk::crypto::multisig::UserSignatureVerifier>);

impl From<iota_sdk::crypto::multisig::UserSignatureVerifier> for UserSignatureVerifier {
    fn from(verifier: iota_sdk::crypto::multisig::UserSignatureVerifier) -> Self {
        Self(RwLock::new(verifier))
    }
}

#[uniffi::export]
impl UserSignatureVerifier {
    #[uniffi::constructor]
    pub fn new() -> Self {
        iota_sdk::crypto::multisig::UserSignatureVerifier::new().into()
    }

    /// Reject partially signed multisigs whose committee mixes Ed25519 with other key schemes. Such
    /// a multisig is still accepted when every member has signed.
    ///
    /// Enabled by default. The network accepted such multisigs before protocol version 39 (node
    /// release 1.35), so disabling it accepts them again, but a partially signed one can then not
    /// be told apart from one forged through a committee whose address collides with the signer's.
    pub fn with_reject_partially_signed_mixed_ed25519(self: Arc<Self>, reject: bool) -> Arc<Self> {
        {
            let mut lock = self.0.write().expect("error writing to verifier");
            *lock = std::mem::take(&mut *lock).with_reject_partially_signed_mixed_ed25519(reject);
        }
        self
    }

    /// Reject secp256r1 and passkey signatures whose public key is in the SEC1 compact encoding
    /// (first byte `0x05`), which the network rejects from protocol version 42. Applies to simple,
    /// passkey and multisig signatures.
    ///
    /// Disabled by default.
    pub fn with_secp256r1_strict_public_keys(self: Arc<Self>, strict: bool) -> Arc<Self> {
        {
            let mut lock = self.0.write().expect("error writing to verifier");
            *lock = std::mem::take(&mut *lock).with_secp256r1_strict_public_keys(strict);
        }
        self
    }

    /// Replaces the verifier used for multisig signatures, including the settings from
    /// `with_reject_partially_signed_mixed_ed25519` and `with_secp256r1_strict_public_keys`. Copies
    /// the current settings of `multisig_verifier`; later changes to it are not picked up.
    pub fn with_multisig_verifier(
        self: Arc<Self>,
        multisig_verifier: &MultisigVerifier,
    ) -> Arc<Self> {
        let multisig_verifier = multisig_verifier
            .0
            .read()
            .expect("error reading verifier")
            .clone();
        {
            let mut lock = self.0.write().expect("error writing to verifier");
            *lock = std::mem::take(&mut *lock).with_multisig_verifier(multisig_verifier);
        }
        self
    }

    /// The verifier used for direct passkey signatures. Passkey members of a multisig are checked
    /// by the multisig verifier instead. Copies the current settings of `passkey_verifier`; later
    /// changes to it, such as `with_address`, are not picked up.
    pub fn with_passkey_verifier(self: Arc<Self>, passkey_verifier: &PasskeyVerifier) -> Arc<Self> {
        let passkey_verifier = passkey_verifier
            .0
            .read()
            .expect("error reading verifier")
            .clone();
        {
            let mut lock = self.0.write().expect("error writing to verifier");
            *lock = std::mem::take(&mut *lock).with_passkey_verifier(passkey_verifier);
        }
        self
    }

    pub fn verify(&self, message: &[u8], signature: &UserSignature) -> Result<()> {
        Ok(self
            .0
            .read()
            .expect("error reading verifier")
            .verify(message, &signature.0)?)
    }
}

#[derive(Debug, derive_more::From, uniffi::Object)]
#[uniffi::export(Debug)]
pub struct MultisigAggregator(pub RwLock<iota_sdk::crypto::multisig::MultisigAggregator>);

#[uniffi::export]
impl MultisigAggregator {
    #[uniffi::constructor]
    pub fn new_with_transaction(committee: &MultisigCommittee, transaction: &Transaction) -> Self {
        Self(
            iota_sdk::crypto::multisig::MultisigAggregator::new_with_transaction(
                committee.0.clone(),
                &transaction.0,
            )
            .into(),
        )
    }

    #[uniffi::constructor]
    pub fn new_with_message(committee: &MultisigCommittee, message: &[u8]) -> Self {
        Self(
            iota_sdk::crypto::multisig::MultisigAggregator::new_with_message(
                committee.0.clone(),
                &iota_sdk::types::PersonalMessage(Cow::Borrowed(message)),
            )
            .into(),
        )
    }

    /// Returns a copy of the current verifier; changes to it are not applied to the aggregator. Use
    /// `set_verifier` to change it.
    pub fn verifier(&self) -> MultisigVerifier {
        self.0
            .read()
            .expect("failed to read multisig aggregator")
            .verifier()
            .clone()
            .into()
    }

    /// Copies the current settings of `verifier`; later changes to it are not picked up.
    pub fn set_verifier(&self, verifier: &MultisigVerifier) {
        *self
            .0
            .write()
            .expect("failed to write multisig aggregator")
            .verifier_mut() = verifier.0.read().expect("error reading verifier").clone();
    }

    pub fn add_signature(&self, signature: &UserSignature) -> Result<()> {
        Ok(self
            .0
            .write()
            .expect("failed to write multisig aggregator")
            .add_signature(signature.0.clone())?)
    }

    pub fn finish(&self) -> Result<MultisigAggregatedSignature> {
        Ok(self
            .0
            .read()
            .expect("failed to read multisig aggregator")
            .finish()?
            .into())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::UserSignatureVerifier;
    use crate::types::signature::UserSignature;

    #[test]
    fn with_secp256r1_strict_public_keys_mutates_in_place() {
        // A secp256r1 signature of `[7; 32]` whose public key is in the SEC1 compact encoding.
        const SIGNATURE: &str = "An9ZevPHVfrE8zk84FC8H86L6asfJexImxjfR0LHNxKXXtk25nAyPmmUubh3iJ55E+gIHbc7q3QSnFGWBSqSdA8Fb/A7lJJBzh2t1DUZ5pYOCoW0GmmgXDKBA6orzhWUyhY=";
        let message = [7; 32];
        let signature =
            UserSignature(iota_sdk::types::UserSignature::from_base64(SIGNATURE).unwrap());

        let verifier = Arc::new(UserSignatureVerifier::new());
        verifier.verify(&message, &signature).unwrap();

        verifier.clone().with_secp256r1_strict_public_keys(true);
        let err = verifier.verify(&message, &signature).unwrap_err();
        assert!(err.to_string().contains("SEC1 compact encoding"), "{err}");
    }
}
