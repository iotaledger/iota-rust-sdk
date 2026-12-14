## [1.1.0] - 2026-12-03

### 🚀 Features

- Add the iota-sdk-ledger crate (#1702)

### 🐛 Bug Fixes

- Check checkpoint summary epoch against committee (#1846)

### ⚙️ Miscellaneous Tasks

- Wrap comments at 100 columns (#1836)

## [1.0.0] - 2026-11-20

### 🚀 Features

- *(crypto)* Add DerivationPath and FromMnemonic::from_mnemonic_with_derivation_path (#1746)
- Add a non-default `unstable` feature to every published crate (#1816)

### 🐛 Bug Fixes

- *(crypto)* Use configured passkey verifier for direct passkey signatures (#1695)
- *(crypto)* Reject unhardened indices in Ed25519 mnemonic paths (#1744)
- *(crypto)* Verify the aggregate in MultisigAggregator::finish with the full verifier (#1776)

### ⚙️ Miscellaneous Tasks

- *(crypto)* Clarify scope of UserSignatureVerifier::with_passkey_verifier (#1763)
- *(iota-sdk-crypto)* Update fastcrypto to 0.1.12 (#1791)

## [1.0.0-rc.2] - 2026-10-23

### 🐛 Bug Fixes

- Require floor(2n/3)+1 stake for a validator quorum (#1717)
- Forbid multisig committees mixing Ed25519 with other key schemes (#1725)

## [1.0.0-rc.1] - 2026-10-09

### 🚀 Features

- *(crypto)* [**breaking**] Add CommitteeChainVerifier (#1298)
- Add scheme accessors to SimpleKeypair (#1426)
- *(crypto)* Add BLS proof of possession (#1469)
- *(crypto)* Encode and decode BLS private keys (#1472)
- *(crypto)* Compare and clone BLS verifying keys (#1493)
- *(iota-sdk-crypto)* [**breaking**] Own the signature error and signing traits (#1538)
- Re-export iota_types from every crate that names it publicly (#1581)
- *(types, crypto)* [**breaking**] Re-export rand_core (#1582)

### 🐛 Bug Fixes

- *(crypto)* Reject Bech32m checksums when decoding iotaprivkey strings (#1462)

### 🚜 Refactor

- Unify byte accessors as bytes()/into_bytes() (#1404)
- *(types)* [**breaking**] Reduce the public surface of iota-sdk-types (#1473)
- [**breaking**] Remove dead and inconsistent public API before 1.0 (#1574)
- *(iota-sdk-crypto)* [**breaking**] Carry a String in PrivateKeyError::Bip32 and Bip39 (#1590)
- *(iota-sdk-types)* [**breaking**] Parse SignatureScheme without strum (#1585)

### ⚙️ Miscellaneous Tasks

- [**breaking**] Update dependencies (#1346)
- Drop the doc(cfg) attributes rustdoc now derives from cfg (#1600)
- Use the README as the crate docs where it can carry them (#1602)

## [1.0.0-beta.1] - 2026-08-31

### 🚀 Features

- *(iota-sdk-crypto)* Add generate_mnemonic() (#424)
- Make sure `iota-sdk` is wasm compatible (#476)
- Make public enums non_exhaustive (#487)
- Add Move Authenticator support (#442)
- *(iota-sdk-types)* Use camelCase in serialization (#545)
- *(scripts)* Add cargo sort script (#1061)
- *(iota-sdk-types)* Add passkey to multisig (#1075)
- Use `impl AsRef<[u8]>` for `from_bytes` methods (#1157)
- [**breaking**] `MultisigAggregatedSignature` changes (#1137)
- Add base64 helpers to the private key types (#1288)
- Add random() to the private key types (#1310)

### 🐛 Bug Fixes

- *(crates)* Feature flags for tests (#44)
- Correct wasm getrandom configuration for downstream consumers (#1193)
- *(iota-sdk-crypto)* Zeroize Bls12381PrivateKey on drop (#1374)

### 🚜 Refactor

- Remove deprecated zklogin variants from public signature enums (#1195)
- Use fastcrypto for ed25519, secp256r1 and secp256k1 crypto (#1248)
- *(iota-sdk-crypto)* Reuse MultisigAggregatedSignature::indices() in the verifier (#1327)
- [**breaking**] Rename generate to random_with and pair every random_with with random (#1344)
- [**breaking**] Implement IotaVerifier for public key types (#1345)

### ⚙️ Miscellaneous Tasks

- Fix broken links (#443)
- Bump to edition 2024 (#481)
- Some nits (#483)
- Use a portable version of blst (#1004)
- Add `IPHONEOS_DEPLOYMENT_TARGET` to ios builds (#1017)
- Remove ZkLogin and JWK (#1071)
- Remove `schemars` (#1073)
- Remove unused dependencies (#1143)
- Warn `uninlined_format_args` clippy lint (#1148)
- Standardize derive macro ordering across codebase (#1158)
- Document why SimpleKeypair wraps a private enum (#1202)
- Add multisig tests to iota-sdk-crypto and iota-sdk-types (#1237)
- Put doc comments before attributes (#1311)

## [0.0.1-alpha.1] - 2025-11-07

Initial Release
