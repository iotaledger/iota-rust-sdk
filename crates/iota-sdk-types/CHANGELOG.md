## [1.1.0] - 2026-12-03

### 🚀 Features

- *(iota-sdk-types, iota-sdk-ffi)* Add the ClaimAccount transaction, transaction nonce and key proof message behind unstable (#1489)
- *(iota-sdk-move-types)* Add the Move types of the Default IOTA Account behind unstable (#1853)
- *(iota-sdk-move-types)* Add the account public key and built-in authenticator helpers of the node (#1877)

### 🐛 Bug Fixes

- *(types)* Make the multisig proptest strategies produce valid committees (#1807)
- *(iota-sdk-types)* [**breaking**] Reject `<SELF>` as an identifier (#1727)
- Tighten read mask paths and BCS nesting depth checks (#1879)

### ⚙️ Miscellaneous Tasks

- Wrap comments at 100 columns (#1836)
- Document when the gas cost summary helpers panic (#1874)
- Fuzz every BCS schema rule (#1819)
## [iota-sdk-types-v1.0.0] - 2026-11-20

### 🚀 Features

- Add a non-default `unstable` feature to every published crate (#1816)
- *(iota-sdk-types,iota-sdk-transaction-builder)* Add the transaction dependency input and execution error (#1777)

### 🐛 Bug Fixes

- *(iota-sdk-types)* Format a name without an AT form as DOT (#1745)
- *(move-types)* [**breaking**] Write u64 and u128 fields as strings in human-readable formats (#1766)
- [**breaking**] Replace primitive_types::U256 with iota_sdk_types::U256 (#1820)
- *(types)* Stop early when parsing invalid type strings and digests (#1810)

### 💼 Other

- Iota-sdk-types v1.0.0 (#1827)

### ⚙️ Miscellaneous Tasks

- Replace deprecated filetime::set_file_mtime with std::fs::set_times (#1808)

## [1.0.0] - 2026-11-20

### 🚀 Features

- Add a non-default `unstable` feature to every published crate (#1816)
- *(iota-sdk-types,iota-sdk-transaction-builder)* Add the transaction dependency input and execution error (#1777)

### 🐛 Bug Fixes

- *(iota-sdk-types)* Format a name without an AT form as DOT (#1745)
- *(move-types)* [**breaking**] Write u64 and u128 fields as strings in human-readable formats (#1766)
- [**breaking**] Replace primitive_types::U256 with iota_sdk_types::U256 (#1820)
- *(types)* Stop early when parsing invalid type strings and digests (#1810)

### ⚙️ Miscellaneous Tasks

- Replace deprecated filetime::set_file_mtime with std::fs::set_times (#1808)

## [1.0.0-rc.2] - 2026-10-23

### 🐛 Bug Fixes

- Require floor(2n/3)+1 stake for a validator quorum (#1717)
- Forbid multisig committees mixing Ed25519 with other key schemes (#1725)

## [1.0.0-rc.1] - 2026-10-09

### 🚀 Features

- *(iota-sdk-types)* Derive a transaction's balance and object changes (#1399)
- *(crypto)* [**breaking**] Add CommitteeChainVerifier (#1298)
- *(types)* Derive addresses from the inner signature types (#1459)
- *(iota-sdk-types)* Add MoveVectorElemTooBig and MoveRawValueTooBig execution errors (#1306) (#1443)
- *(crypto)* Add BLS proof of possession (#1469)
- Impl From<T> for String for Address, Digest, and TypeTag (#1329)
- Add typed move_objects queries for GraphQL and gRPC (#1439)
- *(types, crypto)* [**breaking**] Re-export rand_core (#1582)
- *(iota-sdk-types)* Add the AuthenticatorFunctionNotFound and AccountNotSharedObject execution errors
- *(graphql)* [**breaking**] Expose the dry-run transaction and suggested gas price (#1543)

### 🐛 Bug Fixes

- String-serialize EndOfEpochData.epoch_supply_change in JSON (#1393)
- Base64-encode PasskeyAuthenticator.authenticator_data in JSON (#1409)
- *(types)* Return an error instead of panicking on short base64 input (#1465)
- *(types)* Reject truncated MoveStruct contents on deserialize (#1466)
- *(types)* Reject non-canonical MoveObjectType encodings (#1468)
- Serialize iota_names::Name as its string form in JSON (#1464)
- *(types)* Restore the length prefix on MovePackageData's BCS digest (#1523)
- [**breaking**] String-serialize the iota_names u64s in JSON (#1463)
- [**breaking**] String-serialize the ChangeEpoch u64 vectors in JSON (#1545)

### 🚜 Refactor

- Drop the get_ prefix from three accessors (#1401)
- Unify byte accessors as bytes()/into_bytes() (#1404)
- *(iota-sdk-types)* [**breaking**] Remove ObjectChange (#1398)
- Name the base64 and signature decode errors (#1478)
- *(iota-sdk-types)* Separate the package size check from `MovePackage::new`
- *(types)* [**breaking**] Reduce the public surface of iota-sdk-types (#1473)
- *(iota-sdk-types)* Separate the package size check from `MovePackage::new` (#1499)
- [**breaking**] Remove dead and inconsistent public API before 1.0 (#1574)
- *(iota-sdk-types)* [**breaking**] Replace DigestParseError::Base58 with an SDK-owned variant (#1588)
- *(iota-sdk-types)* [**breaking**] Mark IotaNamesConfig and MissingSignatureError non-exhaustive (#1592)
- *(iota-sdk-types)* [**breaking**] Parse SignatureScheme without strum (#1585)
- *(iota-sdk-types)* [**breaking**] Drop the immutable account object from MoveAuthenticatorV1 (#1633)
- *(iota-sdk-types)* [**breaking**] Replace AddressParseError::FromHex with SDK-owned variants (#1587)
- [**breaking**] Replace bcs::Error in public signatures with iota_types::BcsError (#1591)
- *(iota-sdk-types)* [**breaking**] Drop winnow trait impls from TypeParseError (#1586)
- *(types)* [**breaking**] Drop the BCS helpers of MovePackageData (#1649)
- [**breaking**] Take base64ct::Error out of the public API (#1589)

### ⚙️ Miscellaneous Tasks

- Bring BCS ABNF doc comments in line with the generated schema (#1485)
- *(docs)* Point localnet instructions at iota-localnet (#1509)
- [**breaking**] Update dependencies (#1346)
- Drop the doc(cfg) attributes rustdoc now derives from cfg (#1600)
- Use the README as the crate docs where it can carry them (#1602)

### ◀️ Revert

- *(iota-sdk-types)* Separate the package size check from `MovePackage::new` (#1499) (#1507)

## [1.0.0-beta.1] - 2026-08-31

### 🚀 Features

- *(iota-sdk-types)* Extend intent.rs from shared-crypto (#437)
- *(types)* Add ChangeEpochV4 (#474)
- Make sure `iota-sdk` is wasm compatible (#476)
- *(ci)* Add license check workflow (#480)
- Make public enums non_exhaustive (#487)
- Add Move Authenticator support (#442)
- *(transaction-builder)* Add `DryRunResult` associated type to `ClientMethods` (#508)
- *(ffi)* Export more derivable traits (#421)
- *(binding)* Expose more intent types (#518)
- *(iota-sdk-types)* Add computation_cost_burned to GasCostSummary Display (#523)
- *(iota-types)* Better Address parsing (#538)
- *(iota-sdk-types)* Use camelCase in serialization (#545)
- *(iota-types)* Update IotaNamesConfig to mainnet deployment (#593)
- *(types)* Add versioning to MoveAuthenticator (#1002)
- *(iota-rust-sdk)* [**breaking**] Add more feature gates (#1050)
- *(scripts)* Add cargo sort script (#1061)
- *(iota-sdk-types)* Add passkey to multisig (#1075)
- BCS ABNF compile-time generation (#1040)
- Use Version struct over type def (#1084)
- *(types)* Enhance Address with system package constants and methods (#1085)
- *(types)* Enhance ObjectId with system constants and methods (#540) (#1086)
- *(types)* Enhance Digest with additional methods and constants (#1088)
- *(types)* [**breaking**] Remove `BalanceChange` type (#563) (#1094)
- *(iota-sdk-types)* Derive AddAssign and SubAssign for GasCostSummary (#1089)
- *(types)* Enhance Identifier, TypeTag and StructTag (#1092)
- *(iota-sdk-types)* Derive Hash on Event and add SystemEpochInfoEvent helpers (#1096)
- ObjectReference changes for monorepo (#522) (#1097)
- `RandomnessStateUpdate` improvements (#1099)
- `Owner` improvements (#1100)
- Improvements to Argument (#967) (#1101)
- ExecutionStatus changes for monorepo (#558) (#1102)
- MovePackage changes (#973) (#1104)
- *(iota-sdk-types)* [**breaking**] Add Input consts and methods (#1105)
- *(iota-sdk-types)* EndOfEpochTransactionKind changes (#980) (#1106)
- *(types)* Skip validation of identifiers in `MoveCall` for BCS (#1005) (#1113)
- `TransactionExpiration` improvements (#998) (#1107)
- `GasPayment` improvements (#1111)
- `ConsensusCommitPrologueV1` improvements (#1114)
- *(iota-sdk-types)* [**breaking**] Add MoveObjectType (#1115)
- Command improvements (#1118)
- MoveStruct improvements (#1119)
- *(iota-sdk-types)* Derive Hash for ProgrammableTransaction (#1120)
- `ObjectData` improvements (#1125)
- `GenesisObject` improvements (#1047) (#1126)
- `GenesisTransaction` improvements (#1048) (#1127)
- `TransactionKind` improvements (#1130)
- *(iota-sdk-types)* Transaction changes (#1051) (#1131)
- *(iota-sdk-types)* [**breaking**] Make MoveStruct contents checked (#1133)
- Update `TransactionEffects` (#580)
- Use `impl AsRef<[u8]>` for `from_bytes` methods (#1157)
- [**breaking**] `MultisigAggregatedSignature` changes (#1137)
- *(iota-sdk-types)* Update `Object` (#1186)
- *(bindings)* Add wasm (#1020)
- `PasskeyAuthenticator` changes (#1171)
- Add `iota-sdk-move-types` crate (#1124)
- Remove AsRef<[u8]> signature impls (#1227)
- Changes to `MoveAuthenticator` (#1231)
- Add distinct digest newtype wrappers (#1232)
- Add getters and constructor to CheckpointSummary (#1240)
- Add try_from_object to remaining key-object mirror types (#1246)
- Version CheckpointContents and add len and is_empty methods (#1256)
- Add SimpleSignature byte and public-key accessors (#1243)
- Add MoveAuthenticationError execution error (#1259)
- Add SimpleSignature to_base64/from_base64 (#1263)
- Add UserSignature address derivation and Hash impl (#1266)
- Add FromStr parsing to SignatureScheme (#1272)
- *(move-types)* Mirror the new package-metadata types and bump the pinned iota rev (#1268)
- Add Serialize, Hash, and conversions to SenderSignedTransaction (#1271)
- *(types)* Add MovePackage tests (#1109)
- *(grpc)* Improve client API with typed per-endpoint read masks (#1253)
- Add on-chain deny-rule transaction kinds and DenyRuleSet
- Reshape TransactionDenyRulesUpdate to add/remove deltas (#1304)
- Add to_bcs/from_bcs/to_base64/from_base64 to more types (#1314)
- *(iota-sdk-types)* Add Display implementations for all public types (#987)
- *(iota-sdk-types)* Add function for deriving addresses of derived objects (#1330)
- [**breaking**] Decode the remaining dynamic-field payloads (#1309)
- Add ExecutionCancelledDueToExecutionWorkerCongestion execution error
- *(types)* Add ExecutionCanceledDueToExecutionWorkerCongestion execution error
- Mirror 0x2::transaction_deny_rules types (#1371)
- *(iota-sdk-types)* Derive the object sets from TransactionEffectsV1 (#1331)
- *(iota-sdk-types)* Derive the shared inputs and object changes (#1352)
- *(iota-sdk-types)* Add from_raw_hex/from_raw_short_hex to Address and ObjectId (#1394)

### 🐛 Bug Fixes

- *(iota-sdk-types)* Fix feature compatability (#491)
- Impl Error for IntentError (#503)
- *(crates)* Feature flags for tests (#44)
- Llvm-cov compilation failure: gate schemars usage behind feature flag (#1064)
- *(types)* Use getrandom feature (#1090)
- *(types)* Fix serde feature gates (#1121)
- Preserve BCS error in MoveStruct::to_rust (#1166)
- *(types)* Fix and check StructTag type params (#1150)
- Correct wasm getrandom configuration for downstream consumers (#1193)
- Unbreak feature-powerset check, tests, and tx examples (#1238)
- Debug-print byte containers as base64 in iota-sdk-types (#1241)
- Derive Hash instead of hashing serialized bytes (#1300)
- [**breaking**] Rename ExecutionError::MoveAuthenticationError to MoveAuthentication (#1323)
- Use US English spelling for the new execution error
- *(iota-sdk-types)* Add #[non_exhaustive] to remaining error enums (#1387)
- *(iota-sdk-types)* Re-export PublicKeyError and type parsing limit constants (#1395)

### 🚜 Refactor

- *(types)* Delegate `ObjectId::is_system_package` to `Address::is_system_package` (#1116)
- Unify ConsensusDeterminedVersionAssignments helper structs (#1167)
- *(types)* [**breaking**] Align readable serialization with base types (#1191)
- *(types)* Align more readable forms with the default serialization (#1197)
- Remove deprecated zklogin variants from public signature enums (#1195)
- *(iota-sdk-types)* Drop byte-level signature serialization (#1082)
- [**breaking**] Move RandomnessRound to the transaction module (#1326)
- [**breaking**] Use US English spellings in comments and public APIs (#1322)
- [**breaking**] Rename generate to random_with and pair every random_with with random (#1344)
- [**breaking**] Make the SenderSignedTransaction inner field private (#1351)
- Reuse IntentMessage::signing_digest for signing digests (#1360)
- *(iota-sdk-types)* Clean up the hash module (#1364)
- Name type_ fields after the type they hold (#1369)
- Derive thiserror for CoinFromObjectError (#1383)
- Spell out transaction in client API names (#1388)
- Spell out sig/pub_key in SimpleSignature accessors (#1396)
- Unify option-accessor spelling to opt_x (#1391)

### ⚙️ Miscellaneous Tasks

- Pub expose modules of `iota-sdk-types` (#422)
- Fix broken links (#443)
- *(types)* Add some missing functionality needed by core (#463)
- *(types)* Add string methods to ObjectId (#467)
- Bump to edition 2024 (#481)
- *(iota-sdk-types)* Make `StructTag` fields private (#486)
- Rename `Address::STD_LIB` to `Address::STD` (#488)
- Remove eyre from crates APIs (#484)
- Some nits (#483)
- Typos (#562)
- *(examples+tests)* Switch to testnet (#997)
- Remove ZkLogin and JWK (#1071)
- Remove `ExecutionTimeEstimate` related types (#1078)
- Remove `schemars` (#1073)
- Use `thiserror` for SignatureFromBytesError (#1103)
- Serde rename `BinaryUnchangedSharedKind` (#1132)
- Utils module containing write_sep (#1053) (#1128)
- Add `strum::AsRefStr` to `ExecutionError` (#1145)
- Remove unused dependencies (#1143)
- Add missing `serialization_test` for proptest types (#1146)
- Standardize derive macro ordering across codebase (#1158)
- Document JSON serialization incompatibility with JSON-RPC (#1168)
- More derived traits on `TransactionEvents` (#1174)
- Add property-based tests for move core types parsing (#1196)
- Rename enum opt/mut getters (#1138)
- Add multisig tests to iota-sdk-crypto and iota-sdk-types (#1237)
- Rename content_digest -> contents_digest (#1284)

## [0.0.1-alpha.1] - 2025-11-05

Initial Release
