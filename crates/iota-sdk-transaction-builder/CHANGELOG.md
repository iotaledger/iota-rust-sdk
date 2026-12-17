## [1.2.0] - 2026-12-17

### 🚀 Features

- *(transaction-builder)* Add tracing spans for the build steps and gas station requests (#1931)

### 🐛 Bug Fixes

- *(grpc-client)* Make Finalized wait for the node's indexes and document IndexedOnNode staleness (#1849)
- *(transaction-builder)* Build the gas station's default client with TLS features (#1788)
- *(transaction-builder)* Transfer the merged coin, not the merge result (#1856)

### ⚙️ Miscellaneous Tasks

- Allow deprecated rustls ring default_provider (#1905)
- *(transaction-builder)* Document sending whole coins with send_coins (#1858)
- Document logging and tracing and add a tracing example (#1966)

## [1.1.0] - 2026-12-03

### 🚀 Features

- Sign with a Ledger through the transaction builder (#1705)

### 🐛 Bug Fixes

- *(transaction-builder)* Count a gas coin served on several pages once (#1801)
- *(transaction-builder)* Reject a client gas price or budget above the protocol limits (#1848)
- Keep endpoint credentials out of Debug, error and log output (#1748)
- *(transaction-builder)* Reject gas coins not owned by the gas owner (#1799)

### ⚙️ Miscellaneous Tasks

- Wrap comments at 100 columns (#1836)
- Wrap the Ledger comments at 100 columns (#1852)

## [1.0.0] - 2026-11-20

### 🚀 Features

- Add a non-default `unstable` feature to every published crate (#1816)
- *(iota-sdk-types,iota-sdk-transaction-builder)* Add the transaction dependency input and execution error (#1777)

### 🐛 Bug Fixes

- Reject a sponsor digest that doesn't match the signed transaction (#1747)
- *(transaction-builder)* Reject an answer for a different object than requested (#1718)
- *(transaction-builder)* Reject transactions whose commands name missing inputs or results (#1719)
- *(transaction-builder)* Reject a gas sponsor that names the sender as the gas owner (#1768)
- *(transaction-builder)* Keep the path of the gas station URL (#1743)
- [**breaking**] Replace primitive_types::U256 with iota_sdk_types::U256 (#1820)

### ⚙️ Miscellaneous Tasks

- Fix lints reported by Rust 1.100 (#1806)

## [1.0.0-rc.2] - 2026-10-23

### ⚙️ Miscellaneous Tasks

- Document that a failed wait after execution loses the effects (#1665)

## [1.0.0-rc.1] - 2026-10-09

### 🚀 Features

- *(txn-builder)* Add divide_coin (#1495)
- *(iota-sdk-ffi)* Add wait_for_transaction to the gRPC client (#1526)
- Re-export iota_types from every crate that names it publicly (#1581)

### 🐛 Bug Fixes

- *(txn-builder)* Address the state's own command, not the last one (#1496)
- *(txn-builder)* Resolve `Receiving<ObjectId>` to `Input::Receiving`, not `ImmutableOrOwned` (#1497)
- *(txn-builder)* Reject object-owned objects passed as owned inputs (#1539)

### 🚜 Refactor

- Give the transaction builder a specific error name (#1480)
- *(txn-builder)* [**breaking**] Reduce the public surface of iota-sdk-transaction-builder (#1475)
- *(txn-builder)* [**breaking**] Make gas sponsorship a capability the caller passes in (#1504)
- [**breaking**] Remove dead and inconsistent public API before 1.0 (#1574)
- *(iota-sdk-types)* [**breaking**] Drop the immutable account object from MoveAuthenticatorV1 (#1633)
- *(graphql)* [**breaking**] Make query types private and export unnameable trait bounds (#1573)
- [**breaking**] Replace bcs::Error in public signatures with iota_types::BcsError (#1591)
- [**breaking**] Share MoveType between move-types and the transaction builder (#1544)
- *(transaction-builder)* [**breaking**] Drop PTBArgumentList::push_args and push_inputs (#1661)

### ⚙️ Miscellaneous Tasks

- Name the enum in every exhaustiveness fallback message (#1455)
- [**breaking**] Update dependencies (#1346)
- Add docs.rs metadata to the crates missing it (#1595)
- Drop the doc(cfg) attributes rustdoc now derives from cfg (#1600)
- Use the README as the crate docs where it can carry them (#1602)

## [1.0.0-beta.1] - 2026-08-31

### 🚀 Features

- *(transaction-builder)* Add support for extensible async signer (#445)
- Make sure `iota-sdk` is wasm compatible (#476)
- *(ci)* Add license check workflow (#480)
- Make public enums non_exhaustive (#487)
- Add Move Authenticator support (#442)
- *(transaction-builder)* Add `DryRunResult` associated type to `ClientMethods` (#508)
- *(iota-sdk-graphql-client)* Add move_view_call (#516)
- *(transaction-builder)* Add `set_sender` method (#549)
- *(types)* Add versioning to MoveAuthenticator (#1002)
- *(scripts)* Add cargo sort script (#1061)
- Use Version struct over type def (#1084)
- *(types)* Enhance Identifier, TypeTag and StructTag (#1092)
- ObjectReference changes for monorepo (#522) (#1097)
- *(iota-sdk-types)* [**breaking**] Add Input consts and methods (#1105)
- `TransactionKind` improvements (#1130)
- *(transaction-builder)* Impl TryFrom<Transaction> for TransactionBuilder (#1129)
- *(transaction-builder)* Re-export dry run types (#1144)
- Update `TransactionEffects` (#580)
- *(iota-sdk-types)* Update `Object` (#1186)
- Implement ClientMethods for the gRPC client (#1190)
- Changes to `MoveAuthenticator` (#1231)
- Add distinct digest newtype wrappers (#1232)
- *(txn-builder)* Add `finish_kind` and `gas_refs` (#1289)
- *(txn-builder)* Resolve input objects in one request (#1290)
- *(grpc)* Improve client API with typed per-endpoint read masks (#1253)
- Add a multi-recipient pay helper to the transaction builder (#1278)
- *(iota-sdk-transaction-builder)* Add authorize_upgrade and commit_upgrade helpers (#1339)
- *(transaction-builder)* Split transaction builder client trait (#1280)

### 🐛 Bug Fixes

- *(iota-sdk-transaction-builder)* Always wait for gas station tx to be indexed (#536)
- *(tx-builder)* Fix WaitForTx::Indexed usage and docs (#548)
- *(transaction-builder)* Send TransactionMetadata in dry-run to avoid gas_budget=0 (#1042)
- *(txn-builder)* Paginate auto gas-coin selection (#1162)
- Correct wasm getrandom configuration for downstream consumers (#1193)

### 🚜 Refactor

- Reverse dependency between graphql-client and transaction-builder (#530)
- [**breaking**] Rename TransactionBuilder::arg to result (#1338)
- [**breaking**] Rename generate to random_with and pair every random_with with random (#1344)
- Name type_ fields after the type they hold (#1369)
- Rename TransactionBuilder::set_sender to sender and make it chainable (#1382)
- Spell out transaction in client API names (#1388)

### ⚙️ Miscellaneous Tasks

- Bump to edition 2024 (#481)
- *(iota-sdk-types)* Make `StructTag` fields private (#486)
- Rename `Address::STD_LIB` to `Address::STD` (#488)
- *(transaction-builder)* Rename `name` to `assign` (#482)
- *(examples+tests)* Switch to testnet (#997)
- Add clippy:redundant_clone to workspace lints (#1035)
- Standardize derive macro ordering across codebase (#1158)
- Rename `ClientMethods` to `TransactionBuilderClient` (#1198)
- Add missing crate metadata and README files (#1386)

## [0.0.1-alpha.1] - 2025-11-07

Initial Release
