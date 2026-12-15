## [3.0.0-rc.1] - 2026-12-15

### 🚀 Features

- Re-add wasm support for GraphQL subscription streams (#1438)
- Add the gRPC client to the FFI bindings (#1477)
- [**breaking**] Hold at most one complex transaction filter (#1461)
- *(graphql-client)* [**breaking**] Append Move view call arguments and take the function by package, module and name (#1353)
- *(ffi)* [**breaking**] Expose Ledger and LedgerSigner to the bindings (#1772)
- *(ffi)* Accept a Ledger transport supplied by the host language (#1792)

### 🚜 Refactor

- *(iota-sdk-ffi)* [**breaking**] Hand Go and TypeScript an FFI map object (#1491)
- *(iota-sdk-ffi)* [**breaking**] Keep the key order of maps read out of a BTreeMap (#1505)
- *(txn-builder)* [**breaking**] Make gas sponsorship a capability the caller passes in (#1504)
- *(iota-sdk-ffi)* [**breaking**] Prefix every gRPC and GraphQL FFI type with its client name (#1571)
- *(graphql)* [**breaking**] Subscription filters to enum-based API (#1644)
- *(graphql-client)* [**breaking**] Take SDK types instead of strings (#1654)

### ⚙️ Miscellaneous Tasks

- Bump the pinned wasm-bindgen CLI to 0.2.128 (#1470)
- Run the flaky examples against localnet (#1471)
- *(docs)* Point localnet instructions at iota-localnet (#1509)
- [**breaking**] Update dependencies (#1346)
- Fix nits in the binding examples and print digests, addresses and object ids through Display (#1550)
- *(ci)* Install wasm-bindgen-cli 0.2.130 to match the wasm-bindgen release (#1757)
- *(ci)* Pin wasm-bindgen and install the wasm-bindgen CLI from that pin (#1758)
- Fix lints reported by Rust 1.100 (#1806)
- Document Ledger signing in the binding READMEs (#1793)

## [3.0.0-beta.1] - 2026-09-02

### 🚀 Features

- Add `iota-sdk-move-types` crate (#1124)
- *(wasm)* Add release example (#1225)
- Add distinct digest newtype wrappers (#1232)
- *(bindings)* Update to uniffi 31 (#1029)
- *(iota-sdk-transaction-builder)* Add authorize_upgrade and commit_upgrade helpers (#1339)
- Add transaction_builder constructors to the clients (#1359)
- *(iota-sdk-types)* Derive the object sets from TransactionEffectsV1 (#1331)
- *(bindings)* Expose the tree-style Display as to_display_string() (#1372)

### 🐛 Bug Fixes

- Apply PaginationFilter direction default in wasm bindings (#1230)
- *(examples)* Avoid type-only object queries that time out (#1296)

### 🚜 Refactor

- [**breaking**] Use US English spellings in comments and public APIs (#1322)
- [**breaking**] Rename generate to random_with and pair every random_with with random (#1344)
- Name type_ fields after the type they hold (#1369)
- *(iota-sdk-ffi)* Align MultisigAggregator with the validator aggregator (#1380)
- Move BCS/JSON conversions onto their types (#1378)
- *(iota-sdk-ffi)* [**breaking**] Derive the remote uniffi types as local mirrors (#1392)
- Spell out transaction in client API names (#1388)
- Unify option-accessor spelling to opt_x (#1391)

### ⚙️ Miscellaneous Tasks

- Make transaction data/effects tests localnet-stable (#1281)
- Re-enable the Move view call examples (#1348)

## [3.0.0-alpha.1] - 2026-06-16

Initial Release
