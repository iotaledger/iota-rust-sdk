## [1.2.0] - 2026-12-17

### 🚀 Features

- Stabilize SmartAccount and ClaimAccount (#1946)

### 🐛 Bug Fixes

- *(graphql-client-build)* Parse the schema files instead of matching their lines (#1952)

### ⚙️ Miscellaneous Tasks

- *(graphql)* Sync the schema and gate the smartAccounts query behind unstable (#1908)
- *(graphql)* Sync the schema with the monorepo (#1912)
- *(graphql)* Sync the schema and gate the ledgerView query behind unstable (#1932)

## [1.1.0] - 2026-12-03

### 🚀 Features

- *(graphql)* Sync the schema and gate the ClaimAccount kind behind unstable (#1864)

### ⚙️ Miscellaneous Tasks

- *(graphql)* Sync the schema with the monorepo (#1838)
- Wrap comments at 100 columns (#1836)
- *(graphql)* Sync the schema with the monorepo (#1841)
- *(graphql)* Gate the transaction dependency input behind unstable (#1865)
- *(graphql)* Sync the schema and keep the removed scanLimit argument (#1867)

## [1.0.0] - 2026-11-20

### 🚀 Features

- Add a non-default `unstable` feature to every published crate (#1816)

### ⚙️ Miscellaneous Tasks

- *(graphql)* Sync the schema with the monorepo (#1825)

## [1.0.0-rc.1] - 2026-10-09

### 🐛 Bug Fixes

- *(graphql-client)* [**breaking**] Return a GraphQLResult from the network constructors (#1638)

### 🚜 Refactor

- [**breaking**] Rename `Client` to `GrpcClient` and `GraphQLClient` (#1503)

### ⚙️ Miscellaneous Tasks

- [**breaking**] Update dependencies (#1346)
- Sync the GraphQL schema and add a nightly drift check (#1529)
- *(graphql)* Sync the schema with the monorepo (#1531)
- *(graphql)* Sync the schema with the monorepo (#1639)
- Use the README as the crate docs where it can carry them (#1602)
- Add crates.io and docs.rs badges to all published crate READMEs (#1642)

## [1.0.0-beta.1] - 2026-08-31

### 🐛 Bug Fixes

- *(iota-sdk-graphl-client-build)* Update iotaTotalSupply type from Int to BigInt (#416)
- *(graphql)* Reconstruct CheckpointSummary from bcs (#1235)

### ⚙️ Miscellaneous Tasks

- Fix broken links (#443)
- Bump to edition 2024 (#481)
- Add clippy:redundant_clone to workspace lints (#1035)
- Remove ZkLogin and JWK (#1071)
- *(graphql)* Remove WRAPPED_OR_DELETED from ObjectKind (#1216)
- *(graphql)* Update schema (#1389)

## [0.0.1-alpha.1] - 2025-11-07

Initial Release
