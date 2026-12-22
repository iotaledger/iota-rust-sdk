## [1.2.0] - 2026-12-17

### 🚀 Features

- Stabilize SmartAccount and ClaimAccount (#1946)

### ⚙️ Miscellaneous Tasks

- *(grpc-types)* Regenerate types with tonic-build 0.14.11 (#1965)

## [1.1.0] - 2026-12-03

### 🚀 Features

- *(grpc-proto-build)* Gate proto definitions behind cfg predicates (#1878)
- *(grpc-types)* Add a ClaimAccount value to the transaction kind filter (#1873)
- *(grpc-proto-build)* Give unary server trait methods a default body (#1886)
- *(grpc)* Add ListSmartAccountsByKey to list the SmartAccounts a public key is attached to (#1869)

### 🐛 Bug Fixes

- *(grpc-client)* Keep collect(limit) within the limit (#1881)
- Tighten read mask paths and BCS nesting depth checks (#1879)

### ⚙️ Miscellaneous Tasks

- Wrap comments at 100 columns (#1836)

## [1.0.0] - 2026-11-20

### 🚀 Features

- Add a non-default `unstable` feature to every published crate (#1816)
- *(grpc-client)* [**breaking**] Reject gRPC responses from nodes that require a newer client (#1488)
- *(grpc-types)* [**breaking**] Add json and Display fields to Object, json_name to DynamicField (#1809)

### 🐛 Bug Fixes

- *(grpc)* Document the actual default read masks and pin them in a test (#1812)

### ⚙️ Miscellaneous Tasks

- *(grpc-types)* Regenerate types with prost-build 0.14.4 (#1750)
- *(grpc-types)* Stop deriving Eq/Hash on Transaction and TransactionEffects (#1817)

## [1.0.0-rc.1] - 2026-10-09

### 🚀 Features

- *(grpc)* View_function_call (#1291)
- *(grpc-types)* Re-export tonic, prost and prost-types (#1580)
- Re-export iota_types from every crate that names it publicly (#1581)

### 🐛 Bug Fixes

- *(iota-sdk-grpc-types)* Drop read-mask paths the Object message lacks (#1440)

### 🚜 Refactor

- Unify byte accessors as bytes()/into_bytes() (#1404)
- Align gRPC client method naming with the GraphQL client (#1408)
- *(types)* [**breaking**] Reduce the public surface of iota-sdk-types (#1473)
- *(grpc-client)* [**breaking**] Move the read masks and `skip_checks` to setters (#1555)
- *(grpc-client)* [**breaking**] Move the checkpoint streams' inputs to setters (#1557)
- *(grpc-types)* [**breaking**] Mark google.rpc messages and GrpcConversionError non-exhaustive (#1593)
- *(grpc-types)* [**breaking**] Seal MessageFields and mark MessageField non-exhaustive (#1594)
- [**breaking**] Replace bcs::Error in public signatures with iota_types::BcsError (#1591)

### 📚 Documentation

- *(grpc)* Say batch execution runs concurrently (#1641)

### ⚙️ Miscellaneous Tasks

- Add docs.rs metadata to the crates missing it (#1595)
- Use the README as the crate docs where it can carry them (#1602)
- Add crates.io and docs.rs badges to all published crate READMEs (#1642)

## [1.0.0-beta.1] - 2026-08-31

Initial Release
