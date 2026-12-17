## [1.2.0] - 2026-12-17

### 🚀 Features

- Stabilize SmartAccount and ClaimAccount (#1946)

### ⚙️ Miscellaneous Tasks

- *(iota-sdk-move-types)* Correct the UpgradeCap version doc (#1945)

## [1.1.0] - 2026-12-03

### 🚀 Features

- *(iota-sdk-move-types)* Add the Move types of the Default IOTA Account behind unstable (#1853)
- *(iota-sdk-move-types)* Add the account public key and built-in authenticator helpers of the node (#1877)

### ⚙️ Miscellaneous Tasks

- Wrap comments at 100 columns (#1836)

## [1.0.0] - 2026-11-20

### 🚀 Features

- *(iota-sdk-move-types)* Convert an ascii::String or Url into a String (#1732)
- *(iota-sdk-move-types)* Implement MoveType for the dynamic field key mirrors (#1740)
- *(iota-sdk-move-types)* Add PoolTokenExchangeRate::rate, Setting::read_value, IotaTreasuryCap getters and Upgrade* constructors (#1730)
- Add a non-default `unstable` feature to every published crate (#1816)

### 🐛 Bug Fixes

- *(move-types)* [**breaking**] Write u64 and u128 fields as strings in human-readable formats (#1766)
- [**breaking**] Replace primitive_types::U256 with iota_sdk_types::U256 (#1820)

### ⚙️ Miscellaneous Tasks

- Fix lints reported by Rust 1.100 (#1806)
- Replace deprecated filetime::set_file_mtime with std::fs::set_times (#1808)

## [1.0.0-rc.2] - 2026-10-23

### 🚀 Features

- *(iota-sdk-move-types)* Convert a Move string into a String (#1604)
- *(iota-sdk-move-types)* Convert a VecMap of Move strings into Strings (#1723)

### 🐛 Bug Fixes

- *(iota-sdk-move-types)* [**breaking**] Map Rust String to 0x1::string::String (#1694)

## [1.0.0-rc.1] - 2026-10-09

### 🚀 Features

- Add typed move_objects queries for GraphQL and gRPC (#1439)
- Re-export iota_types from every crate that names it publicly (#1581)

### 🐛 Bug Fixes

- *(graphql-client)* [**breaking**] Return a GraphQLResult from the network constructors (#1638)

### 🚜 Refactor

- [**breaking**] Rename `Client` to `GrpcClient` and `GraphQLClient` (#1503)
- [**breaking**] Remove dead and inconsistent public API before 1.0 (#1574)
- *(graphql-client)* [**breaking**] Return query objects from the paginated methods (#1569)
- *(graphql-client)* [**breaking**] Return query objects from the methods with optional inputs (#1575)
- [**breaking**] Replace bcs::Error in public signatures with iota_types::BcsError (#1591)
- [**breaking**] Share MoveType between move-types and the transaction builder (#1544)
- *(iota-sdk-move-types)* [**breaking**] Return X<()> from try_from_object_with_type on phantom mirrors (#1630)
- *(graphql-client)* [**breaking**] Take SDK types instead of strings (#1654)

### ⚙️ Miscellaneous Tasks

- Bring BCS ABNF doc comments in line with the generated schema (#1485)
- [**breaking**] Update dependencies (#1346)
- Add docs.rs metadata to the crates missing it (#1595)
- Add crates.io and docs.rs badges to all published crate READMEs (#1642)

## [1.0.0-beta.1] - 2026-08-31

Initial Release
