# iota-proto-build

Code generation tool for IOTA gRPC protocol buffers.

## Purpose

This tool generates Rust code from `.proto` files with additional field masking support. It creates:

- Standard prost/tonic gRPC types
- Field constants and `MessageFields` trait implementations
- Field path builders for constructing field masks

## Usage

Run this tool whenever you modify `.proto` files.

```bash
make grpc
```

**NOTE**: After generating files, the tool checks if any generated code changed. If changes are detected, you should commit them to keep the generated code in sync with the proto definitions.

## Output

Generated files are written to `crates/iota-sdk-grpc-types/src/proto/generated/`:

- `iota.grpc.v1.*.rs` - Standard protobuf types
- `iota.grpc.v1.*.field_info.rs` - Field metadata and builders

**Important**: Commit the generated files to git. They are part of the source code, not build artifacts.

## When to Regenerate

- After adding or modifying `.proto` files
- After changing message structures or fields
- After updating proto dependencies

## Proto Files Location

Source proto files: `crates/iota-sdk-grpc-types/proto/iota/grpc/v1/`

## Selective Accessor Generation

iota-protoc-build supports selective accessor generation via custom proto options at both the message and field level.

You can annotate individual fields using the `field_accessors` option:

```protobuf
import "iota/grpc/options.proto";

message ObjectRequest {
  optional ObjectReference object_ref = 1 [(iota.grpc.field_accessors) = "set,with"];
}
```

Or set default accessors for all fields in a message using the `message_accessors` option:

```protobuf
message Transaction {
  option (iota.grpc.message_accessors) = "with";

  optional Digest digest = 1;  // Gets with_digest() from message default
  optional BcsData bcs = 2 [(iota.grpc.field_accessors) = "with,set"];  // Overrides: gets both with_bcs() and set_bcs()
}
```

Both options accept a comma-separated list of accessor types:

**Individual Accessor Types:**

- `getter` - `field()` returns value or default (see limitations below)
- `getter_opt` - `field_opt()` returns `Option<&T>`
- `set` - `set_field()` setter method (mutable, modifies in place)
- `with` - `with_field()` builder-pattern setter (consumes self, returns modified self)
- `mut` - `field_mut()` returns `&mut T`
- `mut_opt` - `field_opt_mut()` returns `Option<&mut T>`

**Special Keywords:**

- `all` - Generates all accessor types (getter, getter_opt, set, with, mut, mut_opt)
  - **Note:** Cannot be combined with other accessor types
  - **Note:** Automatically includes default helpers when getter methods are generated
- `default` - Generates only `const_default()` and `default_instance()` helper functions
  - **Note:** Cannot be combined with `getter` or `all` (redundant, since getter includes defaults)
  - **Use case:** For fields that need default helpers but don't want getter methods (e.g., `"set,with,default"`)

## Feature-Gated Definitions

A message, field, enum variant or RPC method can be compiled only when a `cfg` predicate holds, written as inside `#[cfg(...)]`. Use it to put definitions the node only serves on devnet behind the `unstable` feature of `iota-sdk-grpc-types`:

```protobuf
service StateService {
  rpc ListSmartAccountsByKey(ListSmartAccountsByKeyRequest) returns (ListSmartAccountsByKeyResponse) {
    option (iota.grpc.method_cfg) = 'feature = "unstable"';
  }
}

message ListSmartAccountsByKeyRequest {
  option (iota.grpc.message_cfg) = 'feature = "unstable"';
}

message Object {
  optional bytes new_field = 9 [(iota.grpc.field_cfg) = 'any(feature = "unstable", test)'];
}

enum TransactionKind {
  CLAIM_ACCOUNT = 8 [(iota.grpc.enum_variant_cfg) = 'feature = "unstable"'];
}
```

Definitions nested in a gated message are gated by its predicate too. A field or method using a gated message or enum must only exist when that type does, and the build fails otherwise. Oneof members can't be gated. Remove the option and regenerate once the definition is served on testnet and mainnet.
