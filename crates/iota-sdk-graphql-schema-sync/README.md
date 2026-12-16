# iota-sdk-graphql-schema-sync

Syncs the GraphQL schemas that `iota-sdk-graphql-client-build` registers with the node's schema, keeping what the node no longer serves until the next major release of `iota-sdk-graphql-client`.

```sh
cargo run -p iota-sdk-graphql-schema-sync -- <node schema> <our schema> [--check]
```

With `--check`, it fails instead of rewriting our schema when the two are not in sync. `make graphql-schema` syncs both schemas with the node's.
