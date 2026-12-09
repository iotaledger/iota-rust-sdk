// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Default bodies for the unary methods of the generated server traits.
//!
//! tonic generates every server trait method without a body, so adding an RPC to an existing
//! service adds a required method to a public trait, which breaks every implementation of it. With
//! a default body that returns `Status::unimplemented`, adding a unary RPC, or removing the `cfg`
//! that gates one, only adds a method.
//!
//! Streaming methods keep tonic's output. A server-streaming method returns an associated stream
//! type, which cannot have a default, and tonic's own `generate_default_stubs` replaces that type
//! with a boxed stream, which would change the signature of the existing methods.

use std::path::Path;

use heck::ToSnakeCase;
use prost_reflect::DescriptorPool;
use regex::Regex;

/// Gives the server trait method of every unary RPC in `pool` a default body returning
/// `Status::unimplemented`.
pub fn add_default_bodies(pool: &DescriptorPool, out_dir: &Path) {
    for service in pool.services() {
        for method in service.methods() {
            if method.is_client_streaming() || method.is_server_streaming() {
                continue;
            }
            let path = out_dir.join(format!("{}.rs", service.package_name()));
            let content = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
            let content = add_default_body(&content, &method.name().to_snake_case())
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            std::fs::write(&path, content).unwrap();
        }
    }
}

/// Replaces the `;` ending the server trait declaration of `method` with a body returning
/// `Status::unimplemented`.
fn add_default_body(content: &str, method: &str) -> Result<String, String> {
    // The client method is `pub async fn`, so this only matches the server trait declaration.
    let declaration = Regex::new(&format!(
        r"(?m)^([ \t]*)async fn {}\(",
        regex::escape(method)
    ))
    .unwrap();
    let mut matches = declaration.captures_iter(content);
    let (Some(captures), None) = (matches.next(), matches.next()) else {
        return Err(format!(
            "expected exactly one server trait declaration of `{method}`"
        ));
    };
    let indent = captures.get(1).unwrap().as_str();
    let start = captures.get(0).unwrap().end();
    let end = start
        + content[start..]
            .find([';', '{'])
            .ok_or_else(|| format!("no `;` after the declaration of `{method}`"))?;
    if content.as_bytes()[end] == b'{' {
        return Err(format!("the declaration of `{method}` already has a body"));
    }
    if !content[..end].ends_with('>') {
        return Err(format!(
            "the declaration of `{method}` does not end with the `Result` type tonic generates"
        ));
    }

    let body = format!(
        " {{\n{indent}    Err(tonic::Status::unimplemented(\"Not yet implemented\"))\n{indent}}}"
    );
    let mut updated = content.to_owned();
    updated.replace_range(end..=end, &body);
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::add_default_body;

    const GENERATED: &str = r#"pub mod service_client {
    impl ServiceClient {
        pub async fn get_thing(
            &mut self,
            request: impl tonic::IntoRequest<super::GetThingRequest>,
        ) -> std::result::Result<tonic::Response<super::GetThingResponse>, tonic::Status> {
            self.inner.unary(req, path, codec).await
        }
    }
}
pub mod service_server {
    #[async_trait]
    pub trait Service: std::marker::Send + std::marker::Sync + 'static {
        async fn get_thing(
            &self,
            request: tonic::Request<super::GetThingRequest>,
        ) -> std::result::Result<
            tonic::Response<super::GetThingResponse>,
            tonic::Status,
        >;
        async fn get_other(
            &self,
            request: tonic::Request<super::GetOtherRequest>,
        ) -> std::result::Result<
            tonic::Response<super::GetOtherResponse>,
            tonic::Status,
        >;
    }
}
"#;

    #[test]
    fn adds_a_body_to_the_server_trait_method_only() {
        let updated = add_default_body(GENERATED, "get_thing").unwrap();
        assert_eq!(
            updated,
            GENERATED.replacen(
                "            tonic::Response<super::GetThingResponse>,\n            tonic::Status,\n        >;",
                "            tonic::Response<super::GetThingResponse>,\n            tonic::Status,\n        > {\n            Err(tonic::Status::unimplemented(\"Not yet implemented\"))\n        }",
                1
            )
        );
    }

    #[test]
    fn fails_without_a_server_trait_declaration() {
        assert!(add_default_body(GENERATED, "get_missing").is_err());
    }

    #[test]
    fn fails_when_the_declaration_already_has_a_body() {
        let updated = add_default_body(GENERATED, "get_thing").unwrap();
        assert!(add_default_body(&updated, "get_thing").is_err());
    }
}
