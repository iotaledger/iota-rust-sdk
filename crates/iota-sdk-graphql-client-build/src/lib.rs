// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2025 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]

use std::{collections::BTreeMap, ops::Range};

use cynic_parser::{
    Span, TypeSystemDocument,
    type_system::{Definition, Description, TypeDefinition},
};

/// Register the schema to enable building custom queries using cynic derive macros queries. Call
/// this function in a `build.rs` file in your crate if you need to build custom queries.
///
/// Examples
/// ```rust,ignore
/// // build.rs file
/// fn main() {
///     let schema_name = "MYSCHEMA"
///     iota_graphql_client_build::register_schema(schema_name);
/// }
///
/// // Cargo.toml
/// ...
/// [dependencies]
/// cynic = "3.8.0"
/// ...
/// [build-dependencies]
/// iota_graphql_client_build = "VERSION_HERE"
///
/// // lib.rs
/// // Custom query
/// use cynic::QueryBuilder;
/// use iota_graphql_client::{query_types::schema, GraphQLClient};
///
/// #[derive(cynic::QueryFragment, Debug)]
/// #[cynic(schema = "MYSCHEMA", graphql_type = "Query")]
/// pub struct MyQuery {
///    pub chain_identifier: String,
/// }
///
/// #[tokio::main]
/// async fn main() {
///     let client = GraphQLClient::new_mainnet().unwrap();
///     let operation = MyQuery::build(());
///     let q = client.run_query(&operation).await.unwrap();
///     println!("{:?}", q);
/// }
/// ```
pub fn register_schema(schema_name: &str) {
    let schema = include_str!("../schema.graphql");
    let schema = if cfg!(feature = "unstable") {
        schema.to_owned()
    } else {
        strip_unstable(schema, include_str!("../unstable.graphql"))
    };
    let sdl = merge_removed(&schema, include_str!("../removed.graphql"));
    cynic_codegen::register_schema(schema_name)
        .from_sdl(&sdl)
        .expect("Failed to find GraphQL Schema")
        .as_default()
        .unwrap();
}

/// Strips the definitions the node only serves on devnet from its schema, so that the generated
/// `query_types::schema` module only has them with the `unstable` feature.
///
/// Each definition in `unstable` removes the definition of the same name from `schema`, and each
/// extension removes the fields, values or union members it lists from the definition it extends.
fn strip_unstable(schema: &str, unstable: &str) -> String {
    let document = parse(schema, "the schema");
    let mut edits = Edits::default();
    let mut union_members = BTreeMap::<&str, Vec<&str>>::new();
    let stripped_document = parse(unstable, "unstable.graphql");
    for definition in stripped_document.definitions() {
        match definition {
            Definition::Type(stripped) => {
                let range = definition_range(schema, find(&document, stripped));
                let mut range = whole_lines(schema, range);
                if let Some(blank) = line_break_at(schema, range.end) {
                    range.end += blank;
                }
                edits.replace(range, "");
            }
            Definition::TypeExtension(TypeDefinition::Union(extension)) => union_members
                .entry(extension.name())
                .or_default()
                .extend(extension.members().map(|member| member.name())),
            Definition::TypeExtension(extension) => {
                let existing = members(schema, find(&document, extension));
                for stripped in members(unstable, extension) {
                    let member = existing
                        .iter()
                        .find(|member| member.name == stripped.name)
                        .unwrap_or_else(|| {
                            panic!("`{}` must have `{}`", describe(extension), stripped.name)
                        });
                    edits.replace(whole_lines(schema, member.range.clone()), "");
                }
            }
            _ => panic!("unstable.graphql can only define and extend types"),
        }
    }
    for (name, stripped) in union_members {
        let union = find_named(&document, "union", name)
            .as_union()
            .expect("found as a union");
        let members = union
            .members()
            .map(|member| member.name())
            .collect::<Vec<_>>();
        let kept = members
            .iter()
            .filter(|member| !stripped.contains(member))
            .copied()
            .collect::<Vec<_>>();
        assert!(
            kept.len() + stripped.len() == members.len() && !kept.is_empty(),
            "`union {name}` must have `{}` among other members",
            stripped.join(" | ")
        );
        let start = union.members().next().expect("checked above").span().start;
        let end = union
            .members()
            .next_back()
            .expect("checked above")
            .span()
            .end;
        edits.replace(start..end, kept.join(" | "));
    }
    edits.apply(schema)
}

/// Merges the definitions the node removed back into its schema, so that the generated
/// `query_types::schema` module only loses items in a major release.
///
/// The fields, values and union members of each extension in `removed` are inserted at the top of
/// the definition it extends, as cynic ignores extensions, except that a field the definition
/// still has replaces its signature there, e.g. to restore a removed argument. Each other
/// definition in `removed` is appended to the schema.
fn merge_removed(schema: &str, removed: &str) -> String {
    let document = parse(schema, "the schema");
    let mut edits = Edits::default();
    let mut appended = String::new();
    for definition in parse(removed, "removed.graphql").definitions() {
        match definition {
            Definition::Type(restored) => {
                appended.push_str("\n\n");
                appended.push_str(&removed[definition_range(removed, restored)]);
            }
            Definition::TypeExtension(extension @ TypeDefinition::Union(added)) => {
                let union = find(&document, extension)
                    .as_union()
                    .expect("found as a union");
                let end = union
                    .members()
                    .next_back()
                    .unwrap_or_else(|| panic!("`union {}` must have members", union.name()))
                    .span()
                    .end;
                for member in added.members() {
                    edits.replace(end..end, format!(" | {}", member.name()));
                }
            }
            Definition::TypeExtension(extension) => {
                let existing = members(schema, find(&document, extension));
                let first = existing
                    .first()
                    .unwrap_or_else(|| panic!("`{}` must not be empty", describe(extension)));
                let top = whole_lines(schema, first.range.clone()).start;
                let indent = &schema[top..first.range.start];
                for restored in members(removed, extension) {
                    match existing.iter().find(|member| member.name == restored.name) {
                        Some(member) => edits.replace(
                            member.signature_start..member.range.end,
                            &removed[restored.signature_start..restored.range.end],
                        ),
                        None => edits
                            .replace(top..top, format!("{indent}{}\n", &removed[restored.range])),
                    }
                }
            }
            _ => panic!("removed.graphql can only define and extend types"),
        }
    }
    let mut schema = edits.apply(schema);
    schema.push_str(&appended);
    schema
}

fn parse(sdl: &str, source: &str) -> TypeSystemDocument {
    cynic_parser::parse_type_system_document(sdl)
        .unwrap_or_else(|error| panic!("{source} must be valid GraphQL SDL: {error}"))
}

/// Returns the definition in `document` with the name and kind of `ty`.
fn find<'a>(document: &'a TypeSystemDocument, ty: TypeDefinition) -> TypeDefinition<'a> {
    find_named(document, keyword(ty), ty.name())
}

fn find_named<'a>(document: &'a TypeSystemDocument, kind: &str, name: &str) -> TypeDefinition<'a> {
    document
        .definitions()
        .find_map(|definition| match definition {
            Definition::Type(ty) if ty.name() == name && keyword(ty) == kind => Some(ty),
            _ => None,
        })
        .unwrap_or_else(|| panic!("`{kind} {name}` is not defined in the schema"))
}

fn keyword(ty: TypeDefinition) -> &'static str {
    match ty {
        TypeDefinition::Scalar(_) => "scalar",
        TypeDefinition::Object(_) => "type",
        TypeDefinition::Interface(_) => "interface",
        TypeDefinition::Union(_) => "union",
        TypeDefinition::Enum(_) => "enum",
        TypeDefinition::InputObject(_) => "input",
    }
}

fn describe(ty: TypeDefinition) -> String {
    format!("{} {}", keyword(ty), ty.name())
}

/// The range of `ty` in its document `text`, including its description.
fn definition_range(text: &str, ty: TypeDefinition) -> Range<usize> {
    let start = ty
        .description()
        .map_or(ty.span().start, |description| description.span().start);
    start..start + text[start..ty.span().end].trim_end().len()
}

/// A field of an object, interface or input object, or a value of an enum.
struct Member<'a> {
    name: &'a str,
    /// The range of the member in its document, including its description.
    range: Range<usize>,
    /// Where the member starts after its description.
    signature_start: usize,
}

impl<'a> Member<'a> {
    /// `span` may start at the end of the previous token and end at the start of the next one in
    /// `text`.
    fn new(
        text: &str,
        name: &'a str,
        description: Option<Description>,
        name_span: Span,
        span: Span,
    ) -> Self {
        let start = description.map_or(name_span.start, |description| description.span().start);
        let end = start + text[start..span.end].trim_end().len();
        Self {
            name,
            range: start..end,
            signature_start: name_span.start,
        }
    }
}

/// Returns the members of `ty`, whose document is `text`.
fn members<'a>(text: &str, ty: TypeDefinition<'a>) -> Vec<Member<'a>> {
    match ty {
        TypeDefinition::Object(object) => object
            .fields()
            .map(|field| {
                Member::new(
                    text,
                    field.name(),
                    field.description(),
                    field.name_span(),
                    field.span(),
                )
            })
            .collect(),
        TypeDefinition::Interface(interface) => interface
            .fields()
            .map(|field| {
                Member::new(
                    text,
                    field.name(),
                    field.description(),
                    field.name_span(),
                    field.span(),
                )
            })
            .collect(),
        TypeDefinition::InputObject(input) => input
            .fields()
            .map(|field| {
                Member::new(
                    text,
                    field.name(),
                    field.description(),
                    field.name_span(),
                    field.span(),
                )
            })
            .collect(),
        TypeDefinition::Enum(enumeration) => enumeration
            .values()
            .map(|value| {
                Member::new(
                    text,
                    value.value(),
                    value.description(),
                    value.value_span(),
                    value.span(),
                )
            })
            .collect(),
        TypeDefinition::Scalar(_) | TypeDefinition::Union(_) => {
            panic!("`{}` has no fields or values", describe(ty))
        }
    }
}

/// Widens `range` to the whole lines it spans, line break included, if nothing else is on them.
fn whole_lines(text: &str, range: Range<usize>) -> Range<usize> {
    let before = text[..range.start].trim_end_matches([' ', '\t']);
    let after = text[range.end..].trim_start_matches([' ', '\t']);
    let starts_line = before.is_empty() || before.ends_with('\n');
    match line_break_at(after, 0) {
        Some(line_break) if starts_line => before.len()..text.len() - after.len() + line_break,
        _ => range,
    }
}

/// Returns the length of the line break at `offset` in `text`, if there is one.
fn line_break_at(text: &str, offset: usize) -> Option<usize> {
    ["\n", "\r\n"]
        .into_iter()
        .find(|line_break| text[offset..].starts_with(line_break))
        .map(str::len)
}

/// Replacements of ranges of a document, applied together so that they all refer to its original
/// offsets.
#[derive(Default)]
struct Edits(Vec<(Range<usize>, String)>);

impl Edits {
    fn replace(&mut self, range: Range<usize>, text: impl Into<String>) {
        self.0.push((range, text.into()));
    }

    fn apply(mut self, text: &str) -> String {
        self.0.sort_by_key(|(range, _)| (range.start, range.end));
        let mut edited = String::with_capacity(text.len());
        let mut offset = 0;
        for (range, replacement) in self.0 {
            assert!(
                range.start >= offset,
                "`{}` is edited twice",
                &text[range.start..offset]
            );
            edited.push_str(&text[offset..range.start]);
            edited.push_str(&replacement);
            offset = range.end;
        }
        edited.push_str(&text[offset..]);
        edited
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEMA: &str = "type Query {\n\ta: Int\n}\ntype QueryExt implements Node {\n\tb: Int\n}\nenum Kind {\n\tA\n}\n";

    #[test]
    fn extensions_are_merged_into_their_definition() {
        let removed = "extend type QueryExt {\n\tc: Int\n}\nextend type Query {\n\td: Int\n}\nextend enum Kind {\n\tB\n}\n";
        assert_eq!(
            merge_removed(SCHEMA, removed),
            "type Query {\n\td: Int\n\ta: Int\n}\ntype QueryExt implements Node {\n\tc: Int\n\tb: Int\n}\nenum Kind {\n\tB\n\tA\n}\n"
        );
    }

    #[test]
    fn fields_still_defined_are_replaced() {
        let schema = "type Query {\n\t\"\"\"\n\tA.\n\t\"\"\"\n\ta(first: Int): Int\n\tab: Int\n}\n";
        let removed = "extend type Query {\n\t\"\"\"\n\tGone.\n\t\"\"\"\n\ta(first: Int, limit: Int): Int\n\t\"\"\"\n\tB.\n\t\"\"\"\n\tb: Int\n}\n";
        assert_eq!(
            merge_removed(schema, removed),
            "type Query {\n\t\"\"\"\n\tB.\n\t\"\"\"\n\tb: Int\n\t\"\"\"\n\tA.\n\t\"\"\"\n\ta(first: Int, limit: Int): Int\n\tab: Int\n}\n"
        );
    }

    #[test]
    fn other_definitions_are_appended() {
        let removed = "# comment\n\"\"\"\nGone.\n\"\"\"\ntype Gone {\n\te: Int\n}\n";
        assert_eq!(
            merge_removed(SCHEMA, removed),
            format!("{SCHEMA}\n\n\"\"\"\nGone.\n\"\"\"\ntype Gone {{\n\te: Int\n}}")
        );
    }

    #[test]
    fn scalars_are_stripped() {
        assert_eq!(
            strip_unstable("scalar A\n\nscalar B\n", "scalar A\n"),
            "scalar B\n"
        );
    }

    #[test]
    fn union_extensions_add_members() {
        assert_eq!(
            merge_removed("union Kind = A\n", "extend union Kind = B | C\n"),
            "union Kind = A | B | C\n"
        );
    }

    #[test]
    fn crlf_line_endings_merge_like_lf_ones() {
        let schema = "type Query {\n\t\"\"\"\n\tA.\n\t\"\"\"\n\ta(first: Int): Int\n}\n";
        let removed = "extend type Query {\n\ta(first: Int, limit: Int): Int\n\tb: Int\n}\n";
        assert_eq!(
            merge_removed(
                &schema.replace('\n', "\r\n"),
                &removed.replace('\n', "\r\n")
            )
            .replace("\r\n", "\n"),
            merge_removed(schema, removed)
        );
    }

    #[test]
    #[should_panic(expected = "`type Missing` is not defined in the schema")]
    fn extending_an_unknown_definition_panics() {
        merge_removed(SCHEMA, "extend type Missing {\n\tf: Int\n}\n");
    }

    #[test]
    fn removed_definitions_merge_into_the_schema() {
        let schema = merge_removed(
            include_str!("../schema.graphql"),
            include_str!("../removed.graphql"),
        );
        assert_eq!(schema.matches(", scanLimit: Int @deprecated").count(), 12);
    }

    const UNSTABLE_SCHEMA: &str = "\"\"\"\nNew.\n\"\"\"\nunion New = A\n\ntype Query {\n\ta: Int\n\t\"\"\"\n\tNew.\n\t\"\"\"\n\tb: Int\n}\n\ntype A {\n\tc: Int\n}\n\nunion Kind = A | B | C\n";

    #[test]
    fn unstable_definitions_are_stripped() {
        let unstable = "# comment\n\n\"\"\"\nNew.\n\"\"\"\nunion New = A\n\ntype A {\n\tc: Int\n}\n\nextend union Kind = A | C\n\nextend type Query {\n\t\"\"\"\n\tNew.\n\t\"\"\"\n\tb: Int\n}\n";
        assert_eq!(
            strip_unstable(UNSTABLE_SCHEMA, unstable),
            "type Query {\n\ta: Int\n}\n\nunion Kind = B\n"
        );
    }

    #[test]
    fn crlf_line_endings_strip_like_lf_ones() {
        let unstable = "\"\"\"\nNew.\n\"\"\"\nunion New = A\n\nextend union Kind = A | C\n\nextend type Query {\n\tb: Int\n}\n";
        assert_eq!(
            strip_unstable(
                &UNSTABLE_SCHEMA.replace('\n', "\r\n"),
                &unstable.replace('\n', "\r\n")
            )
            .replace("\r\n", "\n"),
            strip_unstable(UNSTABLE_SCHEMA, unstable)
        );
    }

    #[test]
    #[should_panic(expected = "`union Kind` must have `D` among other members")]
    fn stripping_an_unknown_union_member_panics() {
        strip_unstable(UNSTABLE_SCHEMA, "extend union Kind = D\n");
    }

    #[test]
    #[should_panic(expected = "`type Query` must have `c`")]
    fn stripping_an_unknown_field_panics() {
        strip_unstable(UNSTABLE_SCHEMA, "extend type Query {\n\tc: Int\n}\n");
    }

    #[test]
    #[should_panic(expected = "`type B` is not defined in the schema")]
    fn stripping_an_unknown_definition_panics() {
        strip_unstable(UNSTABLE_SCHEMA, "type B {\n\tc: Int\n}\n");
    }

    #[test]
    fn unstable_definitions_strip_from_the_schema() {
        let schema = strip_unstable(
            include_str!("../schema.graphql"),
            include_str!("../unstable.graphql"),
        );
        for name in [
            "AccountClaimKind",
            "ClaimAccountTransaction",
            "SmartAccountClaim",
            "CLAIM_ACCOUNT",
            "TransactionDependencyInput",
            "smartAccounts",
            "SmartAccountFilter",
            "ledgerView:",
            "LedgerView",
            "LedgerViewKind",
        ] {
            assert!(!schema.contains(name), "`{name}` is still in the schema");
        }
        merge_removed(&schema, include_str!("../removed.graphql"));
    }
}
