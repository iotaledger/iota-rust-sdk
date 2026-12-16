// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]

use std::ops::Range;

use cynic_parser::{
    Span, TypeSystemDocument,
    type_system::{
        Definition, Description, Directive, FieldDefinition, InputValueDefinition, Iter,
        TypeDefinition,
    },
};

/// The reason given to the fields, arguments, input fields and enum values that the node no longer
/// serves.
pub const REMOVED_REASON: &str =
    "Removed from the node, kept until the next major release of iota-sdk-graphql-client.";

/// The comment above the types that the node no longer serves.
pub const REMOVED_COMMENT: &str =
    "# Removed from the node, kept until the next major release of iota-sdk-graphql-client.";

/// A schema synced with the node's schema.
#[derive(Debug, PartialEq, Eq)]
pub struct Synced {
    pub schema: String,
    /// The definitions whose signature the node changed, which the schema could not keep.
    pub changed: Vec<String>,
}

/// Syncs `ours` with `upstream`, the node's schema.
///
/// The result is `upstream` with everything `ours` has that `upstream` lacks added back: types at
/// the end, fields, input fields and enum values at the end of their definition, arguments at the
/// end of their field and union members at the end of their union. Fields, arguments, input fields
/// and enum values added back are deprecated with [`REMOVED_REASON`] unless they already are, and
/// types added back follow [`REMOVED_COMMENT`].
pub fn sync(upstream: &str, ours: &str) -> Synced {
    let upstream_document = parse(upstream, "the node's schema");
    let ours_document = parse(ours, "our schema");
    let mut edits = Edits::default();
    let mut appended = String::new();
    let mut changed = Vec::new();
    for definition in ours_document.definitions() {
        let Definition::Type(kept) = definition else {
            continue;
        };
        let Some(current) = find(&upstream_document, kept) else {
            appended.push_str("\n\n");
            appended.push_str(REMOVED_COMMENT);
            appended.push('\n');
            appended.push_str(&ours[definition_range(ours, kept)]);
            continue;
        };
        if keyword(current) != keyword(kept) {
            changed.push(format!(
                "`{}` is now `{}`",
                describe(kept),
                describe(current)
            ));
            continue;
        }
        match (current, kept) {
            (TypeDefinition::Union(current), TypeDefinition::Union(kept)) => {
                let end = current
                    .members()
                    .next_back()
                    .unwrap_or_else(|| panic!("`union {}` must have members", current.name()))
                    .span()
                    .end;
                for member in kept.members() {
                    if !current.members().any(|other| other.name() == member.name()) {
                        edits.replace(end..end, format!(" | {}", member.name()));
                    }
                }
            }
            (TypeDefinition::Scalar(_), TypeDefinition::Scalar(_)) => {}
            _ => sync_members(upstream, current, ours, kept, &mut edits, &mut changed),
        }
    }
    let mut schema = edits.apply(upstream);
    schema.push_str(&appended);
    Synced { schema, changed }
}

/// Adds back the fields, input fields or enum values of `kept` that `current` lacks, and the
/// arguments of the fields both have.
fn sync_members(
    upstream: &str,
    current: TypeDefinition,
    ours: &str,
    kept: TypeDefinition,
    edits: &mut Edits,
    changed: &mut Vec<String>,
) {
    let current_members = members(upstream, current);
    let range = definition_range(upstream, current);
    let close = range.end - 1;
    assert_eq!(
        &upstream[close..range.end],
        "}",
        "`{}` must end with `}}`",
        describe(current)
    );
    let bottom = upstream[..close].trim_end_matches([' ', '\t']).len();
    let own_line = bottom == 0 || upstream[..bottom].ends_with('\n');
    let last_end = current_members
        .last()
        .map_or(close, |member| member.range.end);
    let indent = current_members.last().map_or("\t", |member| {
        let line = whole_lines(upstream, member.range.clone()).start;
        &upstream[line..member.range.start]
    });
    for member in members(ours, kept) {
        let Some(current_member) = current_members
            .iter()
            .find(|current_member| current_member.name == member.name)
        else {
            let text = deprecated(ours, &member);
            if !own_line {
                edits.replace(last_end..last_end, format!(" {text}"));
            } else {
                edits.replace(bottom..bottom, format!("{indent}{text}\n"));
            }
            continue;
        };
        if current_member.ty != member.ty {
            changed.push(format!(
                "`{}.{}` is now `{}`",
                kept.name(),
                member.name,
                current_member.signature(upstream)
            ));
        }
        let added = member
            .arguments
            .iter()
            .filter(|argument| {
                let current_argument = current_member
                    .arguments
                    .iter()
                    .find(|current_argument| current_argument.name == argument.name);
                if let Some(current_argument) = current_argument
                    && current_argument.ty != argument.ty
                {
                    changed.push(format!(
                        "`{}.{}({})` is now `{}`",
                        kept.name(),
                        member.name,
                        argument.name,
                        current_argument.signature(upstream)
                    ));
                }
                current_argument.is_none()
            })
            .map(|argument| deprecated(ours, argument))
            .collect::<Vec<_>>();
        if added.is_empty() {
            continue;
        }
        match current_member.arguments.last() {
            Some(last) => {
                let end = last.range.end;
                edits.replace(end..end, format!(", {}", added.join(", ")));
            }
            None => {
                let end = current_member.name_end;
                edits.replace(end..end, format!("({})", added.join(", ")));
            }
        }
    }
}

/// Returns the text of `member` in `text`, deprecated with [`REMOVED_REASON`] unless it already is.
fn deprecated(text: &str, member: &Member) -> String {
    let kept = &text[member.range.clone()];
    if member.deprecated {
        kept.to_owned()
    } else {
        format!("{kept} @deprecated(reason: \"{REMOVED_REASON}\")")
    }
}

fn parse(sdl: &str, source: &str) -> TypeSystemDocument {
    cynic_parser::parse_type_system_document(sdl)
        .unwrap_or_else(|error| panic!("{source} must be valid GraphQL SDL: {error}"))
}

/// Returns the type definition in `document` with the name of `ty`.
fn find<'a>(document: &'a TypeSystemDocument, ty: TypeDefinition) -> Option<TypeDefinition<'a>> {
    document
        .definitions()
        .find_map(|definition| match definition {
            Definition::Type(found) if found.name() == ty.name() => Some(found),
            _ => None,
        })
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

/// A field, argument, input field or enum value.
struct Member<'a> {
    name: &'a str,
    /// The range of the member in its document, including its description.
    range: Range<usize>,
    /// Where the member starts after its description.
    signature_start: usize,
    /// Where the name of the member ends.
    name_end: usize,
    /// The type of the member, if it is not an enum value.
    ty: Option<String>,
    deprecated: bool,
    arguments: Vec<Member<'a>>,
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
        directives: Iter<'a, Directive<'a>>,
    ) -> Self {
        let start = description.map_or(name_span.start, |description| description.span().start);
        let end = start + text[start..span.end].trim_end().len();
        Self {
            name,
            range: start..end,
            signature_start: name_span.start,
            name_end: name_span.end,
            ty: None,
            deprecated: directives
                .into_iter()
                .any(|directive| directive.name() == "deprecated"),
            arguments: Vec::new(),
        }
    }

    fn field(text: &str, field: FieldDefinition<'a>) -> Self {
        Self {
            ty: Some(field.ty().to_string()),
            arguments: field
                .arguments()
                .map(|argument| Self::input_value(text, argument))
                .collect(),
            ..Self::new(
                text,
                field.name(),
                field.description(),
                field.name_span(),
                field.span(),
                field.directives(),
            )
        }
    }

    fn input_value(text: &str, value: InputValueDefinition<'a>) -> Self {
        Self {
            ty: Some(value.ty().to_string()),
            ..Self::new(
                text,
                value.name(),
                value.description(),
                value.name_span(),
                value.span(),
                value.directives(),
            )
        }
    }

    /// The member in `text` after its description, with whitespace collapsed.
    fn signature(&self, text: &str) -> String {
        text[self.signature_start..self.range.end]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Returns the fields, input fields or enum values of `ty`, whose document is `text`.
fn members<'a>(text: &str, ty: TypeDefinition<'a>) -> Vec<Member<'a>> {
    match ty {
        TypeDefinition::Object(object) => object
            .fields()
            .map(|field| Member::field(text, field))
            .collect(),
        TypeDefinition::Interface(interface) => interface
            .fields()
            .map(|field| Member::field(text, field))
            .collect(),
        TypeDefinition::InputObject(input) => input
            .fields()
            .map(|field| Member::input_value(text, field))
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
                    value.directives(),
                )
            })
            .collect(),
        TypeDefinition::Scalar(_) | TypeDefinition::Union(_) => Vec::new(),
    }
}

/// Widens `range` to the whole lines it spans, line break included, if nothing else is on them.
fn whole_lines(text: &str, range: Range<usize>) -> Range<usize> {
    let before = text[..range.start].trim_end_matches([' ', '\t']);
    let after = text[range.end..].trim_start_matches([' ', '\t']);
    let starts_line = before.is_empty() || before.ends_with('\n');
    let line_break = ["\n", "\r\n", ""].into_iter().find(|line_break| {
        after.starts_with(line_break) && (!line_break.is_empty() || after.is_empty())
    });
    match line_break {
        Some(line_break) if starts_line => {
            before.len()..text.len() - after.len() + line_break.len()
        }
        _ => range,
    }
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

    fn removed(member: &str) -> String {
        format!("{member} @deprecated(reason: \"{REMOVED_REASON}\")")
    }

    fn synced(upstream: &str, ours: &str) -> String {
        let synced = sync(upstream, ours);
        assert!(synced.changed.is_empty(), "{:?}", synced.changed);
        assert_eq!(sync(upstream, &synced.schema).schema, synced.schema);
        synced.schema
    }

    #[test]
    fn additions_are_taken_as_is() {
        let upstream = "type Query {\n\ta: Int\n\tb: Int\n}\n\ntype B {\n\tc: Int\n}\n";
        assert_eq!(synced(upstream, "type Query {\n\ta: Int\n}\n"), upstream);
    }

    #[test]
    fn removed_fields_are_deprecated() {
        let ours = "type Query {\n\ta: Int\n\t\"\"\"\n\tB.\n\t\"\"\"\n\tb: Int\n\tc: Int @deprecated(reason: \"Gone.\")\n}\n";
        assert_eq!(
            synced("type Query {\n\ta: Int\n}\n", ours),
            format!(
                "type Query {{\n\ta: Int\n\t{}\n\tc: Int @deprecated(reason: \"Gone.\")\n}}\n",
                removed("\"\"\"\n\tB.\n\t\"\"\"\n\tb: Int")
            )
        );
    }

    #[test]
    fn removed_arguments_are_deprecated() {
        let upstream = "type Query {\n\ta(first: Int): Int\n\tb: Int\n}\n";
        let ours = "type Query {\n\ta(first: Int, last: Int): Int\n\tb(first: Int): Int\n}\n";
        assert_eq!(
            synced(upstream, ours),
            format!(
                "type Query {{\n\ta(first: Int, {}): Int\n\tb({}): Int\n}}\n",
                removed("last: Int"),
                removed("first: Int")
            )
        );
    }

    #[test]
    fn removed_values_input_fields_and_members_are_kept() {
        let upstream = "enum Kind {\n\tA\n}\n\ninput Filter {\n\ta: Int\n}\n\nunion U = A\n";
        let ours = "enum Kind {\n\tA\n\tB\n}\n\ninput Filter {\n\ta: Int\n\tb: Int\n}\n\nunion U = A | B\n";
        assert_eq!(
            synced(upstream, ours),
            format!(
                "enum Kind {{\n\tA\n\t{}\n}}\n\ninput Filter {{\n\ta: Int\n\t{}\n}}\n\nunion U = A | B\n",
                removed("B"),
                removed("b: Int")
            )
        );
    }

    #[test]
    fn removed_types_are_appended() {
        let ours = "type Query {\n\ta: Int\n}\n\n\"\"\"\nGone.\n\"\"\"\ntype Gone {\n\tb: Int\n}\n";
        assert_eq!(
            synced("type Query {\n\ta: Int\n}\n", ours),
            format!(
                "type Query {{\n\ta: Int\n}}\n\n\n{REMOVED_COMMENT}\n\"\"\"\nGone.\n\"\"\"\ntype Gone {{\n\tb: Int\n}}"
            )
        );
    }

    #[test]
    fn upstream_deprecations_are_kept() {
        let upstream = "type Query {\n\ta: Int @deprecated(reason: \"Use b.\")\n\tb: Int\n}\n";
        assert_eq!(
            synced(upstream, "type Query {\n\ta: Int\n\tb: Int\n}\n"),
            upstream
        );
    }

    #[test]
    fn changed_signatures_are_reported() {
        let synced = sync(
            "type Query {\n\ta(first: String): String\n}\n",
            "type Query {\n\ta(first: Int): Int\n}\n",
        );
        assert_eq!(
            synced.schema,
            "type Query {\n\ta(first: String): String\n}\n"
        );
        assert_eq!(
            synced.changed,
            [
                "`Query.a` is now `a(first: String): String`",
                "`Query.a(first)` is now `first: String`"
            ]
        );
    }

    #[test]
    fn single_line_definitions_are_synced() {
        assert_eq!(
            synced("type Query { a: Int }", "type Query { a: Int b: Int }"),
            format!("type Query {{ a: Int {} }}", removed("b: Int"))
        );
    }

    #[test]
    fn crlf_line_endings_sync_like_lf_ones() {
        let upstream = "type Query {\n\ta(first: Int): Int\n}\n";
        let ours = "type Query {\n\ta(first: Int, last: Int): Int\n\tb: Int\n}\n\ntype Gone {\n\tc: Int\n}\n";
        assert_eq!(
            synced(&upstream.replace('\n', "\r\n"), &ours.replace('\n', "\r\n"))
                .replace("\r\n", "\n"),
            synced(upstream, ours)
        );
    }
}
