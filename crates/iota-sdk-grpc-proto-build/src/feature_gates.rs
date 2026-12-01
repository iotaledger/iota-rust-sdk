// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Gating of proto definitions behind cargo features of `iota-sdk-grpc-types`.
//!
//! A message, field, enum value or RPC method names the feature it needs with the
//! `iota.grpc.message_feature`, `field_feature`, `enum_value_feature` or `method_feature` option.
//! Everything generated for it is then compiled only with that feature.

use std::{collections::BTreeMap, path::Path};

use heck::ToSnakeCase;
use proc_macro2::TokenStream;
use prost_reflect::{
    DescriptorPool, DynamicMessage, EnumDescriptor, ExtensionDescriptor, FieldDescriptor, Kind,
    MessageDescriptor,
};
use quote::quote;
use regex::Regex;

/// The features the proto definitions are gated behind, read from their options.
#[derive(Default)]
pub struct FeatureGates {
    /// Messages with their own `message_feature`, by full name.
    messages: BTreeMap<String, String>,
    /// Messages gated by their own option or by an enclosing message, by full name.
    effective_messages: BTreeMap<String, String>,
    /// Fields with a `field_feature`, by `<message full name>.<field name>`.
    fields: BTreeMap<String, String>,
    /// Enum values with an `enum_value_feature`.
    enum_values: Vec<GatedEnumValue>,
    /// Methods with a `method_feature`.
    methods: Vec<GatedMethod>,
}

struct GatedEnumValue {
    package: String,
    enum_full_name: String,
    enum_name: String,
    value_name: String,
    feature: String,
}

struct GatedMethod {
    package: String,
    service_full_name: String,
    name: String,
    is_server_streaming: bool,
    feature: String,
}

/// `#[cfg(feature = "<feature>")]`, or nothing for an ungated item.
pub fn cfg(feature: Option<&str>) -> TokenStream {
    match feature {
        Some(feature) => quote! { #[cfg(feature = #feature)] },
        None => TokenStream::new(),
    }
}

/// Puts the `cfg` of `feature` on each item in `items`.
pub fn gate_items(items: TokenStream, feature: Option<&str>) -> TokenStream {
    if feature.is_none() {
        return items;
    }
    let cfg = cfg(feature);
    let file: syn::File = syn::parse2(items).expect("not a valid list of items");
    file.items
        .iter()
        .map(|item| quote! { #cfg #item })
        .collect()
}

/// Puts the `cfg` of `feature` on each item in `items`, which belong in an `impl` block.
pub fn gate_impl_items(items: TokenStream, feature: Option<&str>) -> TokenStream {
    if feature.is_none() {
        return items;
    }
    let cfg = cfg(feature);
    let block: syn::ItemImpl =
        syn::parse2(quote! { impl Gated { #items } }).expect("not a valid list of impl items");
    block
        .items
        .iter()
        .map(|item| quote! { #cfg #item })
        .collect()
}

fn cfg_attr(feature: &str) -> String {
    format!("#[cfg(feature = \"{feature}\")]")
}

fn cfg_line(indent: &str, feature: &str) -> String {
    format!("{indent}{}\n", cfg_attr(feature))
}

fn read_option(
    options: &DynamicMessage,
    extension: Option<&ExtensionDescriptor>,
) -> Option<String> {
    let extension = extension?;
    options.has_extension(extension).then(|| {
        options
            .get_extension(extension)
            .as_str()
            .expect("feature options are strings")
            .to_owned()
    })
}

impl FeatureGates {
    /// Reads the feature options of every definition in `pool`.
    ///
    /// Panics when a definition uses a gated type without being gated behind the same feature, or
    /// when an option is set where gating isn't supported.
    pub fn build(pool: &DescriptorPool) -> Self {
        let message_option = pool.get_extension_by_name("iota.grpc.message_feature");
        let field_option = pool.get_extension_by_name("iota.grpc.field_feature");
        let enum_value_option = pool.get_extension_by_name("iota.grpc.enum_value_feature");
        let method_option = pool.get_extension_by_name("iota.grpc.method_feature");

        let mut gates = Self::default();

        for message in pool.all_messages() {
            if let Some(feature) = read_option(&message.options(), message_option.as_ref()) {
                gates
                    .messages
                    .insert(message.full_name().to_owned(), feature);
            }
        }
        for message in pool.all_messages() {
            let mut gated_by = std::iter::successors(Some(message.clone()), |m| m.parent_message())
                .filter_map(|m| {
                    Some((m.full_name().to_owned(), gates.messages.get(m.full_name())?))
                });
            if let Some((_, feature)) = gated_by.next() {
                if let Some((outer, _)) = gated_by.next() {
                    panic!(
                        "`{}` is gated behind a feature but so is its enclosing message `{outer}`",
                        message.full_name()
                    );
                }
                let feature = feature.clone();
                gates
                    .effective_messages
                    .insert(message.full_name().to_owned(), feature);
            }
        }

        for message in pool.all_messages().filter(|m| !m.is_map_entry()) {
            for field in message.fields() {
                let Some(feature) = read_option(&field.options(), field_option.as_ref()) else {
                    continue;
                };
                if field
                    .containing_oneof()
                    .is_some_and(|oneof| !oneof.is_synthetic())
                {
                    panic!(
                        "`{}` sets `field_feature`, which isn't supported on oneof members",
                        field.full_name()
                    );
                }
                if let Some(inherited) = gates.effective_message(&message) {
                    panic!(
                        "`{}` sets `field_feature` but its message is already gated behind \
                         `{inherited}`",
                        field.full_name()
                    );
                }
                gates.fields.insert(field.full_name().to_owned(), feature);
            }
        }

        for message in pool.all_messages().filter(|m| !m.is_map_entry()) {
            for field in message.fields() {
                let required = gates.type_feature(&field);
                let actual = gates
                    .field(&field)
                    .or_else(|| gates.effective_message(&message));
                if let Some(required) = required
                    && actual != Some(required)
                {
                    panic!(
                        "`{}` has a type gated behind `{required}`, so it must be gated behind \
                         `{required}` too",
                        field.full_name()
                    );
                }
            }
        }

        for enum_ in pool.all_enums() {
            for value in enum_.values() {
                if let Some(feature) = read_option(&value.options(), enum_value_option.as_ref()) {
                    gates.enum_values.push(GatedEnumValue {
                        package: enum_.package_name().to_owned(),
                        enum_full_name: enum_.full_name().to_owned(),
                        enum_name: enum_.name().to_owned(),
                        value_name: value.name().to_owned(),
                        feature,
                    });
                }
            }
        }

        for service in pool.services() {
            for method in service.methods() {
                let feature = read_option(&method.options(), method_option.as_ref());
                for message in [method.input(), method.output()] {
                    if let Some(required) = gates.effective_message(&message)
                        && feature.as_deref() != Some(required)
                    {
                        panic!(
                            "`{}` uses `{}`, which is gated behind `{required}`, so it must set \
                             `method_feature` to `{required}` too",
                            method.full_name(),
                            message.full_name()
                        );
                    }
                }
                if let Some(feature) = feature {
                    gates.methods.push(GatedMethod {
                        package: service.package_name().to_owned(),
                        service_full_name: service.full_name().to_owned(),
                        name: method.name().to_owned(),
                        is_server_streaming: method.is_server_streaming(),
                        feature,
                    });
                }
            }
        }

        gates
    }

    /// The feature a message is gated behind by its own option.
    pub fn own_message(&self, message: &MessageDescriptor) -> Option<&str> {
        self.messages.get(message.full_name()).map(String::as_str)
    }

    /// The feature a message is gated behind by its own option or an enclosing message.
    pub fn effective_message(&self, message: &MessageDescriptor) -> Option<&str> {
        self.effective_messages
            .get(message.full_name())
            .map(String::as_str)
    }

    /// The feature a field is gated behind by its own option.
    pub fn field(&self, field: &FieldDescriptor) -> Option<&str> {
        self.fields.get(field.full_name()).map(String::as_str)
    }

    /// The feature a method is gated behind.
    pub fn method(&self, service_full_name: &str, method_name: &str) -> Option<&str> {
        self.methods
            .iter()
            .find(|method| {
                method.service_full_name == service_full_name && method.name == method_name
            })
            .map(|method| method.feature.as_str())
    }

    fn effective_enum(&self, enum_: &EnumDescriptor) -> Option<&str> {
        enum_
            .parent_message()
            .and_then(|parent| self.effective_message(&parent))
    }

    /// The feature the type of a field is gated behind, looking through map entries to their value.
    fn type_feature(&self, field: &FieldDescriptor) -> Option<&str> {
        match field.kind() {
            Kind::Message(message) if message.is_map_entry() => {
                self.type_feature(&message.map_entry_value_field())
            }
            Kind::Message(message) => self.effective_message(&message),
            Kind::Enum(enum_) => self.effective_enum(&enum_),
            _ => None,
        }
    }

    /// Adds the `cfg` attributes prost-build can place itself: on gated messages (and, through its
    /// prefix matching, the messages nested in them), fields and enum values.
    pub fn configure(&self, mut builder: tonic_prost_build::Builder) -> tonic_prost_build::Builder {
        for (message, feature) in &self.messages {
            builder = builder.message_attribute(format!(".{message}"), cfg_attr(feature));
        }
        for (field, feature) in &self.fields {
            builder = builder.field_attribute(format!(".{field}"), cfg_attr(feature));
        }
        for value in &self.enum_values {
            builder = builder.field_attribute(
                format!(".{}.{}", value.enum_full_name, value.value_name),
                cfg_attr(&value.feature),
            );
        }
        builder
    }

    /// Gates the parts of the prost/tonic output prost-build has no attribute hook for: the
    /// `as_str_name`/`from_str_name` arms of enum values, the modules holding the types nested in a
    /// message, and the client method, server trait method and server route of an RPC.
    pub fn gate_generated(&self, pool: &DescriptorPool, out_dir: &Path) {
        for value in &self.enum_values {
            edit_file(out_dir, &value.package, |content| {
                gate_enum_value_arms(content, &value.enum_name, &value.value_name, &value.feature)
            });
        }

        for (name, feature) in &self.messages {
            let message = pool.get_message_by_name(name).unwrap();
            let has_nested_types = message.child_messages().any(|m| !m.is_map_entry())
                || message.child_enums().next().is_some();
            if !has_nested_types {
                continue;
            }
            let module = Regex::new(&format!(
                r"(?m)^[ \t]*/// Nested message and enum types in `{}`\.\n([ \t]*)pub mod \w+ \{{",
                regex::escape(message.name())
            ))
            .unwrap();
            edit_file(out_dir, message.package_name(), |content| {
                gate_unique(content, &module, feature)
            });
        }

        for method in &self.methods {
            let snake = regex::escape(&method.name.to_snake_case());
            let mut patterns = vec![
                format!(r"(?m)^([ \t]*)pub async fn {snake}\("),
                format!(r"(?m)^([ \t]*)async fn {snake}\("),
                format!(
                    r#"(?m)^([ \t]*)"/{}/{}" => \{{"#,
                    regex::escape(&method.service_full_name),
                    regex::escape(&method.name)
                ),
            ];
            if method.is_server_streaming {
                patterns.push(format!(
                    r"(?m)^([ \t]*)type {}Stream:",
                    regex::escape(&method.name)
                ));
            }
            for pattern in patterns {
                let pattern = Regex::new(&pattern).unwrap();
                edit_file(out_dir, &method.package, |content| {
                    gate_unique(content, &pattern, &method.feature)
                });
            }
        }
    }
}

fn edit_file(out_dir: &Path, package: &str, edit: impl FnOnce(&str) -> Result<String, String>) {
    let path = out_dir.join(format!("{package}.rs"));
    let content = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
    let content = edit(&content).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    std::fs::write(&path, content).unwrap();
}

/// Inserts a `cfg` line before the single match of `pattern`, whose first group is the indentation
/// of the line to gate.
fn gate_unique(content: &str, pattern: &Regex, feature: &str) -> Result<String, String> {
    let mut matches = pattern.captures_iter(content);
    let (Some(captures), None) = (matches.next(), matches.next()) else {
        return Err(format!(
            "expected exactly one match of `{}`",
            pattern.as_str()
        ));
    };
    Ok(insert_cfg(content, captures.get(1).unwrap(), feature))
}

fn insert_cfg(content: &str, indent: regex::Match<'_>, feature: &str) -> String {
    let mut gated = content.to_owned();
    gated.insert_str(indent.start(), &cfg_line(indent.as_str(), feature));
    gated
}

/// Inserts a `cfg` line above the two match arms that name `value_name` in the impl following
/// `pub enum <enum_name>`.
fn gate_enum_value_arms(
    content: &str,
    enum_name: &str,
    value_name: &str,
    feature: &str,
) -> Result<String, String> {
    let enum_decl = format!("pub enum {enum_name} {{");
    let mut starts = content.match_indices(&enum_decl).map(|(index, _)| index);
    let (Some(start), None) = (starts.next(), starts.next()) else {
        return Err(format!(
            "expected exactly one `{enum_decl}`, so the enum needs module-aware matching"
        ));
    };

    let literal = regex::escape(&format!("\"{value_name}\""));
    let as_str_arm = Regex::new(&format!(r"(?m)^([ \t]*)Self::\w+ => {literal},$")).unwrap();
    let from_str_arm =
        Regex::new(&format!(r"(?m)^([ \t]*){literal} => Some\(Self::\w+\),$")).unwrap();

    // `from_str_name` follows `as_str_name`, so gating it first keeps the earlier offset valid.
    let mut gated = content.to_owned();
    for arm in [&from_str_arm, &as_str_arm] {
        let captures = arm
            .captures_at(&gated, start)
            .ok_or_else(|| format!("no match arm `{}` after `{enum_decl}`", arm.as_str()))?;
        gated = insert_cfg(&gated, captures.get(1).unwrap(), feature);
    }
    Ok(gated)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENERATED: &str = r#"pub enum Other {
    Kind = 0,
}
impl Other {
    pub fn as_str_name(&self) -> &'static str {
        match self {
            Self::Kind => "KIND",
        }
    }
}
pub enum Kind {
    Stable = 0,
    New = 1,
}
impl Kind {
    pub fn as_str_name(&self) -> &'static str {
        match self {
            Self::Stable => "STABLE",
            Self::New => "NEW",
        }
    }
    pub fn from_str_name(value: &str) -> ::core::option::Option<Self> {
        match value {
            "STABLE" => Some(Self::Stable),
            "NEW" => Some(Self::New),
            _ => None,
        }
    }
}
"#;

    #[test]
    fn gates_both_arms_of_the_value() {
        let gated = gate_enum_value_arms(GENERATED, "Kind", "NEW", "unstable").unwrap();
        assert_eq!(
            gated,
            GENERATED
                .replace(
                    "            Self::New => \"NEW\",",
                    "            #[cfg(feature = \"unstable\")]\n            Self::New => \"NEW\","
                )
                .replace(
                    "            \"NEW\" => Some(Self::New),",
                    "            #[cfg(feature = \"unstable\")]\n            \"NEW\" => Some(Self::New),"
                )
        );
    }

    #[test]
    fn only_matches_arms_after_the_named_enum() {
        // `Other` has an arm for "KIND" before `Kind`, which has none.
        let error = gate_enum_value_arms(GENERATED, "Kind", "KIND", "unstable").unwrap_err();
        assert!(error.contains("no match arm"), "{error}");
    }

    #[test]
    fn rejects_an_ambiguous_enum_name() {
        let content = format!("{GENERATED}pub mod nested {{\npub enum Kind {{\n}}\n}}\n");
        let error = gate_enum_value_arms(&content, "Kind", "NEW", "unstable").unwrap_err();
        assert!(error.contains("exactly one"), "{error}");
    }

    #[test]
    fn gate_unique_rejects_zero_or_several_matches() {
        let pattern = Regex::new(r"(?m)^([ \t]*)pub fn as_str_name\(").unwrap();
        let error = gate_unique(GENERATED, &pattern, "unstable").unwrap_err();
        assert!(error.contains("exactly one"), "{error}");

        let pattern = Regex::new(r"(?m)^([ \t]*)pub fn from_str_name\(").unwrap();
        let gated = gate_unique(GENERATED, &pattern, "unstable").unwrap();
        assert!(
            gated.contains(
                "    #[cfg(feature = \"unstable\")]\n    pub fn from_str_name(value: &str)"
            )
        );
    }
}
