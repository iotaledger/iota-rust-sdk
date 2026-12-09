// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Gating of proto definitions behind a `cfg` predicate.
//!
//! A message, field, enum value or RPC method sets the predicate in the `iota.grpc.message_cfg`,
//! `field_cfg`, `enum_variant_cfg` or `method_cfg` option, written as inside `#[cfg(...)]`, e.g.
//! `feature = "unstable"`. Everything generated for it is then compiled only when the predicate
//! holds. A definition nested in a gated message is also gated by that message's predicate.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    str::FromStr,
};

use heck::ToSnakeCase;
use proc_macro2::TokenStream;
use prost_reflect::{
    DescriptorPool, DynamicMessage, EnumDescriptor, ExtensionDescriptor, FieldDescriptor, Kind,
    MessageDescriptor,
};
use quote::{ToTokens, quote};
use regex::Regex;

/// The most `cfg` options a predicate check enumerates the assignments of.
const MAX_CHECKED_OPTIONS: usize = 16;

/// A `cfg` predicate.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Predicate {
    /// A single `cfg` option, such as `feature = "unstable"` or `test`.
    Option(String),
    All(Vec<Predicate>),
    Any(Vec<Predicate>),
    Not(Box<Predicate>),
}

impl Predicate {
    fn parse(meta: &syn::Meta) -> Result<Self, String> {
        let nested = |list: &syn::MetaList| {
            list.parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            )
            .map_err(|e| e.to_string())?
            .iter()
            .map(Self::parse)
            .collect::<Result<Vec<_>, _>>()
        };
        match meta {
            syn::Meta::Path(_) | syn::Meta::NameValue(_) => {
                Ok(Self::Option(meta.to_token_stream().to_string()))
            }
            syn::Meta::List(list) if list.path.is_ident("all") => Ok(Self::All(nested(list)?)),
            syn::Meta::List(list) if list.path.is_ident("any") => Ok(Self::Any(nested(list)?)),
            syn::Meta::List(list) if list.path.is_ident("not") => match nested(list)?.as_slice() {
                [predicate] => Ok(Self::Not(Box::new(predicate.clone()))),
                _ => Err("`not` takes exactly one predicate".to_owned()),
            },
            syn::Meta::List(list) => Err(format!(
                "`{}` is not `all`, `any` or `not`",
                list.path.to_token_stream()
            )),
        }
    }

    fn options<'a>(&'a self, options: &mut BTreeSet<&'a str>) {
        match self {
            Self::Option(option) => {
                options.insert(option);
            }
            Self::All(predicates) | Self::Any(predicates) => {
                predicates.iter().for_each(|p| p.options(options))
            }
            Self::Not(predicate) => predicate.options(options),
        }
    }

    fn holds(&self, enabled: &BTreeSet<&str>) -> bool {
        match self {
            Self::Option(option) => enabled.contains(option.as_str()),
            Self::All(predicates) => predicates.iter().all(|p| p.holds(enabled)),
            Self::Any(predicates) => predicates.iter().any(|p| p.holds(enabled)),
            Self::Not(predicate) => !predicate.holds(enabled),
        }
    }
}

impl std::fmt::Display for Predicate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let list = |f: &mut std::fmt::Formatter<'_>, name: &str, predicates: &[Predicate]| {
            let predicates = predicates
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            write!(f, "{name}({})", predicates.join(", "))
        };
        match self {
            Self::Option(option) => f.write_str(option),
            Self::All(predicates) => list(f, "all", predicates),
            Self::Any(predicates) => list(f, "any", predicates),
            Self::Not(predicate) => write!(f, "not({predicate})"),
        }
    }
}

/// The `cfg` predicate an item is gated behind, or none for an ungated item.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Cfg(Option<Predicate>);

impl Cfg {
    fn parse(predicate: &str, item: &str) -> Self {
        let predicate = syn::parse_str::<syn::Meta>(predicate)
            .map_err(|e| e.to_string())
            .and_then(|meta| Predicate::parse(&meta))
            .unwrap_or_else(|e| panic!("`{item}` has an invalid cfg predicate `{predicate}`: {e}"));
        Self(Some(predicate))
    }

    pub fn is_ungated(&self) -> bool {
        self.0.is_none()
    }

    /// Gated behind any of `cfgs`, so ungated if one of them is.
    pub fn any(cfgs: impl IntoIterator<Item = Self>) -> Self {
        let mut predicates = Vec::new();
        for cfg in cfgs {
            let Some(predicate) = cfg.0 else {
                return Self::default();
            };
            if !predicates.contains(&predicate) {
                predicates.push(predicate);
            }
        }
        match predicates.len() {
            0 => Self::default(),
            1 => Self(predicates.pop()),
            _ => Self(Some(Predicate::Any(predicates))),
        }
    }

    /// Gated behind both `self` and `other`.
    pub fn and(&self, other: &Self) -> Self {
        match (&self.0, &other.0) {
            (None, _) => other.clone(),
            (_, None) => self.clone(),
            (Some(a), Some(b)) if a == b => self.clone(),
            (Some(a), Some(b)) => {
                let mut predicates = Vec::new();
                for predicate in [a, b] {
                    match predicate {
                        Predicate::All(all) => predicates.extend(all.iter().cloned()),
                        _ => predicates.push(predicate.clone()),
                    }
                }
                Self(Some(Predicate::All(predicates)))
            }
        }
    }

    /// Whether `other` holds whenever `self` does, so an item gated behind `self` can use one
    /// gated behind `other`. Checked by trying every assignment of the `cfg` options involved.
    fn implies(&self, other: &Self) -> bool {
        let Some(other) = &other.0 else {
            return true;
        };
        let mut options = BTreeSet::new();
        other.options(&mut options);
        if let Some(predicate) = &self.0 {
            predicate.options(&mut options);
        }
        let options = options.into_iter().collect::<Vec<_>>();
        assert!(
            options.len() <= MAX_CHECKED_OPTIONS,
            "cfg predicates over more than {MAX_CHECKED_OPTIONS} options are not supported"
        );
        (0..1u32 << options.len()).all(|assignment| {
            let enabled = options
                .iter()
                .enumerate()
                .filter(|(i, _)| assignment & (1 << i) != 0)
                .map(|(_, option)| *option)
                .collect::<BTreeSet<_>>();
            let holds = self.0.as_ref().is_none_or(|p| p.holds(&enabled));
            !holds || other.holds(&enabled)
        })
    }

    /// `#[cfg(<predicate>)]`, or nothing for an ungated item.
    fn attribute(&self) -> String {
        match &self.0 {
            Some(predicate) => format!("#[cfg({predicate})]"),
            None => String::new(),
        }
    }
}

impl std::fmt::Display for Cfg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(predicate) => write!(f, "`cfg({predicate})`"),
            None => f.write_str("nothing"),
        }
    }
}

/// Expands to the `cfg` attribute, or to nothing for an ungated item.
impl ToTokens for Cfg {
    fn to_tokens(&self, tokens: &mut TokenStream) {
        tokens.extend(TokenStream::from_str(&self.attribute()).unwrap());
    }
}

/// The `cfg` predicates the proto definitions are gated behind, read from their options.
#[derive(Default)]
pub struct FeatureGates {
    /// Messages with their own `message_cfg`, by full name.
    messages: BTreeMap<String, Cfg>,
    /// Messages gated by their own option or by an enclosing message, by full name.
    effective_messages: BTreeMap<String, Cfg>,
    /// Fields with a `field_cfg`, by `<message full name>.<field name>`.
    fields: BTreeMap<String, Cfg>,
    /// Enum values with an `enum_variant_cfg`.
    enum_values: Vec<GatedEnumValue>,
    /// Methods with a `method_cfg`.
    methods: Vec<GatedMethod>,
}

struct GatedEnumValue {
    package: String,
    enum_full_name: String,
    enum_name: String,
    value_name: String,
    cfg: Cfg,
}

struct GatedMethod {
    package: String,
    service_full_name: String,
    name: String,
    is_server_streaming: bool,
    cfg: Cfg,
}

/// Puts `cfg` on each item in `items`.
pub fn gate_items(items: TokenStream, cfg: &Cfg) -> TokenStream {
    if cfg.is_ungated() {
        return items;
    }
    let file: syn::File = syn::parse2(items).expect("not a valid list of items");
    file.items
        .iter()
        .map(|item| quote! { #cfg #item })
        .collect()
}

/// Puts `cfg` on each item in `items`, which belong in an `impl` block.
pub fn gate_impl_items(items: TokenStream, cfg: &Cfg) -> TokenStream {
    if cfg.is_ungated() {
        return items;
    }
    let block: syn::ItemImpl =
        syn::parse2(quote! { impl Gated { #items } }).expect("not a valid list of impl items");
    block
        .items
        .iter()
        .map(|item| quote! { #cfg #item })
        .collect()
}

fn read_option(
    options: &DynamicMessage,
    extension: Option<&ExtensionDescriptor>,
    item: &str,
) -> Cfg {
    let Some(extension) = extension.filter(|extension| options.has_extension(extension)) else {
        return Cfg::default();
    };
    let predicate = options.get_extension(extension);
    Cfg::parse(predicate.as_str().expect("cfg options are strings"), item)
}

impl FeatureGates {
    /// Reads the `cfg` options of every definition in `pool`.
    ///
    /// Panics when a definition uses a gated type in a configuration where that type doesn't
    /// exist, or when an option is set where gating isn't supported.
    pub fn build(pool: &DescriptorPool) -> Self {
        let message_option = pool.get_extension_by_name("iota.grpc.message_cfg");
        let field_option = pool.get_extension_by_name("iota.grpc.field_cfg");
        let enum_value_option = pool.get_extension_by_name("iota.grpc.enum_variant_cfg");
        let method_option = pool.get_extension_by_name("iota.grpc.method_cfg");
        let transparent_option = pool.get_extension_by_name("iota.grpc.field_mask_transparent");

        let mut gates = Self::default();

        for message in pool.all_messages() {
            let cfg = read_option(
                &message.options(),
                message_option.as_ref(),
                message.full_name(),
            );
            if !cfg.is_ungated() {
                gates.messages.insert(message.full_name().to_owned(), cfg);
            }
        }
        for message in pool.all_messages() {
            let mut enclosing =
                std::iter::successors(Some(message.clone()), |m| m.parent_message())
                    .collect::<Vec<_>>();
            // Outermost first, so the combined predicate reads from the outside in.
            enclosing.reverse();
            let cfg = enclosing
                .iter()
                .filter_map(|m| gates.messages.get(m.full_name()))
                .fold(Cfg::default(), |all, cfg| all.and(cfg));
            if !cfg.is_ungated() {
                gates
                    .effective_messages
                    .insert(message.full_name().to_owned(), cfg);
            }
        }

        for message in pool.all_messages().filter(|m| !m.is_map_entry()) {
            for field in message.fields() {
                let cfg = read_option(&field.options(), field_option.as_ref(), field.full_name());
                if cfg.is_ungated() {
                    continue;
                }
                if field
                    .containing_oneof()
                    .is_some_and(|oneof| !oneof.is_synthetic())
                {
                    panic!(
                        "`{}` sets `field_cfg`, which isn't supported on oneof members",
                        field.full_name()
                    );
                }
                if transparent_option.as_ref().is_some_and(|transparent| {
                    message
                        .options()
                        .get_extension(transparent)
                        .as_bool()
                        .unwrap_or(false)
                }) {
                    panic!(
                        "`{}` sets `field_cfg`, which isn't supported in `field_mask_transparent` \
                         messages; set `message_cfg` on the message instead",
                        field.full_name()
                    );
                }
                gates.fields.insert(field.full_name().to_owned(), cfg);
            }
        }

        for message in pool.all_messages().filter(|m| !m.is_map_entry()) {
            for field in message.fields() {
                let required = gates.type_cfg(&field);
                let actual = gates.effective_message(&message).and(&gates.field(&field));
                if !actual.implies(&required) {
                    panic!(
                        "`{}` is gated behind {actual}, but its type is gated behind {required}, \
                         which doesn't always hold when the field's gate does",
                        field.full_name()
                    );
                }
            }
        }

        for enum_ in pool.all_enums() {
            for value in enum_.values() {
                let cfg = read_option(
                    &value.options(),
                    enum_value_option.as_ref(),
                    value.full_name(),
                );
                if !cfg.is_ungated() {
                    gates.enum_values.push(GatedEnumValue {
                        package: enum_.package_name().to_owned(),
                        enum_full_name: enum_.full_name().to_owned(),
                        enum_name: enum_.name().to_owned(),
                        value_name: value.name().to_owned(),
                        cfg,
                    });
                }
            }
        }

        for service in pool.services() {
            for method in service.methods() {
                let cfg = read_option(
                    &method.options(),
                    method_option.as_ref(),
                    method.full_name(),
                );
                for message in [method.input(), method.output()] {
                    let required = gates.effective_message(&message);
                    if !cfg.implies(&required) {
                        panic!(
                            "`{}` is gated behind {cfg}, but it uses `{}`, which is gated behind \
                             {required}, which doesn't always hold when the method's gate does",
                            method.full_name(),
                            message.full_name()
                        );
                    }
                }
                if !cfg.is_ungated() {
                    gates.methods.push(GatedMethod {
                        package: service.package_name().to_owned(),
                        service_full_name: service.full_name().to_owned(),
                        name: method.name().to_owned(),
                        is_server_streaming: method.is_server_streaming(),
                        cfg,
                    });
                }
            }
        }

        gates
    }

    /// The `cfg` a message is gated behind by its own option.
    pub fn own_message(&self, message: &MessageDescriptor) -> Cfg {
        self.messages
            .get(message.full_name())
            .cloned()
            .unwrap_or_default()
    }

    /// The `cfg` a message is gated behind by its own option and those of its enclosing messages.
    pub fn effective_message(&self, message: &MessageDescriptor) -> Cfg {
        self.effective_messages
            .get(message.full_name())
            .cloned()
            .unwrap_or_default()
    }

    /// The `cfg` a field is gated behind by its own option.
    pub fn field(&self, field: &FieldDescriptor) -> Cfg {
        self.fields
            .get(field.full_name())
            .cloned()
            .unwrap_or_default()
    }

    /// The `cfg` a method is gated behind.
    pub fn method(&self, service_full_name: &str, method_name: &str) -> Cfg {
        self.methods
            .iter()
            .find(|method| {
                method.service_full_name == service_full_name && method.name == method_name
            })
            .map(|method| method.cfg.clone())
            .unwrap_or_default()
    }

    fn effective_enum(&self, enum_: &EnumDescriptor) -> Cfg {
        enum_
            .parent_message()
            .map(|parent| self.effective_message(&parent))
            .unwrap_or_default()
    }

    /// The `cfg` the type of a field is gated behind, looking through map entries to their value.
    fn type_cfg(&self, field: &FieldDescriptor) -> Cfg {
        match field.kind() {
            Kind::Message(message) if message.is_map_entry() => {
                self.type_cfg(&message.map_entry_value_field())
            }
            Kind::Message(message) => self.effective_message(&message),
            Kind::Enum(enum_) => self.effective_enum(&enum_),
            _ => Cfg::default(),
        }
    }

    /// Adds the `cfg` attributes prost-build can place itself: on gated messages (and, through its
    /// prefix matching, the messages nested in them), fields and enum values.
    pub fn configure(&self, mut builder: tonic_prost_build::Builder) -> tonic_prost_build::Builder {
        for (message, cfg) in &self.messages {
            builder = builder.message_attribute(format!(".{message}"), cfg.attribute());
        }
        for (field, cfg) in &self.fields {
            builder = builder.field_attribute(format!(".{field}"), cfg.attribute());
        }
        for value in &self.enum_values {
            builder = builder.field_attribute(
                format!(".{}.{}", value.enum_full_name, value.value_name),
                value.cfg.attribute(),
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
                gate_enum_value_arms(content, &value.enum_name, &value.value_name, &value.cfg)
            });
        }

        for (name, cfg) in &self.messages {
            let message = pool.get_message_by_name(name).unwrap();
            let has_nested_types = message.child_messages().any(|m| !m.is_map_entry())
                || message.child_enums().next().is_some()
                || message.oneofs().any(|o| !o.is_synthetic());
            if !has_nested_types {
                continue;
            }
            let module = Regex::new(&format!(
                r"(?m)^[ \t]*/// Nested message and enum types in `{}`\.\n([ \t]*)pub mod \w+ \{{",
                regex::escape(message.name())
            ))
            .unwrap();
            edit_file(out_dir, message.package_name(), |content| {
                gate_unique(content, &module, cfg)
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
                    gate_unique(content, &pattern, &method.cfg)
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
fn gate_unique(content: &str, pattern: &Regex, cfg: &Cfg) -> Result<String, String> {
    let mut matches = pattern.captures_iter(content);
    let (Some(captures), None) = (matches.next(), matches.next()) else {
        return Err(format!(
            "expected exactly one match of `{}`",
            pattern.as_str()
        ));
    };
    Ok(insert_cfg(content, captures.get(1).unwrap(), cfg))
}

fn insert_cfg(content: &str, indent: regex::Match<'_>, cfg: &Cfg) -> String {
    let mut gated = content.to_owned();
    let line = format!("{}{}\n", indent.as_str(), cfg.attribute());
    gated.insert_str(indent.start(), &line);
    gated
}

/// Inserts a `cfg` line above the two match arms that name `value_name` in the impl following
/// `pub enum <enum_name>`.
fn gate_enum_value_arms(
    content: &str,
    enum_name: &str,
    value_name: &str,
    cfg: &Cfg,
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
        gated = insert_cfg(&gated, captures.get(1).unwrap(), cfg);
    }
    Ok(gated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(predicate: &str) -> Cfg {
        Cfg::parse(predicate, "test")
    }

    fn unstable() -> Cfg {
        cfg(r#"feature = "unstable""#)
    }

    #[test]
    fn prints_the_predicate_back() {
        assert_eq!(unstable().attribute(), r#"#[cfg(feature = "unstable")]"#);
        let predicate = r#"any(feature = "a", not(all(feature = "b", test)))"#;
        assert_eq!(cfg(predicate).attribute(), format!("#[cfg({predicate})]"));
    }

    #[test]
    #[should_panic(expected = "is not `all`, `any` or `not`")]
    fn rejects_an_unknown_combinator() {
        cfg(r#"either(feature = "a")"#);
    }

    #[test]
    fn and_flattens_into_one_all() {
        let combined = cfg(r#"all(feature = "a", feature = "b")"#).and(&cfg(r#"feature = "c""#));
        assert_eq!(
            combined,
            cfg(r#"all(feature = "a", feature = "b", feature = "c")"#)
        );
        assert_eq!(Cfg::default().and(&unstable()), unstable());
        assert_eq!(unstable().and(&unstable()), unstable());
    }

    #[test]
    fn any_is_ungated_when_one_of_its_parts_is() {
        let a = cfg(r#"feature = "a""#);
        let b = cfg(r#"feature = "b""#);
        assert_eq!(
            Cfg::any([a.clone(), b, a.clone()]),
            cfg(r#"any(feature = "a", feature = "b")"#)
        );
        assert_eq!(Cfg::any([a.clone(), a.clone()]), a);
        assert_eq!(Cfg::any([a, Cfg::default()]), Cfg::default());
    }

    #[test]
    fn implication_covers_every_assignment() {
        let a = cfg(r#"feature = "a""#);
        let a_or_b = cfg(r#"any(feature = "a", feature = "b")"#);
        let a_and_b = cfg(r#"all(feature = "a", feature = "b")"#);
        assert!(a.implies(&a_or_b));
        assert!(!a_or_b.implies(&a));
        assert!(a_and_b.implies(&a));
        assert!(!a.implies(&a_and_b));
        assert!(a.implies(&Cfg::default()));
        assert!(!Cfg::default().implies(&a));
        assert!(!cfg(r#"not(feature = "a")"#).implies(&a));
    }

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
        let gated = gate_enum_value_arms(GENERATED, "Kind", "NEW", &unstable()).unwrap();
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
        let error = gate_enum_value_arms(GENERATED, "Kind", "KIND", &unstable()).unwrap_err();
        assert!(error.contains("no match arm"), "{error}");
    }

    #[test]
    fn rejects_an_ambiguous_enum_name() {
        let content = format!("{GENERATED}pub mod nested {{\npub enum Kind {{\n}}\n}}\n");
        let error = gate_enum_value_arms(&content, "Kind", "NEW", &unstable()).unwrap_err();
        assert!(error.contains("exactly one"), "{error}");
    }

    #[test]
    fn gate_unique_rejects_zero_or_several_matches() {
        let pattern = Regex::new(r"(?m)^([ \t]*)pub fn as_str_name\(").unwrap();
        let error = gate_unique(GENERATED, &pattern, &unstable()).unwrap_err();
        assert!(error.contains("exactly one"), "{error}");

        let pattern = Regex::new(r"(?m)^([ \t]*)pub fn from_str_name\(").unwrap();
        let gated = gate_unique(GENERATED, &pattern, &unstable()).unwrap();
        assert!(
            gated.contains(
                "    #[cfg(feature = \"unstable\")]\n    pub fn from_str_name(value: &str)"
            )
        );
    }
}
