// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

//! Gating of proto definitions marked `iota.grpc.unstable` behind the `unstable` feature of
//! `iota-sdk-grpc-types`.

use std::path::Path;

use prost_reflect::DescriptorPool;

/// The attribute that gates an item behind the `unstable` feature.
pub const CFG_UNSTABLE: &str = "#[cfg(feature = \"unstable\")]";

/// An enum value marked `iota.grpc.unstable`.
pub struct UnstableEnumValue {
    /// Package of the enclosing enum, which names its generated file.
    pub package: String,
    /// Fully qualified name of the enclosing enum, without a leading dot.
    pub enum_full_name: String,
    /// Name of the enclosing enum.
    pub enum_name: String,
    /// Name of the value as written in the proto.
    pub value_name: String,
}

impl UnstableEnumValue {
    /// The path prost-build matches attributes of this value against.
    pub fn attribute_path(&self) -> String {
        format!(".{}.{}", self.enum_full_name, self.value_name)
    }
}

/// Collects the enum values marked `iota.grpc.unstable`.
pub fn unstable_enum_values(pool: &DescriptorPool) -> Vec<UnstableEnumValue> {
    let Some(extension) = pool.get_extension_by_name("iota.grpc.unstable") else {
        return Vec::new();
    };

    pool.all_enums()
        .flat_map(|enum_| {
            enum_
                .values()
                .filter(|value| {
                    value
                        .options()
                        .get_extension(&extension)
                        .as_bool()
                        .unwrap_or(false)
                })
                .map(|value| UnstableEnumValue {
                    package: enum_.package_name().to_owned(),
                    enum_full_name: enum_.full_name().to_owned(),
                    enum_name: enum_.name().to_owned(),
                    value_name: value.name().to_owned(),
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Gates the `as_str_name` and `from_str_name` match arms of each unstable enum value.
///
/// prost-build puts field attributes on the enum variant itself, but not on these arms, which
/// would otherwise name a variant that is compiled out.
pub fn gate_enum_value_arms(out_dir: &Path, values: &[UnstableEnumValue]) {
    for value in values {
        let path = out_dir.join(format!("{}.rs", value.package));
        let content = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
        let content = gate_arms_in(&content, &value.enum_name, &value.value_name)
            .unwrap_or_else(|e| panic!("{} in {}: {e}", value.attribute_path(), path.display()));
        std::fs::write(&path, content).unwrap();
    }
}

/// Inserts [`CFG_UNSTABLE`] above the two match arms that name `value_name` in the impl following
/// `pub enum <enum_name>`.
fn gate_arms_in(content: &str, enum_name: &str, value_name: &str) -> Result<String, String> {
    let enum_decl = format!("pub enum {enum_name} {{");
    let mut starts = content.match_indices(&enum_decl).map(|(index, _)| index);
    let (Some(start), None) = (starts.next(), starts.next()) else {
        return Err(format!(
            "expected exactly one `{enum_decl}`, so the enum needs module-aware matching"
        ));
    };

    let literal = format!("\"{value_name}\"");
    let as_str_arm = regex::Regex::new(&format!(
        r"(?m)^([ \t]*)Self::\w+ => {},$",
        regex::escape(&literal)
    ))
    .unwrap();
    let from_str_arm = regex::Regex::new(&format!(
        r"(?m)^([ \t]*){} => Some\(Self::\w+\),$",
        regex::escape(&literal)
    ))
    .unwrap();

    let mut gated = content.to_owned();
    // Insert at the later arm first so the earlier offset stays valid.
    let mut inserts = [&as_str_arm, &from_str_arm]
        .into_iter()
        .map(|arm| {
            let captures = arm
                .captures_at(content, start)
                .ok_or_else(|| format!("no match arm `{}` after `{enum_decl}`", arm.as_str()))?;
            let indent = captures.get(1).unwrap();
            Ok((indent.start(), indent.as_str()))
        })
        .collect::<Result<Vec<_>, String>>()?;
    inserts.sort_by_key(|(offset, _)| std::cmp::Reverse(*offset));
    for (offset, indent) in inserts {
        gated.insert_str(offset, &format!("{indent}{CFG_UNSTABLE}\n"));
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
        let gated = gate_arms_in(GENERATED, "Kind", "NEW").unwrap();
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
        let error = gate_arms_in(GENERATED, "Kind", "KIND").unwrap_err();
        assert!(error.contains("no match arm"), "{error}");
    }

    #[test]
    fn rejects_an_ambiguous_enum_name() {
        let content = format!("{GENERATED}pub mod nested {{\npub enum Kind {{\n}}\n}}\n");
        let error = gate_arms_in(&content, "Kind", "NEW").unwrap_err();
        assert!(error.contains("exactly one"), "{error}");
    }
}
