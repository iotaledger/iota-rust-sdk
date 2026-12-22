// Copyright (c) Mysten Labs, Inc.
// Modifications Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use prost_types::FieldMask;

use super::{
    FIELD_PATH_SEPARATOR, FIELD_PATH_WILDCARD, FIELD_SEPARATOR, FieldMaskUtil, is_valid_path,
};

#[derive(Clone, Debug, Default)]
pub struct FieldMaskTree {
    wildcard: bool,
    root: Node,
}

#[derive(Clone, Debug, Default)]
struct Node {
    /// This node selects every field below it (a bare path terminated here).
    ///
    /// A node can be both a wildcard and carry explicit children: that is how "all of a parent,
    /// **plus** an explicit-only field" is represented (see
    /// [`FieldMaskTree::add_field_path_with_exceptions`]).
    wildcard: bool,
    children: BTreeMap<String, Node>,
}

impl Node {
    /// Whether this subtree selects any explicit-only leaf — a path whose final component is one of
    /// `exceptions`. Such a selection is not covered by an ancestor wildcard, so it must survive
    /// when a parent becomes a wildcard.
    fn selects_exception(&self, exceptions: &[&str]) -> bool {
        self.children.iter().any(|(name, child)| {
            exceptions.contains(&name.as_str()) || child.selects_exception(exceptions)
        })
    }
}

impl FieldMaskTree {
    pub fn new_wildcard() -> Self {
        Self {
            wildcard: true,
            root: Default::default(),
        }
    }

    /// Adds `path`. An invalid path, including one with more than 64 components, is ignored.
    pub fn add_field_path(&mut self, path: &str) -> &mut Self {
        self.add_field_path_with_exceptions(path, &[])
    }

    /// Adds `path`, treating any field named in `exceptions` as **not** covered by an ancestor
    /// wildcard.
    ///
    /// Normally a parent path subsumes its children, so `[a, a.b]` normalizes to `a` and the node
    /// at `a` is a plain wildcard. For an explicit-only field — one the server renders only when
    /// named explicitly (`json`, `display`, `json_name`, `json_contents`) — that collapse would
    /// silently drop the request. When any component of `path` is in `exceptions`, it is kept
    /// alongside the parent instead: the parent node stays a wildcard (so its ordinary fields are
    /// still selected) and additionally carries the explicit path, so `[output_objects,
    /// output_objects.json]` selects every output-object field **and** the rendered `json`.
    ///
    /// Matching any component, not just the leaf, keeps a sub-path into an explicit-only field —
    /// `display.fields` names the rendered `display` — and makes the result independent of the
    /// order paths are added. This is safe because within the response messages a read mask
    /// selects, these names belong only to the server-rendered fields, so no ordinary field is
    /// caught. (The same-named request-side field `InputArgument.json` is never a read-mask
    /// target.)
    ///
    /// An invalid path, including one with more than 64 components, is ignored.
    pub fn add_field_path_with_exceptions(&mut self, path: &str, exceptions: &[&str]) -> &mut Self {
        if !is_valid_path(path) {
            return self;
        }

        if path == FIELD_PATH_WILDCARD {
            self.wildcard = true;
            // The `*` wildcard covers every ordinary field, but not the explicit-only leaves — keep
            // any already selected.
            self.root.children.retain(|name, child| {
                exceptions.contains(&name.as_str()) || child.selects_exception(exceptions)
            });
            return self;
        }

        // An explicit-only field anywhere in the path keeps it from being subsumed by an ancestor
        // wildcard. Matching any component (not just the leaf) also keeps a sub-path into such a
        // field, e.g. `display.fields`.
        let keep_under_wildcard = path
            .split(FIELD_SEPARATOR)
            .any(|component| exceptions.contains(&component));

        // The tree-level `*` wildcard subsumes any ordinary path, but an explicit-only path is
        // still added (to the root) alongside it.
        if self.wildcard && !keep_under_wildcard {
            return self;
        }

        let mut node = &mut self.root;
        let mut components = path.split(FIELD_SEPARATOR).peekable();
        while let Some(component) = components.next() {
            // An ancestor that already selects everything below it subsumes this path — unless the
            // path names an explicit-only field, which a wildcard does not include.
            if node.wildcard && !keep_under_wildcard {
                return self;
            }

            let is_last = components.peek().is_none();
            node = node.children.entry(component.to_owned()).or_default();

            if is_last {
                node.wildcard = true;
                // Drop sub-selections now subsumed by this wildcard, but keep any that still name
                // an explicit-only field.
                node.children.retain(|name, child| {
                    exceptions.contains(&name.as_str()) || child.selects_exception(exceptions)
                });
            }
        }
        self
    }

    pub fn from_field_mask(mask: &FieldMask) -> Self {
        Self::from_field_mask_with_exceptions(mask, &[])
    }

    /// Builds a tree from `mask`, keeping explicit-only leaves (those named in `exceptions`)
    /// alongside any parent path, per
    /// [`add_field_path_with_exceptions`](Self::add_field_path_with_exceptions).
    pub fn from_field_mask_with_exceptions(mask: &FieldMask, exceptions: &[&str]) -> Self {
        let mut tree = Self::default();
        for path in &mask.paths {
            tree.add_field_path_with_exceptions(path, exceptions);
        }
        tree
    }

    pub fn to_field_mask(&self) -> FieldMask {
        let mut paths = Vec::new();
        // The tree-level wildcard selects every field at the root. It needs an explicit `*` entry
        // only when the root also carries explicit-only leaves (e.g. `[*, json]`), which would
        // otherwise serialize to just the leaves and read back as "only those fields". A bare
        // wildcard is left as empty paths — the conventional "all fields" mask — as before.
        if self.wildcard && !self.root.children.is_empty() {
            paths.push(FIELD_PATH_WILDCARD.to_owned());
        }
        Self::collect_field_paths(&self.root, &mut String::new(), &mut paths);
        FieldMask { paths }
    }

    fn collect_field_paths(node: &Node, path: &mut String, paths: &mut Vec<String>) {
        // A node that selects everything below it contributes its own path (the empty path is the
        // tree root, which is never emitted).
        if node.wildcard && !path.is_empty() {
            paths.push(path.clone());
        }

        // Explicit children — sub-selections and explicit-only extras — each contribute their own
        // paths.
        let parent_path_len = path.len();
        for (part, child) in node.children.iter() {
            if path.is_empty() {
                path.push_str(part);
            } else {
                path.push(FIELD_SEPARATOR);
                path.push_str(part);
            };
            Self::collect_field_paths(child, path, paths);
            path.truncate(parent_path_len);
        }
    }

    /// Checks if the provided path is contained in this FieldMaskTree.
    ///
    /// A path is considered a match and contained by this tree if it is a prefix for any contained
    /// paths, including if it is an exact match.
    ///
    /// ```
    /// # use iota_sdk_grpc_types::field::FieldMaskTree;
    /// let mut tree = FieldMaskTree::default();
    /// tree.add_field_path("foo.bar");
    ///
    /// assert!(tree.contains("foo"));
    /// assert!(tree.contains("foo.bar"));
    /// assert!(!tree.contains("foo.baz"));
    /// ```
    pub fn contains<P: AsRef<str>>(&self, path: P) -> bool {
        let path = path.as_ref();

        if path.is_empty() {
            return false;
        }

        if self.wildcard {
            return true;
        }

        let mut node = &self.root;
        for component in path.split(FIELD_SEPARATOR) {
            // If this node selects everything below it, any deeper path is a hit.
            if node.wildcard {
                return true;
            }

            if let Some(child) = node.children.get(component) {
                node = child;
            } else {
                return false;
            }
        }

        // We found a matching node for this path. This node may be a wildcard or have explicit
        // children. In either case the provided path is a "match" and is contained by this tree.
        true
    }

    /// The explicitly named child fields of this (sub)tree, whether or not the node is also a
    /// wildcard.
    ///
    /// Unlike [`map_keys`](Self::map_keys) — which reports `None`/"no filter" for a wildcard — this
    /// still lists a wildcard node's explicit-only extras (an `output_objects.json` leaf selected
    /// alongside a bare `output_objects`). It is what the server's explicit-only field gate reads.
    pub fn explicit_children(&self) -> impl Iterator<Item = &str> {
        self.root.children.keys().map(String::as_str)
    }

    /// Returns the explicit map keys requested in this subtree, or `None` if this tree is a
    /// wildcard (no explicit key filter).
    ///
    /// When a user specifies explicit map keys via a field mask (e.g. `attributes.max_tx_gas`),
    /// this method returns an iterator over those key names. When the tree is a wildcard, `None` is
    /// returned to indicate "no filter — return all (or none, per policy)".
    pub fn map_keys(&self) -> Option<impl Iterator<Item = &str>> {
        if self.wildcard {
            None
        } else {
            Some(self.root.children.keys().map(String::as_str))
        }
    }

    /// Determines which entries of a map field should be included.
    ///
    /// Call this on the subtree rooted at the message that holds the map field (e.g. the subtree
    /// at `protocol_config`) and pass the name of the **map field** (e.g. `"feature_flags"` or
    /// `"attributes"`).  The return value tells the caller what to put in the resulting map:
    ///
    /// - `None` — the map field was not explicitly requested, even if the message itself was (e.g.
    ///   bare `protocol_config`) → **omit the map field entirely** (leave it as `None` in the
    ///   response so clients can distinguish "not requested" from "empty").
    /// - `Some(None)` — the map field was requested without specific keys (e.g. `feature_flags`) →
    ///   include **all entries**.
    /// - `Some(Some(keys))` — only these specific keys were requested (e.g. `feature_flags.flag_a`)
    ///   → include **only those entries**.
    pub fn map_field_filter(
        &self,
        map_field_name: &str,
    ) -> Option<Option<std::collections::HashSet<String>>> {
        // Only an explicit path selects the map: a message selected whole (e.g. bare
        // "protocol_config") does not include it. With the map field among the exceptions, that
        // path is kept even when the message is also selected whole.
        let map = self.root.children.get(map_field_name)?;
        if map.wildcard {
            Some(None)
        } else {
            Some(Some(map.children.keys().cloned().collect()))
        }
    }

    pub fn subtree<P: AsRef<str>>(&self, path: P) -> Option<Self> {
        let path = path.as_ref();

        if path.is_empty() {
            return None;
        }

        let mut node = &self.root;
        // Whether the region at the current node is selected whole. The tree-level wildcard makes
        // the root such a region; otherwise a node's own `wildcard` flag does. A wildcard node may
        // still carry explicit children, so matching children is tried first.
        let mut region_wildcard = self.wildcard;
        for component in path.split(FIELD_SEPARATOR) {
            match node.children.get(component) {
                Some(child) => {
                    // A wildcard anywhere up the path selects everything below it, so once the
                    // region is a wildcard it stays one: an explicit (non-wildcard) node under a
                    // wildcard ancestor carries extra explicit-only leaves but does not narrow the
                    // ancestor's "select all".
                    region_wildcard = region_wildcard || child.wildcard;
                    node = child;
                }
                // No explicit child: if the region is a wildcard the path is covered wholesale,
                // otherwise it is not selected at all.
                None => {
                    return region_wildcard.then(Self::new_wildcard);
                }
            }
        }

        Some(Self {
            wildcard: region_wildcard,
            root: node.clone(),
        })
    }
}

impl From<FieldMask> for FieldMaskTree {
    fn from(mask: FieldMask) -> Self {
        Self::from_field_mask(&mask)
    }
}

impl From<FieldMaskTree> for FieldMask {
    fn from(tree: FieldMaskTree) -> Self {
        tree.to_field_mask()
    }
}

impl std::fmt::Display for FieldMaskTree {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        FieldMaskUtil::display(&self.to_field_mask()).fmt(f)
    }
}

impl std::str::FromStr for FieldMaskTree {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut tree = Self::default();

        for path in s.split(FIELD_PATH_SEPARATOR) {
            tree.add_field_path(path);
        }

        Ok(tree)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add_field_path() {
        let mut tree = FieldMaskTree::default();

        assert!(tree.to_string().is_empty());
        tree.add_field_path("");
        assert!(tree.to_string().is_empty());

        tree.add_field_path("foo");
        assert_eq!(tree.to_string(), "foo");
        // redundant path
        tree.add_field_path("foo");
        assert_eq!(tree.to_string(), "foo");

        tree.add_field_path("bar.baz");
        assert_eq!(tree.to_string(), "bar.baz,foo");

        // redundant sub-path
        tree.add_field_path("foo.bar");
        assert_eq!(tree.to_string(), "bar.baz,foo");

        // new sub-path
        tree.add_field_path("bar.quz");
        assert_eq!(tree.to_string(), "bar.baz,bar.quz,foo");

        // path that matches several existing sub-paths
        tree.add_field_path("bar");
        assert_eq!(tree.to_string(), "bar,foo");

        // path with too many components
        tree.add_field_path(&format!("baz{}", ".a".repeat(100_000)));
        assert_eq!(tree.to_string(), "bar,foo");
    }

    #[test]
    fn test_contains() {
        let mut tree = FieldMaskTree::default();

        assert!(!tree.contains("foo"));
        assert!(!tree.contains("foo.bar"));

        tree.add_field_path("foo.bar");

        assert!(tree.contains("foo"));
        assert!(tree.contains("foo.bar"));
        assert!(!tree.contains("foo.baz"));
        assert!(!tree.contains("foobar"));
    }

    #[test]
    fn test_map_keys() {
        // Empty tree → no wildcard, no keys
        let tree = FieldMaskTree::default();
        let keys: Option<Vec<&str>> = tree.map_keys().map(|it| it.collect());
        assert_eq!(keys, Some(vec![]));

        // Wildcard tree → None
        let tree = FieldMaskTree::new_wildcard();
        assert!(tree.map_keys().is_none());

        // Tree with specific keys
        let mut tree = FieldMaskTree::default();
        tree.add_field_path("key_a");
        tree.add_field_path("key_b");
        let mut keys: Vec<&str> = tree.map_keys().unwrap().collect();
        keys.sort_unstable();
        assert_eq!(keys, vec!["key_a", "key_b"]);

        // Subtree map_keys: after subtree(), map_keys on the result
        let mut tree = FieldMaskTree::default();
        tree.add_field_path("attributes.max_tx_gas");
        tree.add_field_path("attributes.max_num_events");

        // The subtree at "attributes" should have the two keys
        let subtree = tree.subtree("attributes").unwrap();
        let mut keys: Vec<&str> = subtree.map_keys().unwrap().collect();
        keys.sort_unstable();
        assert_eq!(keys, vec!["max_num_events", "max_tx_gas"]);

        // Subtree when "attributes" is a leaf (wildcard-like subtree) → None
        let mut tree = FieldMaskTree::default();
        tree.add_field_path("attributes");
        let subtree = tree.subtree("attributes").unwrap();
        assert!(subtree.map_keys().is_none());
    }

    #[test]
    fn test_map_field_filter() {
        // Simulates: message "protocol_config" contains map field "feature_flags"

        // Case 1: bare message (wildcard) → None (omit the map field)
        let mut tree = FieldMaskTree::default();
        tree.add_field_path("protocol_config");
        let subtree = tree.subtree("protocol_config").unwrap();
        assert!(subtree.map_field_filter("feature_flags").is_none());

        // Case 2: map field requested without keys → Some(None) (all entries)
        let mut tree = FieldMaskTree::default();
        tree.add_field_path("protocol_config.feature_flags");
        let subtree = tree.subtree("protocol_config").unwrap();
        assert!(matches!(
            subtree.map_field_filter("feature_flags"),
            Some(None)
        ));

        // Case 3: specific keys → Some(Some(keys))
        let mut tree = FieldMaskTree::default();
        tree.add_field_path("protocol_config.feature_flags.flag_a");
        tree.add_field_path("protocol_config.feature_flags.flag_c");
        let subtree = tree.subtree("protocol_config").unwrap();
        let filter = subtree.map_field_filter("feature_flags");
        let mut keys: Vec<String> = filter.unwrap().unwrap().into_iter().collect();
        keys.sort_unstable();
        assert_eq!(keys, vec!["flag_a", "flag_c"]);

        // Case 4: map field name not in the tree → None (omit the map field)
        let mut tree = FieldMaskTree::default();
        tree.add_field_path("protocol_config.other_field");
        let subtree = tree.subtree("protocol_config").unwrap();
        assert!(subtree.map_field_filter("feature_flags").is_none());

        // Case 5: the `*` wildcard alone → None (omit the map field)
        let tree = FieldMaskTree::new_wildcard();
        let subtree = tree.subtree("protocol_config").unwrap();
        assert!(subtree.map_field_filter("feature_flags").is_none());
    }

    #[test]
    fn map_field_survives_its_whole_parent() {
        let exceptions = crate::field::EXPLICIT_ONLY_FIELD_NAMES;
        for paths in [
            ["protocol_config", "protocol_config.feature_flags"],
            ["protocol_config.feature_flags", "protocol_config"],
            ["*", "protocol_config.feature_flags"],
            ["protocol_config.feature_flags", "*"],
        ] {
            let tree = FieldMaskTree::from_field_mask_with_exceptions(
                &FieldMask::from_paths(paths),
                exceptions,
            );
            let subtree = tree.subtree("protocol_config").unwrap();
            assert!(subtree.contains("protocol_version"), "{paths:?}");
            assert!(
                matches!(subtree.map_field_filter("feature_flags"), Some(None)),
                "{paths:?}"
            );
            assert!(
                subtree.map_field_filter("attributes").is_none(),
                "{paths:?}"
            );
        }

        let mask =
            FieldMask::from_paths(["protocol_config", "protocol_config.attributes.max_tx_gas"]);
        let tree = FieldMaskTree::from_field_mask_with_exceptions(&mask, exceptions);
        let subtree = tree.subtree("protocol_config").unwrap();
        assert_eq!(
            subtree.map_field_filter("attributes"),
            Some(Some(["max_tx_gas".to_owned()].into()))
        );
    }

    const EXC: &[&str] = &["json", "display"];

    #[test]
    fn explicit_only_leaf_survives_its_parent() {
        // "parent + explicit-only child" keeps both, in either insertion order.
        for order in [
            ["output_objects", "output_objects.json"],
            ["output_objects.json", "output_objects"],
        ] {
            let mut tree = FieldMaskTree::default();
            for path in order {
                tree.add_field_path_with_exceptions(path, EXC);
            }
            assert_eq!(tree.to_string(), "output_objects,output_objects.json");

            // The parent still selects its ordinary fields...
            assert!(tree.contains("output_objects.reference"));
            assert!(tree.contains("output_objects.bcs"));
            assert!(tree.contains("output_objects.json"));

            // ...and the gate sees the explicit-only child even though the node is a wildcard
            // (where `map_keys` reports no filter).
            let subtree = tree.subtree("output_objects").unwrap();
            let kids: Vec<&str> = subtree.explicit_children().collect();
            assert_eq!(kids, vec!["json"]);
            assert!(subtree.map_keys().is_none());
        }
    }

    #[test]
    fn non_exception_child_still_collapses_under_parent() {
        let mut tree = FieldMaskTree::default();
        tree.add_field_path_with_exceptions("output_objects", EXC);
        tree.add_field_path_with_exceptions("output_objects.bcs", EXC);
        // `bcs` is an ordinary field, subsumed by the wildcard parent.
        assert_eq!(tree.to_string(), "output_objects");
        let subtree = tree.subtree("output_objects").unwrap();
        assert!(subtree.explicit_children().next().is_none());
    }

    #[test]
    fn explicit_only_leaf_alone_excludes_siblings() {
        let mut tree = FieldMaskTree::default();
        tree.add_field_path_with_exceptions("output_objects.json", EXC);
        // Only `json` is selected; the parent is not a wildcard.
        assert!(tree.contains("output_objects.json"));
        assert!(!tree.contains("output_objects.reference"));
        let subtree = tree.subtree("output_objects").unwrap();
        let kids: Vec<&str> = subtree.explicit_children().collect();
        assert_eq!(kids, vec!["json"]);
    }

    #[test]
    fn explicit_only_leaf_survives_a_nested_parent() {
        // A bare grandparent plus a deeply-nested explicit-only leaf.
        let mut tree = FieldMaskTree::default();
        tree.add_field_path_with_exceptions("transactions", EXC);
        tree.add_field_path_with_exceptions("transactions.output_objects.json", EXC);
        assert_eq!(
            tree.to_string(),
            "transactions,transactions.output_objects.json"
        );
        assert!(tree.contains("transactions.digest"));

        let output_objects = tree
            .subtree("transactions")
            .unwrap()
            .subtree("output_objects")
            .unwrap();
        let kids: Vec<&str> = output_objects.explicit_children().collect();
        assert_eq!(kids, vec!["json"]);

        // The wildcard from the bare `transactions` parent must still cover the nested object's
        // ordinary fields, even though `output_objects` is an explicit (non-wildcard) node that
        // only carries the `json` leaf. A descent that dropped the ancestor wildcard would return
        // every object empty.
        assert!(output_objects.contains("reference"));
        assert!(output_objects.contains("bcs"));
        assert!(output_objects.contains("json"));
    }

    #[test]
    fn wildcard_ancestor_survives_a_two_level_subtree_descent() {
        // Mirrors the server's `mask.subtree("events").subtree("events")` on a read mask of
        // `[events, events.events.json_contents]`: the bare outer `events` is a wildcard, the inner
        // `events` is an explicit node that only carries the `json_contents` leaf. Descending twice
        // must not lose the outer wildcard, or every ordinary event field is dropped.
        let mut tree = FieldMaskTree::default();
        tree.add_field_path_with_exceptions("events", &["json_contents"]);
        tree.add_field_path_with_exceptions("events.events.json_contents", &["json_contents"]);

        let inner = tree.subtree("events").unwrap().subtree("events").unwrap();
        // The outer wildcard still selects the ordinary event fields...
        assert!(inner.contains("sender"));
        assert!(inner.contains("module"));
        assert!(inner.contains("event_type"));
        // ...and the explicit-only leaf is still reported to the gate.
        assert!(inner.contains("json_contents"));
        let kids: Vec<&str> = inner.explicit_children().collect();
        assert_eq!(kids, vec!["json_contents"]);
    }

    #[test]
    fn explicit_only_message_subpath_survives_in_any_order() {
        // `display` is a server-rendered message, so a sub-path such as `display.fields` still
        // names it. It must survive a parent or `*` wildcard regardless of the order the paths are
        // added — matching only the leaf (`fields`) would drop it in one order.
        for order in [
            ["output_objects", "output_objects.display.fields"],
            ["output_objects.display.fields", "output_objects"],
        ] {
            let mut tree = FieldMaskTree::default();
            for path in order {
                tree.add_field_path_with_exceptions(path, EXC);
            }
            // The parent wildcard still selects ordinary fields...
            assert!(tree.contains("output_objects.reference"));
            // ...and the display sub-path is preserved, so the gate sees it.
            let objects = tree.subtree("output_objects").unwrap();
            let kids: Vec<&str> = objects.explicit_children().collect();
            assert_eq!(kids, vec!["display"], "order {order:?}");
            assert!(objects.contains("display.fields"));
        }

        // Same under the tree-level `*` wildcard.
        for order in [["*", "display.fields"], ["display.fields", "*"]] {
            let mut tree = FieldMaskTree::default();
            for path in order {
                tree.add_field_path_with_exceptions(path, EXC);
            }
            assert!(tree.contains("reference"));
            let kids: Vec<&str> = tree.explicit_children().collect();
            assert_eq!(kids, vec!["display"], "order {order:?}");
            assert!(tree.contains("display.fields"));
        }
    }

    #[test]
    fn explicit_only_leaf_survives_the_star_wildcard() {
        // `[*, json]` / `[json, *]` — the wildcard plus an explicit-only leaf.
        for order in [["*", "json"], ["json", "*"]] {
            let mut tree = FieldMaskTree::default();
            for path in order {
                tree.add_field_path_with_exceptions(path, EXC);
            }
            // The wildcard still selects every ordinary field...
            assert!(tree.contains("reference"));
            assert!(tree.contains("bcs"));
            // ...and the explicit-only leaf is reported to the gate.
            let kids: Vec<&str> = tree.explicit_children().collect();
            assert_eq!(kids, vec!["json"]);
        }

        // A bare `*` still selects no explicit-only field.
        let mut tree = FieldMaskTree::default();
        tree.add_field_path_with_exceptions("*", EXC);
        assert!(tree.explicit_children().next().is_none());
    }

    #[test]
    fn star_wildcard_with_explicit_leaf_round_trips() {
        let mut tree = FieldMaskTree::default();
        for path in ["*", "json"] {
            tree.add_field_path_with_exceptions(path, EXC);
        }
        // Serialization keeps the wildcard alongside the explicit-only leaf, rather than collapsing
        // to just `json` (which would read as "only json" and drop everything else).
        assert_eq!(tree.to_string(), "*,json");

        // Re-parsing with the same exceptions yields the same selection.
        let reparsed = FieldMaskTree::from_field_mask_with_exceptions(&tree.to_field_mask(), EXC);
        assert!(reparsed.contains("reference"));
        let kids: Vec<&str> = reparsed.explicit_children().collect();
        assert_eq!(kids, vec!["json"]);

        // A bare wildcard still serializes to the empty "all fields" mask.
        assert!(
            FieldMaskTree::new_wildcard()
                .to_field_mask()
                .paths
                .is_empty()
        );
    }

    #[test]
    fn star_wildcard_survives_subtree_descent_to_a_nested_explicit_leaf() {
        // A tree-level `*` combined with a nested explicit-only path: the wildcard must propagate
        // through `subtree()` descent into the nested object (so ordinary fields stay selected)
        // while the leaf is still surfaced to the gate. This is the `*` counterpart of the
        // ancestor- wildcard descent that regressed before.
        let mut tree = FieldMaskTree::default();
        tree.add_field_path_with_exceptions("*", EXC);
        tree.add_field_path_with_exceptions("output_objects.json", EXC);

        let objects = tree.subtree("output_objects").unwrap();
        assert!(objects.contains("reference"));
        assert!(objects.contains("bcs"));
        let kids: Vec<&str> = objects.explicit_children().collect();
        assert_eq!(kids, vec!["json"]);

        // Two levels deep, descended via two `subtree()` calls.
        let mut tree = FieldMaskTree::default();
        tree.add_field_path_with_exceptions("*", EXC);
        tree.add_field_path_with_exceptions("transactions.output_objects.json", EXC);

        let objects = tree
            .subtree("transactions")
            .unwrap()
            .subtree("output_objects")
            .unwrap();
        assert!(objects.contains("reference"));
        let kids: Vec<&str> = objects.explicit_children().collect();
        assert_eq!(kids, vec!["json"]);
    }

    #[test]
    fn without_exceptions_parent_subsumes_everything() {
        // The default path (no exceptions) keeps the standard collapse.
        let mut tree = FieldMaskTree::default();
        tree.add_field_path("output_objects");
        tree.add_field_path("output_objects.json");
        assert_eq!(tree.to_string(), "output_objects");
    }
}
