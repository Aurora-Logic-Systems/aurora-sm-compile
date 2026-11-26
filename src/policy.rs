// SPDX-License-Identifier: Apache-2.0
//! Policy parsing, validation and canonical encoding.
//!
//! The schema enforced here is a **provisional** strict profile, not an
//! official schema. It may accept or reject policies differently from other
//! consumers.
//!
//! TOML sources and JSON payloads are both lowered to [`Node`] and checked by
//! one validator, so the compiler and the reader apply the same rules.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use toml::de::{DeTable, DeValue};

use crate::error::{Diagnostic, Error, Position};

/// Largest accepted TOML source, in bytes. A **provisional** tool limit.
/// It is separate from [`crate::MAX_POLICY_BYTES`].
pub const MAX_INPUT_BYTES: usize = 1_048_576;

type NameLists = BTreeMap<String, Vec<String>>;

/// A validated version 1 policy.
///
/// Fields are private: a value can only be built by parsing and validating.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    initial_state: String,
    transitions: NameLists,
    /// Tool name to `allowed_states`. `None` means the member was absent.
    tool_rules: Option<NameLists>,
}

impl Policy {
    /// Strictly parses and validates a `.sm.toml` source.
    pub fn from_toml(source: &[u8]) -> Result<Self, Error> {
        if source.len() > MAX_INPUT_BYTES {
            return Err(Error::InputTooLarge);
        }
        let text = std::str::from_utf8(source).map_err(|e| {
            Error::Parse(Diagnostic {
                field: DOCUMENT.into(),
                position: Some(Position::of(source, e.valid_up_to())),
                message: "input is not valid UTF-8".into(),
            })
        })?;
        let table = DeTable::parse(text).map_err(|e| {
            let offset = e.span().map(|s| s.start);
            Error::Parse(Diagnostic {
                field: offset.map_or_else(|| DOCUMENT.into(), |o| field_near(text, o)),
                position: offset.map(|o| Position::of(source, o)),
                message: e.message().to_string(),
            })
        })?;
        validate(&lower_table(table.get_ref()), source)
    }

    /// Parses and validates an already authenticated JSON payload.
    pub(crate) fn from_json(payload: &[u8]) -> Result<Self, Error> {
        let node: Node = serde_json::from_slice(payload).map_err(|e| {
            Error::Parse(Diagnostic {
                field: DOCUMENT.into(),
                position: (e.line() > 0).then(|| Position {
                    line: e.line(),
                    column: e.column().max(1),
                }),
                message: e.to_string(),
            })
        })?;
        match node.value {
            Value::Table(table) => validate(&table, payload),
            other => Err(Error::Policy(Diagnostic {
                field: DOCUMENT.into(),
                position: None,
                message: format!("expected an object, found {}", other.kind()),
            })),
        }
    }

    /// Encodes the policy as RFC 8785 JSON, with no trailing newline.
    ///
    /// This encoder covers only the value types of this schema: objects,
    /// arrays, strings and the integer 1. It does not apply the payload size
    /// limit; [`crate::compile`] does.
    pub fn to_canonical_json(&self) -> Vec<u8> {
        // The fixed member names below are written in RFC 8785 order.
        let mut out = Vec::new();
        out.extend_from_slice(b"{\"initial_state\":");
        write_string(&mut out, &self.initial_state);
        if let Some(rules) = &self.tool_rules {
            out.extend_from_slice(b",\"tool_rules\":");
            write_object(&mut out, rules, |out, allowed| {
                out.extend_from_slice(b"{\"allowed_states\":");
                write_array(out, allowed);
                out.push(b'}');
            });
        }
        out.extend_from_slice(b",\"transitions\":");
        write_object(&mut out, &self.transitions, |out, next| {
            write_array(out, next)
        });
        out.extend_from_slice(b",\"version\":1}");
        out
    }
}

/// serde_json's string escaping matches RFC 8785 section 3.2.2.2.
fn write_string(out: &mut Vec<u8>, s: &str) {
    serde_json::to_writer(out, s).expect("writing a string into a Vec cannot fail");
}

/// Array order is preserved.
fn write_array(out: &mut Vec<u8>, items: &[String]) {
    out.push(b'[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        write_string(out, item);
    }
    out.push(b']');
}

fn write_object(out: &mut Vec<u8>, map: &NameLists, value: impl Fn(&mut Vec<u8>, &[String])) {
    // RFC 8785 orders member names by UTF-16 code units. That differs from
    // Rust's `str` order for some non-ASCII names.
    let mut entries: Vec<_> = map.iter().collect();
    entries.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    out.push(b'{');
    for (i, (name, items)) in entries.into_iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        write_string(out, name);
        out.push(b':');
        value(out, items);
    }
    out.push(b'}');
}

const DOCUMENT: &str = "<document>";

/// A parsed value with the byte offset where it appears, if known.
struct Node {
    at: Option<usize>,
    value: Value,
}

enum Value {
    String(String),
    /// `None` if the integer does not fit in `i64`.
    Integer(Option<i64>),
    Array(Vec<Node>),
    Table(Table),
    /// A type that no field accepts.
    Other(&'static str),
}

impl Value {
    fn kind(&self) -> &'static str {
        match self {
            Value::String(_) => "string",
            Value::Integer(_) => "integer",
            Value::Array(_) => "array",
            Value::Table(_) => "table",
            Value::Other(kind) => kind,
        }
    }
}

/// Member name to (offset of the name, value). Sorted, so the first error
/// reported does not depend on hashing.
type Table = BTreeMap<String, (Option<usize>, Node)>;

fn lower_table(table: &DeTable<'_>) -> Table {
    table
        .iter()
        .map(|(key, value)| {
            let node = Node {
                at: Some(value.span().start),
                value: lower_value(value.get_ref()),
            };
            (key.get_ref().to_string(), (Some(key.span().start), node))
        })
        .collect()
}

// Recursion depth is bounded by the TOML parser's own limit.
fn lower_value(value: &DeValue<'_>) -> Value {
    match value {
        DeValue::String(s) => Value::String(s.to_string()),
        DeValue::Integer(i) => Value::Integer(i64::from_str_radix(i.as_str(), i.radix()).ok()),
        DeValue::Float(_) => Value::Other("float"),
        DeValue::Boolean(_) => Value::Other("boolean"),
        DeValue::Datetime(_) => Value::Other("datetime"),
        DeValue::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| Node {
                    at: Some(item.span().start),
                    value: lower_value(item.get_ref()),
                })
                .collect(),
        ),
        DeValue::Table(t) => Value::Table(lower_table(t)),
    }
}

/// JSON lowering. Duplicate member names are rejected (**provisional**)
/// instead of letting the last one win.
impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NodeVisitor;

        impl<'de> Visitor<'de> for NodeVisitor {
            type Value = Value;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_str<E>(self, v: &str) -> Result<Value, E> {
                Ok(Value::String(v.to_owned()))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
                Ok(Value::Integer(Some(v)))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
                Ok(Value::Integer(i64::try_from(v).ok()))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Value, E> {
                Ok(Value::Other("float"))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Value, E> {
                Ok(Value::Other("boolean"))
            }
            fn visit_unit<E>(self) -> Result<Value, E> {
                Ok(Value::Other("null"))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element::<Node>()? {
                    items.push(item);
                }
                Ok(Value::Array(items))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
                let mut table = Table::new();
                while let Some(key) = map.next_key::<String>()? {
                    if table.contains_key(&key) {
                        return Err(A::Error::custom(format_args!("duplicate member {key:?}")));
                    }
                    let node = map.next_value::<Node>()?;
                    table.insert(key, (None, node));
                }
                Ok(Value::Table(table))
            }
        }

        // serde_json's default recursion limit bounds the depth.
        let value = deserializer.deserialize_any(NodeVisitor)?;
        Ok(Node { at: None, value })
    }
}

/// Appends a member name to a field path, quoting and escaping it if needed.
fn join(path: &str, name: &str) -> String {
    let bare = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    let part = if bare {
        name.to_owned()
    } else {
        format!("{name:?}")
    };
    if path.is_empty() {
        part
    } else {
        format!("{path}.{part}")
    }
}

/// Best-effort field name for a TOML syntax error, which the parser does not
/// supply: the last table header and key at or before the error's line.
fn field_near(text: &str, offset: usize) -> String {
    let (mut table, mut key) = (None::<&str>, None::<&str>);
    let mut start = 0;
    for line in text.split_inclusive('\n') {
        if start > offset {
            break;
        }
        start += line.len();
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let name = rest.trim_start_matches('[').split(']').next().unwrap_or("");
            if looks_like_key(name) {
                (table, key) = (Some(name.trim()), None);
                continue;
            }
        }
        if let Some((name, _)) = line.split_once('=') {
            if looks_like_key(name) {
                key = Some(name.trim());
            }
        }
    }
    let found: Vec<&str> = [table, key].into_iter().flatten().collect();
    if found.is_empty() {
        DOCUMENT.into()
    } else {
        // Source text is escaped so it cannot send control codes to a terminal.
        let path: String = found
            .join(".")
            .chars()
            .flat_map(|c| {
                if c.is_control() {
                    c.escape_default().collect::<Vec<_>>()
                } else {
                    vec![c]
                }
            })
            .collect();
        format!("near {path}")
    }
}

fn looks_like_key(s: &str) -> bool {
    let s = s.trim();
    let quoted = s.len() >= 2 && s.starts_with('"') && s.ends_with('"') && !s.contains(',');
    let dotted = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-. \"'".contains(c))
        && !s.starts_with(['"', '\'']);
    quoted || dotted
}

struct Validator<'a> {
    source: &'a [u8],
}

impl Validator<'_> {
    fn fail<T>(
        &self,
        field: &str,
        at: Option<usize>,
        message: impl Into<String>,
    ) -> Result<T, Error> {
        Err(Error::Policy(Diagnostic {
            field: if field.is_empty() { DOCUMENT } else { field }.into(),
            position: at.map(|o| Position::of(self.source, o)),
            message: message.into(),
        }))
    }

    fn wrong_type<T>(&self, field: &str, node: &Node, expected: &str) -> Result<T, Error> {
        let found = node.value.kind();
        self.fail(
            field,
            node.at,
            format!("expected {expected}, found {found}"),
        )
    }

    fn only_keys(&self, table: &Table, path: &str, allowed: &[&str]) -> Result<(), Error> {
        for (name, (at, _)) in table {
            if !allowed.contains(&name.as_str()) {
                return self.fail(&join(path, name), *at, "unknown key");
            }
        }
        Ok(())
    }

    /// `at` locates the enclosing table when the member is missing.
    fn required<'t>(
        &self,
        table: &'t Table,
        path: &str,
        name: &str,
        at: Option<usize>,
    ) -> Result<&'t Node, Error> {
        match table.get(name) {
            Some((_, node)) => Ok(node),
            None => self.fail(&join(path, name), at, "missing required key"),
        }
    }

    fn table<'t>(&self, node: &'t Node, field: &str) -> Result<&'t Table, Error> {
        match &node.value {
            Value::Table(t) => Ok(t),
            _ => self.wrong_type(field, node, "table"),
        }
    }

    fn name(&self, node: &Node, field: &str) -> Result<String, Error> {
        match &node.value {
            Value::String(s) if s.is_empty() => self.fail(field, node.at, "name must not be empty"),
            Value::String(s) => Ok(s.clone()),
            _ => self.wrong_type(field, node, "string"),
        }
    }

    fn state_ref(
        &self,
        state: &str,
        field: &str,
        at: Option<usize>,
        states: &Table,
    ) -> Result<(), Error> {
        if states.contains_key(state) {
            Ok(())
        } else {
            self.fail(
                field,
                at,
                format!("state {state:?} is not a key in `transitions`"),
            )
        }
    }

    /// An array of distinct state names, each a key of `states`.
    fn state_list(&self, node: &Node, field: &str, states: &Table) -> Result<Vec<String>, Error> {
        let Value::Array(items) = &node.value else {
            return self.wrong_type(field, node, "array");
        };
        let mut seen = BTreeSet::new();
        let mut names = Vec::with_capacity(items.len());
        for (i, item) in items.iter().enumerate() {
            let field = format!("{field}[{i}]");
            let name = self.name(item, &field)?;
            if !seen.insert(name.clone()) {
                return self.fail(&field, item.at, format!("duplicate entry {name:?}"));
            }
            self.state_ref(&name, &field, item.at, states)?;
            names.push(name);
        }
        Ok(names)
    }
}

fn validate(root: &Table, source: &[u8]) -> Result<Policy, Error> {
    let v = Validator { source };
    v.only_keys(
        root,
        "",
        &["version", "initial_state", "transitions", "tool_rules"],
    )?;

    let version = v.required(root, "", "version", None)?;
    match version.value {
        Value::Integer(Some(1)) => {}
        Value::Integer(_) => {
            return v.fail("version", version.at, "unsupported version, must be 1")
        }
        _ => return v.wrong_type("version", version, "integer"),
    }

    let initial = v.required(root, "", "initial_state", None)?;
    let initial_state = v.name(initial, "initial_state")?;

    let states_node = v.required(root, "", "transitions", None)?;
    let states = v.table(states_node, "transitions")?;
    let mut transitions = NameLists::new();
    for (state, (at, node)) in states {
        let field = join("transitions", state);
        if state.is_empty() {
            return v.fail(&field, *at, "name must not be empty");
        }
        transitions.insert(state.clone(), v.state_list(node, &field, states)?);
    }
    v.state_ref(&initial_state, "initial_state", initial.at, states)?;
    if !transitions.values().any(Vec::is_empty) {
        return v.fail(
            "transitions",
            states_node.at,
            "no terminal state: at least one state needs an empty successor array",
        );
    }

    let tool_rules = match root.get("tool_rules") {
        None => None,
        Some((_, node)) => {
            let mut rules = NameLists::new();
            for (tool, (at, rule_node)) in v.table(node, "tool_rules")? {
                let path = join("tool_rules", tool);
                if tool.is_empty() {
                    return v.fail(&path, *at, "name must not be empty");
                }
                let rule = v.table(rule_node, &path)?;
                v.only_keys(rule, &path, &["allowed_states"])?;
                let allowed = v.required(rule, &path, "allowed_states", *at)?;
                let field = join(&path, "allowed_states");
                rules.insert(tool.clone(), v.state_list(allowed, &field, states)?);
            }
            Some(rules)
        }
    };

    Ok(Policy {
        initial_state,
        transitions,
        tool_rules,
    })
}
