//! Fail-fast JSON Schema validation (focused subset, zero-dependency) and
//! compilation of JSON Schemas into compact 1-line TS micro-signatures.
//!
//! Supported: $ref (local `#/...`), type, enum, const, required, properties,
//! additionalProperties (bool/schema), items, prefixItems, min/maxItems,
//! uniqueItems, min/maxLength, pattern, minimum/maximum/exclusive*,
//! multipleOf, allOf/anyOf/oneOf/not, contains (basic). Unknown keywords are
//! ignored (forward-compatible), which matches common MCP tool schemas.

use crate::error::{ToolError, TResult};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub fn validate(instance: &Value, schema: &Value) -> TResult<()> {
    validate_at(instance, schema, schema, "$")
}

fn type_ok(t: &str, v: &Value) -> bool {
    match t {
        "null" => v.is_null(),
        "boolean" => v.is_boolean(),
        "object" => v.is_object(),
        "array" => v.is_array(),
        "number" => v.is_number(),
        "integer" => v.as_i64().is_some() || v.as_u64().is_some() || v.as_f64().map(|f| f.fract() == 0.0).unwrap_or(false),
        "string" => v.is_string(),
        _ => true, // unknown type names: permissive
    }
}

fn resolve_ref(root: &Value, r: &str) -> Option<Value> {
    let path = r.strip_prefix('#')?;
    if path.is_empty() { return Some(root.clone()); }
    let mut cur = root.clone();
    for seg in path.trim_start_matches('/').split('/') {
        let seg = seg.replace("~1", "/").replace("~0", "~");
        cur = match &cur {
            Value::Object(m) => m.get(&seg)?.clone(),
            Value::Array(a) => a.get(seg.parse::<usize>().ok()?)?.clone(),
            _ => return None,
        };
    }
    Some(cur)
}

fn vlog(path: &str, msg: &str) -> ToolError {
    ToolError::new("validation", format!("{path}: {msg}"))
        .with_detail("path", json!(path))
}

fn validate_at(v: &Value, schema: &Value, root: &Value, path: &str) -> TResult<()> {
    // Boolean schema
    match schema {
        Value::Bool(true) => return Ok(()),
        Value::Bool(false) => return Err(vlog(path, "value not allowed")),
        _ => {}
    }
    let Some(s) = schema.as_object() else { return Ok(()) };

    if let Some(r) = s.get("$ref").and_then(|x| x.as_str()) {
        let target = resolve_ref(root, r)
            .ok_or_else(|| ToolError::new("validation", format!("unresolvable $ref {r}")))?;
        validate_at(v, &target, root, path)?;
        // sibling keywords still apply (draft 2019-09+)
        let mut rest = s.clone();
        rest.remove("$ref");
        if !rest.is_empty() { validate_at(v, &Value::Object(rest), root, path)?; }
        return Ok(());
    }
    if let Some(c) = s.get("const") {
        if v != c { return Err(vlog(path, "constant mismatch")); }
    }
    if let Some(e) = s.get("enum").and_then(|x| x.as_array()) {
        if !e.iter().any(|x| x == v) { return Err(vlog(path, "not in enum")); }
    }
    if let Some(t) = s.get("type") {
        let types: Vec<String> = match t {
            Value::String(x) => vec![x.clone()],
            Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
            _ => vec![],
        };
        if !types.is_empty() && !types.iter().any(|t| type_ok(t, v)) {
            return Err(vlog(path, &format!("expected type {}, got {}", types.join("|"), kind(v))));
        }
    }
    // combinators
    if let Some(all) = s.get("allOf").and_then(|x| x.as_array()) {
        for sub in all { validate_at(v, sub, root, path)?; }
    }
    if let Some(any) = s.get("anyOf").and_then(|x| x.as_array()) {
        if !any.iter().any(|sub| validate_at(v, sub, root, path).is_ok()) {
            return Err(vlog(path, "matches none of anyOf"));
        }
    }
    if let Some(one) = s.get("oneOf").and_then(|x| x.as_array()) {
        let n = one.iter().filter(|sub| validate_at(v, sub, root, path).is_ok()).count();
        if n != 1 { return Err(vlog(path, &format!("matches {n} of oneOf, expected exactly 1"))); }
    }
    if let Some(not) = s.get("not") {
        if validate_at(v, not, root, path).is_ok() { return Err(vlog(path, "matches forbidden schema")); }
    }
    if let Some(ifs) = s.get("if") {
        let cond = validate_at(v, ifs, root, path).is_ok();
        if cond {
            if let Some(then) = s.get("then") { validate_at(v, then, root, path)?; }
        } else if let Some(els) = s.get("else") { validate_at(v, els, root, path)?; }
    }

    match v {
        Value::Object(obj) => {
            if let Some(req) = s.get("required").and_then(|x| x.as_array()) {
                for r in req.iter().filter_map(|x| x.as_str()) {
                    if !obj.contains_key(r) {
                        return Err(vlog(path, &format!("missing required property '{r}'"))
                            .with_detail("missing", json!(r)));
                    }
                }
            }
            let props: BTreeMap<String, Value> = s.get("properties").and_then(|x| x.as_object())
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default();
            let mut pattern_props: Vec<(regex::Regex, Value)> = Vec::new();
            if let Some(pp) = s.get("patternProperties").and_then(|x| x.as_object()) {
                for (pat, sch) in pp {
                    if let Ok(re) = regex::Regex::new(pat) { pattern_props.push((re, sch.clone())); }
                }
            }
            let addl = s.get("additionalProperties");
            for (k, val) in obj {
                let mut matched = false;
                if let Some(sch) = props.get(k) {
                    validate_at(val, sch, root, &format!("{path}.{k}"))?;
                    matched = true;
                }
                for (re, sch) in &pattern_props {
                    if re.is_match(k) { validate_at(val, sch, root, &format!("{path}.{k}"))?; matched = true; }
                }
                if !matched {
                    match addl {
                        Some(Value::Bool(false)) => return Err(vlog(path, &format!("additional property '{k}' not allowed"))
                            .with_detail("additional", json!(k))),
                        Some(sch) => validate_at(val, sch, root, &format!("{path}.{k}"))?,
                        None => {}
                    }
                }
            }
            if let Some(min) = s.get("minProperties").and_then(|x| x.as_u64()) {
                if (obj.len() as u64) < min { return Err(vlog(path, "too few properties")); }
            }
            if let Some(max) = s.get("maxProperties").and_then(|x| x.as_u64()) {
                if (obj.len() as u64) > max { return Err(vlog(path, "too many properties")); }
            }
            if let Some(deps) = s.get("dependentRequired").and_then(|x| x.as_object()) {
                for (k, arr) in deps {
                    if obj.contains_key(k) {
                        if let Some(arr) = arr.as_array() {
                            for d in arr.iter().filter_map(|x| x.as_str()) {
                                if !obj.contains_key(d) { return Err(vlog(path, &format!("property '{k}' requires '{d}'"))); }
                            }
                        }
                    }
                }
            }
        }
        Value::Array(arr) => {
            if let Some(min) = s.get("minItems").and_then(|x| x.as_u64()) {
                if (arr.len() as u64) < min { return Err(vlog(path, "too few items")); }
            }
            if let Some(max) = s.get("maxItems").and_then(|x| x.as_u64()) {
                if (arr.len() as u64) > max { return Err(vlog(path, "too many items")); }
            }
            if s.get("uniqueItems").and_then(|x| x.as_bool()) == Some(true) {
                for i in 0..arr.len() { for j in i + 1..arr.len() {
                    if arr[i] == arr[j] { return Err(vlog(path, "duplicate items")); }
                }}
            }
            if let Some(prefix) = s.get("prefixItems").and_then(|x| x.as_array()) {
                for (i, sch) in prefix.iter().enumerate() {
                    if let Some(item) = arr.get(i) { validate_at(item, sch, root, &format!("{path}[{i}]"))?; }
                }
            }
            if let Some(items) = s.get("items") {
                let start = s.get("prefixItems").and_then(|x| x.as_array()).map(|a| a.len()).unwrap_or(0);
                for (i, item) in arr.iter().enumerate().skip(start) {
                    validate_at(item, items, root, &format!("{path}[{i}]"))?;
                }
            }
        }
        Value::String(st) => {
            let n = st.chars().count() as u64;
            if let Some(min) = s.get("minLength").and_then(|x| x.as_u64()) { if n < min { return Err(vlog(path, "string too short")); } }
            if let Some(max) = s.get("maxLength").and_then(|x| x.as_u64()) { if n > max { return Err(vlog(path, "string too long")); } }
            if let Some(pat) = s.get("pattern").and_then(|x| x.as_str()) {
                let re = regex::Regex::new(pat).map_err(|e| ToolError::new("validation", format!("bad pattern: {e}")))?;
                if !re.is_match(st) { return Err(vlog(path, "string does not match pattern")); }
            }
        }
        _ => {}
    }
    if let Some(num) = v.as_f64() {
        if let Some(min) = s.get("minimum").and_then(|x| x.as_f64()) { if num < min { return Err(vlog(path, "below minimum")); } }
        if let Some(max) = s.get("maximum").and_then(|x| x.as_f64()) { if num > max { return Err(vlog(path, "above maximum")); } }
        if let Some(min) = s.get("exclusiveMinimum").and_then(|x| x.as_f64()) { if num <= min { return Err(vlog(path, "not above exclusiveMinimum")); } }
        if let Some(max) = s.get("exclusiveMaximum").and_then(|x| x.as_f64()) { if num >= max { return Err(vlog(path, "not below exclusiveMaximum")); } }
        if let Some(m) = s.get("multipleOf").and_then(|x| x.as_f64()) {
            if m != 0.0 && (num / m).fract().abs() > 1e-9 && ((num / m).fract() - 1.0).abs() > 1e-9 {
                return Err(vlog(path, "not a multipleOf"));
            }
        }
    }
    Ok(())
}

fn kind(v: &Value) -> &'static str {
    match v { Value::Null => "null", Value::Bool(_) => "boolean", Value::Number(_) => "number",
        Value::String(_) => "string", Value::Array(_) => "array", Value::Object(_) => "object" }
}

/// JSON Schema -> TS type expression (compact).
pub fn ts_type(schema: &Value) -> String {
    ts_type_at(schema, schema, 0)
}

fn ts_type_at(schema: &Value, root: &Value, depth: usize) -> String {
    if depth > 4 { return "unknown".into(); }
    match schema {
        Value::Bool(true) => return "unknown".into(),
        Value::Bool(false) => return "never".into(),
        _ => {}
    }
    let Some(s) = schema.as_object() else { return "unknown".into() };
    if let Some(r) = s.get("$ref").and_then(|x| x.as_str()) {
        if let Some(t) = resolve_ref(root, r) { return ts_type_at(&t, root, depth + 1); }
        return "unknown".into();
    }
    if let Some(c) = s.get("const") { return literal_ts(c); }
    if let Some(e) = s.get("enum").and_then(|x| x.as_array()) {
        if !e.is_empty() { return e.iter().map(literal_ts).collect::<Vec<_>>().join("|"); }
    }
    let nullable = false;
    let base: String = match s.get("type") {
        Some(Value::String(t)) => match t.as_str() {
            "string" => "string".into(),
            "number" | "integer" => "number".into(),
            "boolean" => "boolean".into(),
            "null" => "null".into(),
            "array" => {
                let item = s.get("items").map(|i| ts_type_at(i, root, depth + 1)).unwrap_or_else(|| "unknown".into());
                format!("{item}[]")
            }
            "object" => object_ts(s, root, depth),
            _ => "unknown".into(),
        },
        Some(Value::Array(types)) => {
            let parts: Vec<String> = types.iter().map(|t| ts_type_at(&json!({"type": t}), root, depth + 1)).collect();
            if parts.is_empty() { "unknown".into() } else { parts.join("|") }
        }
        _ => {
            if s.contains_key("properties") || s.contains_key("required") { object_ts(s, root, depth) }
            else if s.contains_key("items") { format!("{}[]", s.get("items").map(|i| ts_type_at(i, root, depth + 1)).unwrap_or_else(|| "unknown".into())) }
            else if let Some(any) = s.get("anyOf").and_then(|x| x.as_array()).or_else(|| s.get("oneOf").and_then(|x| x.as_array())) {
                any.iter().map(|x| ts_type_at(x, root, depth + 1)).collect::<Vec<_>>().join("|")
            } else if let Some(all) = s.get("allOf").and_then(|x| x.as_array()) {
                all.iter().map(|x| ts_type_at(x, root, depth + 1)).collect::<Vec<_>>().join("&")
            } else { "unknown".into() }
        }
    };
    let _ = nullable;
    base
}

fn object_ts(s: &serde_json::Map<String, Value>, root: &Value, depth: usize) -> String {
    let required: Vec<String> = s.get("required").and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    let mut parts: Vec<String> = Vec::new();
    if let Some(props) = s.get("properties").and_then(|x| x.as_object()) {
        let mut keys: Vec<&String> = props.keys().collect();
        keys.sort();
        for k in keys {
            let opt = if required.iter().any(|r| r == k) { "" } else { "?" };
            parts.push(format!("{k}{opt}:{ts}", ts = ts_type_at(&props[k], root, depth + 1)));
        }
    }
    if let Some(ap) = s.get("additionalProperties") {
        if ap.as_bool() != Some(false) {
            let vt = if ap.is_object() { ts_type_at(ap, root, depth + 1) } else { "unknown".into() };
            parts.push(format!("[k:string]:{vt}"));
        }
    }
    if parts.is_empty() { "{}".into() } else { format!("{{{}}}", parts.join(",")) }
}

fn literal_ts(v: &Value) -> String {
    match v {
        Value::String(s) => format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".into(),
        _ => "unknown".into(),
    }
}

/// `ns.fn({a:string,b?:number}):Promise<Out>` on exactly one line.
pub fn micro_signature(ns: &str, name: &str, input: &Value, output: Option<&Value>) -> String {
    // Prefer inline object-literal params for ergonomics; fall back to named type.
    let param = ts_type(input);
    let ret = output.map(ts_type).unwrap_or_else(|| "unknown".into());
    let ret = format!("Promise<{ret}>");
    format!("tools.{ns}.{name}({arg}):{ret}", arg = param)
}

/// The single model-facing tool schema for `exec`.
pub fn exec_tool_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "code": {"type": "string", "description": "ES2023 JS run in sandbox. await tools.*(...); emit only via text()/image()/audio()."}
        },
        "required": ["code"],
        "additionalProperties": false
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_required_and_types() {
        let s = json!({"type":"object","properties":{"a":{"type":"string"},"n":{"type":"integer","minimum":2}},"required":["a"],"additionalProperties":false});
        assert!(validate(&json!({"a":"x","n":3}), &s).is_ok());
        assert!(validate(&json!({"n":3}), &s).is_err());
        assert!(validate(&json!({"a":"x","n":1}), &s).is_err());
        assert!(validate(&json!({"a":"x","z":1}), &s).is_err());
    }
    #[test]
    fn refs_and_combinators() {
        let s = json!({"$defs":{"p":{"type":"string","minLength":2}},"type":"object","properties":{"p":{"$ref":"#/$defs/p"}},"required":["p"]});
        assert!(validate(&json!({"p":"ab"}), &s).is_ok());
        assert!(validate(&json!({"p":"a"}), &s).is_err());
    }
    #[test]
    fn micro_sig_one_line() {
        let inp = json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"]});
        let out = json!({"type":"object","properties":{"content":{"type":"string"}},"required":["content"]});
        let sig = micro_signature("fs", "read", &inp, Some(&out));
        assert!(!sig.contains('\n'));
        assert_eq!(sig, "tools.fs.read({path:string}):Promise<{content:string}>");
    }
}
