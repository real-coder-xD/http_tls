// Language: Rust 2021 | File: src/extract/jsonpath.rs | Target: Linear-time DFA Regex, Delimiter Slicing & JSONPath Engine
#[cfg(feature = "python")]
use pyo3::exceptions::PyValueError;
#[cfg(feature = "python")]
use pyo3::prelude::*;
#[cfg(feature = "python")]
use pyo3::types::{PyDict, PyList};
use regex::Regex;
use serde_json::Value;
use std::collections::HashMap;
#[cfg(feature = "python")]
use std::sync::Arc;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::RwLock;

use super::{
    find_top_level_op, split_top_level_keyword, strip_func_call, unquote_literal,
    unwrap_outer_parens, MAX_EXPR_DEPTH,
};

// ---------------------------------------------------------------------------
// Regex (Linear-Time DFA w/ Bounded Cache) & Delimiter Slicing
// ---------------------------------------------------------------------------
const REGEX_CACHE_LIMIT: usize = 128;

struct PidRegexCache {
    pid: u32,
    map: RwLock<HashMap<String, Regex>>,
}

fn regex_cache() -> &'static RwLock<HashMap<String, Regex>> {
    static CACHE: AtomicPtr<PidRegexCache> = AtomicPtr::new(std::ptr::null_mut());
    let cur_pid = std::process::id();
    loop {
        let ptr = CACHE.load(Ordering::Acquire);
        if !ptr.is_null() {
            let c = unsafe { &*ptr };
            if c.pid == cur_pid {
                return &c.map;
            }
        }
        let fresh = Box::into_raw(Box::new(PidRegexCache {
            pid: cur_pid,
            map: RwLock::new(HashMap::new()),
        }));
        match CACHE.compare_exchange(ptr, fresh, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return unsafe { &(*fresh).map },
            Err(_) => unsafe {
                drop(Box::from_raw(fresh));
            },
        }
    }
}

fn get_cached_regex(pattern: &str) -> Result<Regex, String> {
    let cache = regex_cache();
    {
        let guard = cache.read().unwrap_or_else(|e| e.into_inner());
        if let Some(re) = guard.get(pattern) {
            return Ok(re.clone());
        }
    }
    let compiled = Regex::new(pattern)
        .map_err(|e| format!("Invalid regex pattern '{pattern}': {e}"))?;
    let mut guard = cache.write().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = guard.get(pattern) {
        return Ok(existing.clone());
    }
    if guard.len() >= REGEX_CACHE_LIMIT {
        if let Some(evict_key) = guard.keys().next().cloned() {
            guard.remove(&evict_key);
        }
    }
    guard.insert(pattern.to_string(), compiled.clone());
    Ok(compiled)
}

pub(crate) fn extract_re_pure(text: &str, pattern: &str) -> Result<Vec<String>, String> {
    let re = get_cached_regex(pattern)?;
    let has_groups = re.captures_len() > 1;
    let mut out = Vec::new();
    if has_groups {
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                out.push(m.as_str().to_string());
            } else {
                let found = (2..caps.len()).find_map(|i| caps.get(i)).or_else(|| caps.get(0));
                if let Some(m) = found {
                    out.push(m.as_str().to_string());
                }
            }
        }
    } else {
        for m in re.find_iter(text) {
            out.push(m.as_str().to_string());
        }
    }
    Ok(out)
}

pub(crate) fn extract_re_first_pure(text: &str, pattern: &str) -> Result<Option<String>, String> {
    let re = get_cached_regex(pattern)?;
    if re.captures_len() > 1 {
        if let Some(caps) = re.captures(text) {
            if let Some(m) = caps.get(1) {
                return Ok(Some(m.as_str().to_string()));
            }
            let found = (2..caps.len()).find_map(|i| caps.get(i)).or_else(|| caps.get(0));
            return Ok(found.map(|m| m.as_str().to_string()));
        }
        Ok(None)
    } else {
        Ok(re.find(text).map(|m| m.as_str().to_string()))
    }
}

#[cfg(feature = "python")]
#[pyfunction]
pub fn extract_re(py: Python<'_>, text: &str, pattern: &str) -> PyResult<Vec<String>> {
    py.allow_threads(|| extract_re_pure(text, pattern))
        .map_err(PyValueError::new_err)
}

#[cfg(feature = "python")]
#[pyfunction]
pub fn extract_re_first(py: Python<'_>, text: &str, pattern: &str) -> PyResult<Option<String>> {
    py.allow_threads(|| extract_re_first_pure(text, pattern))
        .map_err(PyValueError::new_err)
}

#[cfg_attr(feature = "python", pyfunction)]
pub fn extract_between(text: &str, left: &str, right: &str) -> Option<String> {
    let start = if left.is_empty() {
        0
    } else {
        text.find(left)? + left.len()
    };
    let rest = &text[start..];
    if right.is_empty() {
        Some(rest.to_string())
    } else {
        let end = rest.find(right)?;
        Some(rest[..end].to_string())
    }
}

#[cfg_attr(feature = "python", pyfunction)]
pub fn extract_between_all(text: &str, left: &str, right: &str) -> Vec<String> {
    if left.is_empty() || right.is_empty() {
        return extract_between(text, left, right).into_iter().collect();
    }
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(l_idx) = rest.find(left) {
        let after_left = &rest[l_idx + left.len()..];
        let Some(r_idx) = after_left.find(right) else {
            break;
        };
        out.push(after_left[..r_idx].to_string());
        rest = &after_left[r_idx + right.len()..];
    }
    out
}

// ---------------------------------------------------------------------------
// JSONPath Engine
// ---------------------------------------------------------------------------
#[derive(Debug)]
pub(crate) enum JsonToken {
    Key(String),
    RecursiveKey(String),
    RecursiveSelect(Box<JsonToken>),
    Index(isize),
    Slice(Option<isize>, Option<isize>),
    Filter(String),
    Wildcard,
}

fn parse_json_bracket_token(inner: &str, path: &str) -> Result<JsonToken, String> {
    if inner == "*" {
        Ok(JsonToken::Wildcard)
    } else if let Some(filter_body) = inner.strip_prefix('?') {
        let trimmed_f = filter_body.trim();
        if trimmed_f.is_empty() {
            return Err(format!("Empty filter expression in json_path '{path}'"));
        }
        Ok(JsonToken::Filter(trimmed_f.to_string()))
    } else if let Some(unq) = unquote_literal(inner) {
        Ok(JsonToken::Key(unq))
    } else if let Some((a, b)) = inner.split_once(':') {
        let s_idx = if a.trim().is_empty() {
            None
        } else {
            Some(
                a.trim()
                    .parse::<isize>()
                    .map_err(|_| format!("Invalid slice start '{a}' in json_path '{path}'"))?,
            )
        };
        let e_idx = if b.trim().is_empty() {
            None
        } else {
            Some(
                b.trim()
                    .parse::<isize>()
                    .map_err(|_| format!("Invalid slice end '{b}' in json_path '{path}'"))?,
            )
        };
        Ok(JsonToken::Slice(s_idx, e_idx))
    } else if let Ok(idx) = inner.parse::<isize>() {
        Ok(JsonToken::Index(idx))
    } else {
        Ok(JsonToken::Key(inner.to_string()))
    }
}

pub(crate) fn parse_json_path(path: &str) -> Result<Vec<JsonToken>, String> {
    let mut s = path.trim();
    if let Some(rest) = s.strip_prefix('$') {
        s = rest;
    }
    let mut tokens = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'.' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'.' {
                i += 2;
                if i < bytes.len() && bytes[i] == b'[' {
                    i += 1;
                    let start = i;
                    let mut quote: Option<u8> = None;
                    let mut depth = 1i32;
                    while i < bytes.len() {
                        let b = bytes[i];
                        if let Some(q) = quote {
                            if b == b'\\' && i + 1 < bytes.len() {
                                i += 2;
                                continue;
                            }
                            if b == q {
                                quote = None;
                            }
                        } else if b == b'\'' || b == b'"' {
                            quote = Some(b);
                        } else if b == b'[' {
                            depth += 1;
                        } else if b == b']' {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        i += 1;
                    }
                    if i >= bytes.len() || bytes[i] != b']' {
                        return Err(format!("Unclosed '[' after '..' in json_path '{path}'"));
                    }
                    let raw = s[start..i].trim();
                    i += 1;
                    if raw.is_empty() {
                        return Err(format!("Empty bracket after '..' in json_path '{path}'"));
                    }
                    let sub_tok = parse_json_bracket_token(raw, path)?;
                    match sub_tok {
                        JsonToken::Key(k) => tokens.push(JsonToken::RecursiveKey(k)),
                        JsonToken::Wildcard => tokens.push(JsonToken::RecursiveKey("*".to_string())),
                        other => tokens.push(JsonToken::RecursiveSelect(Box::new(other))),
                    }
                } else {
                    let start = i;
                    while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                        i += 1;
                    }
                    let key = s[start..i].trim().to_string();
                    if key.is_empty() {
                        return Err(format!("Empty key after '..' in json_path '{path}'"));
                    }
                    tokens.push(JsonToken::RecursiveKey(key));
                }
                continue;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'[' {
            i += 1;
            let start = i;
            let mut quote: Option<u8> = None;
            let mut depth = 1i32;
            while i < bytes.len() {
                let b = bytes[i];
                if let Some(q) = quote {
                    if b == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if b == q {
                        quote = None;
                    }
                } else if b == b'\'' || b == b'"' {
                    quote = Some(b);
                } else if b == b'[' {
                    depth += 1;
                } else if b == b']' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                i += 1;
            }
            if i >= bytes.len() || bytes[i] != b']' {
                return Err(format!("Unclosed '[' in json_path '{path}'"));
            }
            let inner = s[start..i].trim();
            i += 1;
            tokens.push(parse_json_bracket_token(inner, path)?);
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                i += 1;
            }
            let seg = s[start..i].trim();
            if seg == "*" {
                tokens.push(JsonToken::Wildcard);
            } else if !seg.is_empty() {
                tokens.push(JsonToken::Key(seg.to_string()));
            }
        }
    }
    Ok(tokens)
}

fn split_top_level_symbol(s: &str, sym: &str) -> Vec<String> {
    let bytes = s.as_bytes();
    let sb = sym.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth_sq = 0i32;
    let mut depth_pr = 0i32;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' => quote = Some(b),
            b'[' => depth_sq += 1,
            b']' => depth_sq = (depth_sq - 1).max(0),
            b'(' => depth_pr += 1,
            b')' => depth_pr = (depth_pr - 1).max(0),
            _ if depth_sq == 0
                && depth_pr == 0
                && i + sb.len() <= bytes.len()
                && &bytes[i..i + sb.len()] == sb =>
            {
                parts.push(s[start..i].trim().to_string());
                i += sb.len();
                start = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    if !parts.is_empty() {
        parts.push(s[start..].trim().to_string());
    }
    parts
}

fn eval_json_filter_operand_d(item: &Value, raw: &str, depth: usize) -> Option<Value> {
    if depth > MAX_EXPR_DEPTH {
        return None;
    }
    let t = raw.trim();
    if t == "@" {
        return Some(item.clone());
    }
    if let Some(sub) = t.strip_prefix('@') {
        let toks = parse_json_path(sub).ok()?;
        return eval_json_tokens_d(item, &toks, depth + 1);
    }
    if let Some(lit) = unquote_literal(t) {
        return Some(Value::String(lit));
    }
    if t.eq_ignore_ascii_case("true") {
        return Some(Value::Bool(true));
    }
    if t.eq_ignore_ascii_case("false") {
        return Some(Value::Bool(false));
    }
    if t.eq_ignore_ascii_case("null") || t.eq_ignore_ascii_case("none") {
        return Some(Value::Null);
    }
    if let Ok(i) = t.parse::<i64>() {
        return Some(Value::Number(i.into()));
    }
    if let Ok(u) = t.parse::<u64>() {
        return Some(Value::Number(u.into()));
    }
    if let Ok(f) = t.parse::<f64>() {
        if let Some(n) = serde_json::Number::from_f64(f) {
            return Some(Value::Number(n));
        }
    }
    None
}

fn json_val_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

fn json_numbers_cmp(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    if let (Some(ia), Some(ib)) = (a.as_i64(), b.as_i64()) {
        return Some(ia.cmp(&ib));
    }
    if let (Some(ua), Some(ub)) = (a.as_u64(), b.as_u64()) {
        return Some(ua.cmp(&ub));
    }
    if let (Some(ia), Some(ub)) = (a.as_i64(), b.as_u64()) {
        return Some(if ia < 0 {
            std::cmp::Ordering::Less
        } else {
            (ia as u64).cmp(&ub)
        });
    }
    if let (Some(ua), Some(ib)) = (a.as_u64(), b.as_i64()) {
        return Some(if ib < 0 {
            std::cmp::Ordering::Greater
        } else {
            ua.cmp(&(ib as u64))
        });
    }
    a.as_f64().zip(b.as_f64()).and_then(|(x, y)| x.partial_cmp(&y))
}

fn json_numbers_equal(a: &Value, b: &Value) -> bool {
    if a.is_number() && b.is_number() {
        return json_numbers_cmp(a, b) == Some(std::cmp::Ordering::Equal);
    }
    a == b
}

fn eval_json_filter_expr_d(item: &Value, expr: &str, depth: usize) -> bool {
    if depth > MAX_EXPR_DEPTH {
        return false;
    }
    let e = unwrap_outer_parens(expr);
    if e.is_empty() {
        return true;
    }
    for sep in ["||", "or"] {
        let parts = if sep == "||" {
            split_top_level_symbol(e, sep)
        } else {
            split_top_level_keyword(e, sep)
        };
        if parts.len() > 1 {
            return parts.iter().any(|p| eval_json_filter_expr_d(item, p, depth + 1));
        }
    }
    for sep in ["&&", "and"] {
        let parts = if sep == "&&" {
            split_top_level_symbol(e, sep)
        } else {
            split_top_level_keyword(e, sep)
        };
        if parts.len() > 1 {
            return parts.iter().all(|p| eval_json_filter_expr_d(item, p, depth + 1));
        }
    }
    if let Some(rest) = e.strip_prefix('!') {
        if !rest.starts_with('=') {
            return !eval_json_filter_expr_d(item, rest, depth + 1);
        }
    }
    if let Some(inner) = strip_func_call(e, "not") {
        return !eval_json_filter_expr_d(item, inner, depth + 1);
    }

    for op in ["==", "!=", "<=", ">=", "=", "<", ">"] {
        if let Some(idx) = find_top_level_op(e, op) {
            let lhs = eval_json_filter_operand_d(item, &e[..idx], depth + 1);
            let rhs = eval_json_filter_operand_d(item, &e[idx + op.len()..], depth + 1);
            return match (lhs, rhs) {
                (Some(a), Some(b)) => match op {
                    "==" | "=" => json_numbers_equal(&a, &b),
                    "!=" => !json_numbers_equal(&a, &b),
                    "<" => json_numbers_cmp(&a, &b) == Some(std::cmp::Ordering::Less),
                    "<=" => matches!(
                        json_numbers_cmp(&a, &b),
                        Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
                    ),
                    ">" => json_numbers_cmp(&a, &b) == Some(std::cmp::Ordering::Greater),
                    ">=" => matches!(
                        json_numbers_cmp(&a, &b),
                        Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
                    ),
                    _ => false,
                },
                (None, Some(_)) | (Some(_), None) => op == "!=",
                (None, None) => matches!(op, "==" | "="),
            };
        }
    }

    eval_json_filter_operand_d(item, e, depth + 1)
        .map(|v| json_val_truthy(&v))
        .unwrap_or(false)
}

fn collect_recursive_key(
    val: &Value,
    key: &str,
    rest: &[JsonToken],
    out: &mut Vec<Value>,
    rec_depth: usize,
    expr_depth: usize,
) {
    if rec_depth > 128 || expr_depth > MAX_EXPR_DEPTH {
        return;
    }
    match val {
        Value::Object(map) => {
            if key == "*" {
                for child in map.values() {
                    if let Some(sub) = eval_json_tokens_d(child, rest, expr_depth + 1) {
                        out.push(sub);
                    }
                    collect_recursive_key(child, key, rest, out, rec_depth + 1, expr_depth);
                }
            } else {
                if let Some(target) = map.get(key) {
                    if let Some(sub) = eval_json_tokens_d(target, rest, expr_depth + 1) {
                        out.push(sub);
                    }
                }
                for child in map.values() {
                    collect_recursive_key(child, key, rest, out, rec_depth + 1, expr_depth);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                if key == "*" {
                    if let Some(sub) = eval_json_tokens_d(item, rest, expr_depth + 1) {
                        out.push(sub);
                    }
                }
                collect_recursive_key(item, key, rest, out, rec_depth + 1, expr_depth);
            }
        }
        _ => {}
    }
}

fn collect_recursive_select(
    val: &Value,
    sub_tok: &JsonToken,
    rest: &[JsonToken],
    out: &mut Vec<Value>,
    rec_depth: usize,
    expr_depth: usize,
) {
    if rec_depth > 128 || expr_depth > MAX_EXPR_DEPTH {
        return;
    }
    if let Value::Array(arr) = val {
        match sub_tok {
            JsonToken::Index(idx) => {
                let resolved = if *idx < 0 {
                    arr.len().checked_sub(idx.unsigned_abs())
                } else {
                    Some(*idx as usize)
                };
                if let Some(target) = resolved.and_then(|r| arr.get(r)) {
                    if let Some(sub) = eval_json_tokens_d(target, rest, expr_depth + 1) {
                        out.push(sub);
                    }
                }
            }
            JsonToken::Slice(start_opt, end_opt) => {
                let len = arr.len();
                let s = resolve_slice_bound(*start_opt, len, 0);
                let e = resolve_slice_bound(*end_opt, len, len);
                if s < e {
                    for item in &arr[s..e] {
                        if let Some(sub) = eval_json_tokens_d(item, rest, expr_depth + 1) {
                            out.push(sub);
                        }
                    }
                }
            }
            JsonToken::Filter(expr) => {
                for item in arr {
                    if eval_json_filter_expr_d(item, expr, expr_depth + 1) {
                        if let Some(sub) = eval_json_tokens_d(item, rest, expr_depth + 1) {
                            out.push(sub);
                        }
                    }
                }
            }
            _ => {}
        }
        for item in arr {
            collect_recursive_select(item, sub_tok, rest, out, rec_depth + 1, expr_depth);
        }
    } else if let Value::Object(map) = val {
        for child in map.values() {
            collect_recursive_select(child, sub_tok, rest, out, rec_depth + 1, expr_depth);
        }
    }
}

fn resolve_slice_bound(bound: Option<isize>, len: usize, default_val: usize) -> usize {
    match bound {
        None => default_val,
        Some(v) if v < 0 => len.saturating_sub(v.unsigned_abs()),
        Some(v) => (v as usize).min(len),
    }
}

pub(crate) fn eval_json_tokens(val: &Value, tokens: &[JsonToken]) -> Option<Value> {
    eval_json_tokens_d(val, tokens, 0)
}

fn eval_json_tokens_d(val: &Value, tokens: &[JsonToken], depth: usize) -> Option<Value> {
    if depth > MAX_EXPR_DEPTH {
        return None;
    }
    if tokens.is_empty() {
        return Some(val.clone());
    }
    let (first, rest) = (&tokens[0], &tokens[1..]);
    match first {
        JsonToken::Key(k) => match val {
            Value::Object(map) => eval_json_tokens_d(map.get(k)?, rest, depth + 1),
            Value::Array(arr) => {
                let idx = k.parse::<isize>().ok()?;
                let resolved = if idx < 0 {
                    arr.len().checked_sub(idx.unsigned_abs())?
                } else {
                    idx as usize
                };
                eval_json_tokens_d(arr.get(resolved)?, rest, depth + 1)
            }
            _ => None,
        },
        JsonToken::RecursiveKey(k) => {
            let mut collected = Vec::new();
            collect_recursive_key(val, k, rest, &mut collected, 0, depth + 1);
            Some(Value::Array(collected))
        }
        JsonToken::RecursiveSelect(sub_tok) => {
            let mut collected = Vec::new();
            collect_recursive_select(val, sub_tok, rest, &mut collected, 0, depth + 1);
            Some(Value::Array(collected))
        }
        JsonToken::Index(idx) => {
            let Value::Array(arr) = val else {
                return None;
            };
            let resolved = if *idx < 0 {
                arr.len().checked_sub(idx.unsigned_abs())?
            } else {
                *idx as usize
            };
            eval_json_tokens_d(arr.get(resolved)?, rest, depth + 1)
        }
        JsonToken::Slice(start_opt, end_opt) => {
            let Value::Array(arr) = val else {
                return None;
            };
            let len = arr.len();
            let s = resolve_slice_bound(*start_opt, len, 0);
            let e = resolve_slice_bound(*end_opt, len, len);
            if s >= e {
                return Some(Value::Array(Vec::new()));
            }
            if rest.is_empty() {
                return Some(Value::Array(arr[s..e].to_vec()));
            }
            let mut collected = Vec::with_capacity(e - s);
            for item in &arr[s..e] {
                if let Some(sub) = eval_json_tokens_d(item, rest, depth + 1) {
                    collected.push(sub);
                }
            }
            Some(Value::Array(collected))
        }
        JsonToken::Filter(expr) => {
            let Value::Array(arr) = val else {
                return None;
            };
            let mut collected = Vec::new();
            for item in arr {
                if eval_json_filter_expr_d(item, expr, depth + 1) {
                    if let Some(sub) = eval_json_tokens_d(item, rest, depth + 1) {
                        collected.push(sub);
                    }
                }
            }
            Some(Value::Array(collected))
        }
        JsonToken::Wildcard => match val {
            Value::Array(arr) => {
                let mut collected = Vec::with_capacity(arr.len());
                for item in arr {
                    if let Some(sub) = eval_json_tokens_d(item, rest, depth + 1) {
                        collected.push(sub);
                    }
                }
                Some(Value::Array(collected))
            }
            Value::Object(map) => {
                let mut collected = Vec::with_capacity(map.len());
                for item in map.values() {
                    if let Some(sub) = eval_json_tokens_d(item, rest, depth + 1) {
                        collected.push(sub);
                    }
                }
                Some(Value::Array(collected))
            }
            _ => None,
        },
    }
}

#[allow(dead_code)]
pub(crate) fn extract_json_path_val(text: &str, path: &str) -> Result<Option<Value>, String> {
    let tokens = parse_json_path(path)?;
    let root: Value =
        serde_json::from_str(text).map_err(|e| format!("Invalid JSON payload: {e}"))?;
    Ok(eval_json_tokens(&root, &tokens))
}

#[cfg(feature = "python")]
fn json_value_to_py(py: Python<'_>, val: &Value) -> PyResult<Py<PyAny>> {
    match val {
        Value::Null => Ok(py.None()),
        Value::Bool(b) => Ok(b.into_pyobject(py)?.to_owned().into_any().unbind()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.into_pyobject(py)?.into_any().unbind())
            } else if let Some(u) = n.as_u64() {
                Ok(u.into_pyobject(py)?.into_any().unbind())
            } else if let Some(f) = n.as_f64() {
                Ok(f.into_pyobject(py)?.into_any().unbind())
            } else {
                Ok(py.None())
            }
        }
        Value::String(s) => Ok(s.into_pyobject(py)?.into_any().unbind()),
        Value::Array(arr) => {
            let list = PyList::empty(py);
            for item in arr {
                list.append(json_value_to_py(py, item)?)?;
            }
            Ok(list.into_any().unbind())
        }
        Value::Object(map) => {
            let dict = PyDict::new(py);
            for (k, v) in map {
                dict.set_item(k, json_value_to_py(py, v)?)?;
            }
            Ok(dict.into_any().unbind())
        }
    }
}

#[cfg(feature = "python")]
#[pyclass(name = "JsonDocument")]
pub struct NativeJsonDoc {
    root: Arc<Value>,
}

#[cfg(feature = "python")]
#[pyfunction]
pub fn parse_json(py: Python<'_>, text: &str) -> PyResult<NativeJsonDoc> {
    let root: Value = py
        .allow_threads(|| serde_json::from_str(text))
        .map_err(|e| PyValueError::new_err(format!("Invalid JSON payload: {e}")))?;
    Ok(NativeJsonDoc {
        root: Arc::new(root),
    })
}

#[cfg(feature = "python")]
#[pymethods]
impl NativeJsonDoc {
    #[new]
    pub fn new(py: Python<'_>, text: &str) -> PyResult<Self> {
        parse_json(py, text)
    }

    pub fn query(&self, py: Python<'_>, path: &str) -> PyResult<(bool, Py<PyAny>)> {
        let root = Arc::clone(&self.root);
        let result = py
            .allow_threads(|| {
                let tokens = parse_json_path(path)?;
                Ok::<_, String>(eval_json_tokens(&root, &tokens))
            })
            .map_err(PyValueError::new_err)?;
        match result {
            Some(v) => Ok((true, json_value_to_py(py, &v)?)),
            None => Ok((false, py.None())),
        }
    }

    #[pyo3(signature = (path, default = None))]
    pub fn get(
        &self,
        py: Python<'_>,
        path: &str,
        default: Option<Py<PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let (found, val) = self.query(py, path)?;
        if found {
            Ok(val)
        } else {
            Ok(default.unwrap_or_else(|| py.None()))
        }
    }

    pub fn __repr__(&self) -> String {
        "<JsonDocument>".to_string()
    }
}

#[cfg(feature = "python")]
#[pyfunction]
pub fn extract_json_path(py: Python<'_>, text: &str, path: &str) -> PyResult<(bool, Py<PyAny>)> {
    let result = py
        .allow_threads(|| -> Result<Option<Value>, String> {
            let tokens = parse_json_path(path)?;
            let root: Value = serde_json::from_str(text)
                .map_err(|e| format!("Invalid JSON payload: {e}"))?;
            Ok(eval_json_tokens(&root, &tokens))
        })
        .map_err(PyValueError::new_err)?;
    match result {
        Some(v) => Ok((true, json_value_to_py(py, &v)?)),
        None => Ok((false, py.None())),
    }
}
