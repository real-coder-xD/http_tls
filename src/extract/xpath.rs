// Language: Rust 2021 | File: src/extract/xpath.rs | Target: Native Rust XPath 1.0 Evaluator over dom_query HTML5 DOM
use dom_query::{Document, NodeId, NodeRef};
#[cfg(feature = "python")]
use pyo3::exceptions::PyValueError;
#[cfg(feature = "python")]
use pyo3::prelude::*;
use serde_json::Value;
use std::collections::HashSet;
#[cfg(feature = "python")]
use std::sync::Arc;

use super::{
    find_top_level_op, node_to_json, split_top_level, split_top_level_keyword, strip_func_call,
    unquote_literal, unwrap_outer_parens, MAX_EXPR_DEPTH,
};
#[cfg(feature = "python")]
use super::{NativeElement, SharedDoc};

#[derive(Clone, Debug)]
enum XPathAxis {
    Child,
    Descendant,
    /// W3C XPath 1.0 §2.5 abbreviated `//step[pred]` = `/descendant-or-self::node()/child::step[pred]`,
    /// applying predicates per parent rather than across all descendants globally.
    DescendantChild,
    DescendantOrSelf,
    SelfAxis,
    Parent,
    Ancestor,
    AncestorOrSelf,
    FollowingSibling,
    PrecedingSibling,
    Following,
    Preceding,
    Attribute,
}

#[derive(Clone, Debug)]
enum XPathNodeTest {
    AnyElement,
    Tag(String),
    AnyNode,
    Text,
    Attr(String),
    AnyAttr,
}

#[derive(Clone, Debug)]
struct XPathStep {
    axis: XPathAxis,
    test: XPathNodeTest,
    predicates: Vec<String>,
}

pub(crate) enum XPathValue {
    Node(NodeId),
    Str(String),
    Num(f64),
    Bool(bool),
}

fn xpath_translate(s: &str, from: &str, to: &str) -> String {
    let from_chars: Vec<char> = from.chars().collect();
    let to_chars: Vec<char> = to.chars().collect();
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if let Some(pos) = from_chars.iter().position(|&fc| fc == ch) {
            if let Some(&rep) = to_chars.get(pos) {
                out.push(rep);
            }
            // If `pos >= to_chars.len()`, XPath 1.0 §4.2 removes the character.
        } else {
            out.push(ch);
        }
    }
    out
}

/// XPath 1.0 §4.4 `round(x)`: rounds towards +infinity on ties (half-up).
fn xpath_round(x: f64) -> f64 {
    if !x.is_finite() || x == 0.0 {
        return x;
    }
    (x + 0.5).floor()
}

/// XPath 1.0 §4.2 `substring(s, start[, len])` with 1-based char indices and IEEE 754 rounding.
fn xpath_substring(s: &str, start_raw: f64, len_raw: Option<f64>) -> String {
    if start_raw.is_nan() {
        return String::new();
    }
    let start_r = xpath_round(start_raw);
    let end_r = match len_raw {
        None => f64::INFINITY,
        Some(l) if l.is_nan() => return String::new(),
        Some(l) => start_r + xpath_round(l),
    };
    if start_r.is_infinite() && start_r.is_sign_positive() {
        return String::new();
    }
    if end_r.is_nan() || end_r <= start_r {
        return String::new();
    }
    let mut out = String::new();
    for (idx, ch) in s.chars().enumerate() {
        let pos1 = (idx + 1) as f64;
        if pos1 >= start_r && pos1 < end_r {
            out.push(ch);
        }
    }
    out
}

fn parse_xpath_steps(expr: &str) -> Result<(bool, Vec<XPathStep>), String> {
    let mut s = expr.trim();
    if s.is_empty() {
        return Err("Empty XPath expression".to_string());
    }
    let is_abs = s.starts_with('/');
    let mut steps = Vec::new();
    let mut next_descendant = false;

    if let Some(rest) = s.strip_prefix("//") {
        next_descendant = true;
        s = rest;
    } else if let Some(rest) = s.strip_prefix('/') {
        s = rest;
    }

    let mut i = 0usize;
    let bytes = s.as_bytes();
    while i < bytes.len() {
        let step_start = i;
        let mut depth_sq = 0i32;
        let mut depth_pr = 0i32;
        let mut quote: Option<u8> = None;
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
                b'/' if depth_sq == 0 && depth_pr == 0 => break,
                _ => {}
            }
            i += 1;
        }
        let raw_step = s[step_start..i].trim();
        let cur_desc = next_descendant;
        next_descendant = false;
        if i < bytes.len() && bytes[i] == b'/' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                next_descendant = true;
                i += 2;
            } else {
                i += 1;
            }
        }
        if raw_step.is_empty() {
            continue;
        }
        let needs_desc_prefix = cur_desc
            && (raw_step.starts_with('@')
                || raw_step
                    .split('[')
                    .next()
                    .map(|h| h.contains("::"))
                    .unwrap_or(false));
        if needs_desc_prefix {
            steps.push(XPathStep {
                axis: XPathAxis::DescendantOrSelf,
                test: XPathNodeTest::AnyNode,
                predicates: Vec::new(),
            });
            steps.push(parse_single_step(raw_step, false)?);
        } else {
            steps.push(parse_single_step(raw_step, cur_desc)?);
        }
    }

    Ok((is_abs, steps))
}

fn parse_single_step(raw: &str, descendant: bool) -> Result<XPathStep, String> {
    let mut predicates = Vec::new();
    let bytes = raw.as_bytes();
    let mut idx = 0usize;
    let mut quote: Option<u8> = None;
    let mut depth_pr = 0i32;
    while idx < bytes.len() {
        let b = bytes[idx];
        if let Some(q) = quote {
            if b == b'\\' && idx + 1 < bytes.len() {
                idx += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            idx += 1;
            continue;
        }
        match b {
            b'\'' | b'"' => quote = Some(b),
            b'(' => depth_pr += 1,
            b')' => depth_pr = (depth_pr - 1).max(0),
            b'[' if depth_pr == 0 => break,
            _ => {}
        }
        idx += 1;
    }
    let head_end = idx;
    let head = raw[..head_end].trim();

    while idx < bytes.len() {
        if bytes[idx] != b'[' {
            idx += 1;
            continue;
        }
        let p_start = idx + 1;
        let mut depth = 1i32;
        let mut q: Option<u8> = None;
        idx += 1;
        while idx < bytes.len() && depth > 0 {
            let b = bytes[idx];
            if let Some(qc) = q {
                if b == b'\\' && idx + 1 < bytes.len() {
                    idx += 2;
                    continue;
                }
                if b == qc {
                    q = None;
                }
            } else {
                match b {
                    b'\'' | b'"' => q = Some(b),
                    b'[' => depth += 1,
                    b']' => depth -= 1,
                    _ => {}
                }
            }
            idx += 1;
        }
        if depth != 0 {
            return Err(format!("Unclosed '[' predicate in XPath step '{raw}'"));
        }
        predicates.push(raw[p_start..idx - 1].trim().to_string());
    }

    if head == "." {
        return Ok(XPathStep {
            axis: if descendant {
                XPathAxis::DescendantOrSelf
            } else {
                XPathAxis::SelfAxis
            },
            test: XPathNodeTest::AnyNode,
            predicates,
        });
    }
    if head == ".." {
        return Ok(XPathStep {
            axis: XPathAxis::Parent,
            test: XPathNodeTest::AnyNode,
            predicates,
        });
    }

    let (axis, test_str) = if let Some((ax, rest)) = head.split_once("::") {
        let parsed_axis = match ax.trim().to_ascii_lowercase().as_str() {
            "child" => XPathAxis::Child,
            "descendant" => XPathAxis::Descendant,
            "descendant-or-self" => XPathAxis::DescendantOrSelf,
            "self" => XPathAxis::SelfAxis,
            "parent" => XPathAxis::Parent,
            "ancestor" => XPathAxis::Ancestor,
            "ancestor-or-self" => XPathAxis::AncestorOrSelf,
            "following-sibling" => XPathAxis::FollowingSibling,
            "preceding-sibling" => XPathAxis::PrecedingSibling,
            "following" => XPathAxis::Following,
            "preceding" => XPathAxis::Preceding,
            "attribute" => XPathAxis::Attribute,
            other => return Err(format!("Unsupported XPath axis '{other}::'")),
        };
        (parsed_axis, rest.trim())
    } else if let Some(attr) = head.strip_prefix('@') {
        (XPathAxis::Attribute, attr.trim())
    } else if descendant {
        if predicates.is_empty() {
            (XPathAxis::Descendant, head)
        } else {
            (XPathAxis::DescendantChild, head)
        }
    } else {
        (XPathAxis::Child, head)
    };

    let test = if matches!(axis, XPathAxis::Attribute) {
        if test_str == "*" {
            XPathNodeTest::AnyAttr
        } else {
            XPathNodeTest::Attr(test_str.to_string())
        }
    } else {
        match test_str {
            "*" => XPathNodeTest::AnyElement,
            "node()" => XPathNodeTest::AnyNode,
            "text()" => XPathNodeTest::Text,
            tag if !tag.is_empty() => XPathNodeTest::Tag(tag.to_ascii_lowercase()),
            _ => return Err(format!("Invalid XPath node test in '{raw}'")),
        }
    };

    Ok(XPathStep {
        axis,
        test,
        predicates,
    })
}

fn direct_text_children(node: &NodeRef<'_>) -> Vec<String> {
    node.children()
        .into_iter()
        .filter(|c| c.is_text())
        .map(|c| c.text().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn parse_xpath_finite_f64(s: &str) -> Option<f64> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    let v = t.parse::<f64>().ok()?;
    if v.is_finite() {
        Some(v)
    } else {
        None
    }
}

fn format_xpath_num(n: f64) -> String {
    if n.is_nan() {
        return "NaN".to_string();
    }
    if n.is_infinite() {
        return if n.is_sign_negative() {
            "-Infinity".to_string()
        } else {
            "Infinity".to_string()
        };
    }
    if n == 0.0 {
        return "0".to_string();
    }
    if n.fract() == 0.0 && n.abs() < (1i64 << 53) as f64 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}

fn xpath_value_to_string(tree: &dom_query::Tree, v: &XPathValue) -> String {
    match v {
        XPathValue::Str(s) => s.clone(),
        XPathValue::Node(id) => tree
            .get(id)
            .map(|nr| nr.text().to_string())
            .unwrap_or_default(),
        XPathValue::Num(n) => format_xpath_num(*n),
        XPathValue::Bool(b) => if *b { "true" } else { "false" }.to_string(),
    }
}

fn eval_xpath_values_d(node: &NodeRef<'_>, expr: &str, depth: usize) -> Vec<String> {
    if depth > MAX_EXPR_DEPTH {
        return Vec::new();
    }
    let e = expr.trim();
    if let Some(lit) = unquote_literal(e) {
        return vec![lit];
    }
    if e == "." || e == "string(.)" {
        return vec![node.text().to_string()];
    }
    if e == "text()" {
        return direct_text_children(node);
    }
    if e == "name()" || e == "local-name()" {
        return vec![node
            .node_name()
            .map(|n| n.to_string().to_ascii_lowercase())
            .unwrap_or_default()];
    }
    if let Some(inner) = strip_func_call(e, "name").or_else(|| strip_func_call(e, "local-name")) {
        if inner.is_empty() {
            return vec![node
                .node_name()
                .map(|n| n.to_string().to_ascii_lowercase())
                .unwrap_or_default()];
        }
        if let Ok(vals) = eval_xpath_branch_d(node.tree, node.id, inner, depth + 1) {
            if let Some(XPathValue::Node(id)) = vals.first() {
                if let Some(nr) = node.tree.get(id) {
                    return vec![nr
                        .node_name()
                        .map(|n| n.to_string().to_ascii_lowercase())
                        .unwrap_or_default()];
                }
            }
        }
        return vec![String::new()];
    }
    if let Some(attr) = e.strip_prefix('@') {
        let a = attr.trim();
        if a == "*" {
            return node.attrs().into_iter().map(|at| at.value.to_string()).collect();
        }
        return node.attr(a).map(|v| vec![v.to_string()]).unwrap_or_default();
    }
    if let Some(inner) = strip_func_call(e, "normalize-space") {
        let val = if inner.is_empty() {
            node.text().to_string()
        } else {
            eval_xpath_string_expr_d(node, inner, depth + 1)
        };
        return vec![normalize_ws(&val)];
    }
    if let Some(inner) = strip_func_call(e, "string") {
        return vec![eval_xpath_string_expr_d(
            node,
            if inner.is_empty() { "." } else { inner },
            depth + 1,
        )];
    }
    if let Some(inner) = strip_func_call(e, "concat") {
        let args = split_top_level(inner, ',');
        if args.len() >= 2 {
            let mut out = String::new();
            for a in &args {
                out.push_str(&eval_xpath_string_expr_d(node, a, depth + 1));
            }
            return vec![out];
        }
    }
    if let Some(inner) = strip_func_call(e, "translate") {
        let args = split_top_level(inner, ',');
        if args.len() == 3 {
            let src = eval_xpath_string_expr_d(node, &args[0], depth + 1);
            let from = eval_xpath_string_expr_d(node, &args[1], depth + 1);
            let to = eval_xpath_string_expr_d(node, &args[2], depth + 1);
            return vec![xpath_translate(&src, &from, &to)];
        }
    }
    if let Some(inner) = strip_func_call(e, "substring") {
        let args = split_top_level(inner, ',');
        if args.len() == 2 || args.len() == 3 {
            let src = eval_xpath_string_expr_d(node, &args[0], depth + 1);
            let start = eval_xpath_number_expr_d(node, &args[1], 1, 1, depth + 1)
                .or_else(|| parse_xpath_finite_f64(&eval_xpath_string_expr_d(node, &args[1], depth + 1)))
                .unwrap_or(f64::NAN);
            let len_opt = if args.len() == 3 {
                Some(
                    eval_xpath_number_expr_d(node, &args[2], 1, 1, depth + 1)
                        .or_else(|| {
                            parse_xpath_finite_f64(&eval_xpath_string_expr_d(
                                node,
                                &args[2],
                                depth + 1,
                            ))
                        })
                        .unwrap_or(f64::NAN),
                )
            } else {
                None
            };
            return vec![xpath_substring(&src, start, len_opt)];
        }
    }
    if let Some(inner) = strip_func_call(e, "substring-before") {
        let args = split_top_level(inner, ',');
        if args.len() == 2 {
            let hay = eval_xpath_string_expr_d(node, &args[0], depth + 1);
            let sep = eval_xpath_string_expr_d(node, &args[1], depth + 1);
            if sep.is_empty() {
                return vec![String::new()];
            }
            return vec![hay
                .find(&sep)
                .map(|idx| hay[..idx].to_string())
                .unwrap_or_default()];
        }
    }
    if let Some(inner) = strip_func_call(e, "substring-after") {
        let args = split_top_level(inner, ',');
        if args.len() == 2 {
            let hay = eval_xpath_string_expr_d(node, &args[0], depth + 1);
            let sep = eval_xpath_string_expr_d(node, &args[1], depth + 1);
            if sep.is_empty() {
                return vec![hay];
            }
            return vec![hay
                .find(&sep)
                .map(|idx| hay[idx + sep.len()..].to_string())
                .unwrap_or_default()];
        }
    }
    if let Some(n) = eval_xpath_number_expr_d(node, e, 1, 1, depth + 1) {
        return vec![format_xpath_num(n)];
    }
    if let Ok(vals) = eval_xpath_branch_d(node.tree, node.id, e, depth + 1) {
        let mut out = Vec::with_capacity(vals.len());
        for v in vals {
            out.push(xpath_value_to_string(node.tree, &v));
        }
        return out;
    }
    Vec::new()
}

fn eval_xpath_opt_string_d(node: &NodeRef<'_>, expr: &str, depth: usize) -> Option<String> {
    eval_xpath_values_d(node, expr, depth).into_iter().next()
}

fn eval_xpath_string_expr_d(node: &NodeRef<'_>, expr: &str, depth: usize) -> String {
    eval_xpath_opt_string_d(node, expr, depth).unwrap_or_default()
}

/// Find the rightmost top-level binary `+` or `-` operator (outside quotes/parens/brackets),
/// ensuring `-` inside hyphenated NCNames (like `string-length` or `data-item`) is NOT split.
fn find_rightmost_add_sub(expr: &str) -> Option<(usize, u8)> {
    let bytes = expr.as_bytes();
    let mut quote: Option<u8> = None;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut found: Option<(usize, u8)> = None;
    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            continue;
        }
        match b {
            b'\'' | b'"' => quote = Some(b),
            b'(' => paren += 1,
            b')' => paren = (paren - 1).max(0),
            b'[' => bracket += 1,
            b']' => bracket = (bracket - 1).max(0),
            b'+' if paren == 0 && bracket == 0 && i > 0 => {
                found = Some((i, b'+'));
            }
            b'-' if paren == 0 && bracket == 0 && i > 0 => {
                let prev = bytes[i - 1];
                let is_sep = prev.is_ascii_whitespace()
                    || prev == b')'
                    || prev == b']'
                    || prev.is_ascii_digit();
                if is_sep {
                    found = Some((i, b'-'));
                }
            }
            _ => {}
        }
    }
    found
}

#[derive(Clone, Copy)]
enum MulOp {
    Mul,
    Div,
    Mod,
}

/// Find the rightmost top-level multiplicative operator (`*`, `div`, `mod`).
/// Distinguishes `*` wildcard node test (e.g. `//*` or `child::*`) from binary multiplication.
fn find_rightmost_mul_div_mod(expr: &str) -> Option<(usize, usize, MulOp)> {
    let bytes = expr.as_bytes();
    let mut quote: Option<u8> = None;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut found: Option<(usize, usize, MulOp)> = None;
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
            b'(' => paren += 1,
            b')' => paren = (paren - 1).max(0),
            b'[' => bracket += 1,
            b']' => bracket = (bracket - 1).max(0),
            b'*' if paren == 0 && bracket == 0 && i > 0 && i + 1 < bytes.len() => {
                // Only treat `*` as multiplication when preceded by value token (not `/`, `::`, `@`, `[`, `(`)
                let prev_non_ws = bytes[..i]
                    .iter()
                    .rev()
                    .copied()
                    .find(|c| !c.is_ascii_whitespace());
                let is_val_lhs = prev_non_ws.is_some_and(|p| {
                    p.is_ascii_alphanumeric() || p == b')' || p == b']' || p == b'.'
                });
                if is_val_lhs {
                    found = Some((i, 1, MulOp::Mul));
                }
            }
            _ if paren == 0 && bracket == 0 => {
                for (kw, op) in [("div", MulOp::Div), ("mod", MulOp::Mod)] {
                    let kb = kw.as_bytes();
                    if i > 0
                        && i + kb.len() < bytes.len()
                        && bytes[i..i + kb.len()].eq_ignore_ascii_case(kb)
                    {
                        let left_ok = bytes[i - 1].is_ascii_whitespace()
                            || bytes[i - 1] == b')'
                            || bytes[i - 1] == b']';
                        let right_idx = i + kb.len();
                        let right_ok = bytes[right_idx].is_ascii_whitespace()
                            || bytes[right_idx] == b'(';
                        if left_ok && right_ok {
                            found = Some((i, kb.len(), op));
                            i = right_idx;
                            continue;
                        }
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    found
}

fn eval_xpath_number_expr_d(
    node: &NodeRef<'_>,
    expr: &str,
    pos: usize,
    last: usize,
    depth: usize,
) -> Option<f64> {
    if depth > MAX_EXPR_DEPTH {
        return None;
    }
    let e = unwrap_outer_parens(expr);
    if e.is_empty() {
        return None;
    }
    if e == "position()" {
        return Some(pos as f64);
    }
    if e == "last()" {
        return Some(last as f64);
    }
    if let Some(n) = parse_xpath_finite_f64(e) {
        return Some(n);
    }
    // Lower precedence: binary `+` / `-`
    if let Some((idx, op)) = find_rightmost_add_sub(e) {
        let lhs = e[..idx].trim();
        let rhs = e[idx + 1..].trim();
        if !lhs.is_empty() && !rhs.is_empty() {
            let a = eval_xpath_number_expr_d(node, lhs, pos, last, depth + 1)
                .or_else(|| eval_xpath_opt_string_d(node, lhs, depth + 1).and_then(|s| parse_xpath_finite_f64(&s)));
            let b = eval_xpath_number_expr_d(node, rhs, pos, last, depth + 1)
                .or_else(|| eval_xpath_opt_string_d(node, rhs, depth + 1).and_then(|s| parse_xpath_finite_f64(&s)));
            if let (Some(a), Some(b)) = (a, b) {
                return Some(if op == b'+' { a + b } else { a - b });
            }
        }
    }
    // Higher precedence: binary `*`, `div`, `mod`
    if let Some((idx, op_len, op)) = find_rightmost_mul_div_mod(e) {
        let lhs = e[..idx].trim();
        let rhs = e[idx + op_len..].trim();
        if !lhs.is_empty() && !rhs.is_empty() {
            let a = eval_xpath_number_expr_d(node, lhs, pos, last, depth + 1)
                .or_else(|| eval_xpath_opt_string_d(node, lhs, depth + 1).and_then(|s| parse_xpath_finite_f64(&s)));
            let b = eval_xpath_number_expr_d(node, rhs, pos, last, depth + 1)
                .or_else(|| eval_xpath_opt_string_d(node, rhs, depth + 1).and_then(|s| parse_xpath_finite_f64(&s)));
            if let (Some(a), Some(b)) = (a, b) {
                return Some(match op {
                    MulOp::Mul => a * b,
                    MulOp::Div => a / b,
                    MulOp::Mod => a % b,
                });
            }
        }
    }
    if let Some(inner) = strip_func_call(e, "string-length") {
        let s = eval_xpath_string_expr_d(node, if inner.is_empty() { "." } else { inner }, depth + 1);
        return Some(s.chars().count() as f64);
    }
    if let Some(inner) = strip_func_call(e, "count") {
        let mut total = 0usize;
        let mut seen = HashSet::new();
        for b in split_top_level(inner, '|') {
            if b.is_empty() {
                continue;
            }
            if let Ok(vals) = eval_xpath_branch_d(node.tree, node.id, &b, depth + 1) {
                for v in vals {
                    match v {
                        XPathValue::Node(id) => {
                            if seen.insert(id) {
                                total += 1;
                            }
                        }
                        _ => total += 1,
                    }
                }
            }
        }
        return Some(total as f64);
    }
    if let Some(inner) = strip_func_call(e, "sum") {
        let mut total = 0.0f64;
        for b in split_top_level(inner, '|') {
            if b.is_empty() {
                continue;
            }
            if let Ok(vals) = eval_xpath_branch_d(node.tree, node.id, &b, depth + 1) {
                for v in vals {
                    let s = xpath_value_to_string(node.tree, &v);
                    match parse_xpath_finite_f64(&s) {
                        Some(n) => total += n,
                        None => return Some(f64::NAN),
                    }
                }
            }
        }
        return Some(total);
    }
    if let Some(inner) = strip_func_call(e, "number") {
        let arg = if inner.is_empty() { "." } else { inner };
        let val = eval_xpath_number_expr_d(node, arg, pos, last, depth + 1)
            .or_else(|| parse_xpath_finite_f64(&eval_xpath_string_expr_d(node, arg, depth + 1)))
            .unwrap_or(f64::NAN);
        return Some(val);
    }
    if let Some(inner) = strip_func_call(e, "floor") {
        let val = eval_xpath_number_expr_d(node, inner, pos, last, depth + 1)
            .or_else(|| parse_xpath_finite_f64(&eval_xpath_string_expr_d(node, inner, depth + 1)))
            .unwrap_or(f64::NAN);
        return Some(val.floor());
    }
    if let Some(inner) = strip_func_call(e, "ceiling") {
        let val = eval_xpath_number_expr_d(node, inner, pos, last, depth + 1)
            .or_else(|| parse_xpath_finite_f64(&eval_xpath_string_expr_d(node, inner, depth + 1)))
            .unwrap_or(f64::NAN);
        return Some(val.ceil());
    }
    if let Some(inner) = strip_func_call(e, "round") {
        let val = eval_xpath_number_expr_d(node, inner, pos, last, depth + 1)
            .or_else(|| parse_xpath_finite_f64(&eval_xpath_string_expr_d(node, inner, depth + 1)))
            .unwrap_or(f64::NAN);
        return Some(xpath_round(val));
    }
    None
}

fn eval_xpath_predicate_d(
    node: &NodeRef<'_>,
    pred: &str,
    pos: usize,
    last: usize,
    depth: usize,
) -> bool {
    if depth > MAX_EXPR_DEPTH {
        return false;
    }
    let e = unwrap_outer_parens(pred);
    if e.is_empty() {
        return true;
    }
    if e == "true()" {
        return true;
    }
    if e == "false()" {
        return false;
    }

    // 1. Boolean OR (lowest precedence)
    let or_parts = split_top_level_keyword(e, "or");
    if or_parts.len() > 1 {
        return or_parts
            .iter()
            .any(|p| eval_xpath_predicate_d(node, p, pos, last, depth + 1));
    }

    // 2. Boolean AND
    let and_parts = split_top_level_keyword(e, "and");
    if and_parts.len() > 1 {
        return and_parts
            .iter()
            .all(|p| eval_xpath_predicate_d(node, p, pos, last, depth + 1));
    }

    // 3. Negation `not(...)` and `boolean(...)`
    if let Some(inner) = strip_func_call(e, "not") {
        return !eval_xpath_predicate_d(node, inner, pos, last, depth + 1);
    }
    if let Some(inner) = strip_func_call(e, "boolean") {
        if let Some(n) = eval_xpath_number_expr_d(node, inner, pos, last, depth + 1) {
            return !n.is_nan() && n != 0.0;
        }
        return eval_xpath_predicate_d(node, inner, pos, last, depth + 1);
    }

    // 4. Pure positional numeric expression: `[1]`, `[last()]`, `[last()-1]`
    if let Some(num) = eval_xpath_number_expr_d(node, e, pos, last, depth + 1) {
        return (pos as f64 - num).abs() < 1e-9;
    }

    // 5. Comparisons: !=, <=, >=, =, <, > (XPath 1.0 §3.4 existential comparison over full node-sets)
    for op in ["!=", "<=", ">=", "=", "<", ">"] {
        if let Some(idx) = find_top_level_op(e, op) {
            let lhs = e[..idx].trim();
            let rhs = e[idx + op.len()..].trim();
            let num_l = eval_xpath_number_expr_d(node, lhs, pos, last, depth + 1);
            let num_r = eval_xpath_number_expr_d(node, rhs, pos, last, depth + 1);
            if matches!(op, "<=" | ">=" | "<" | ">") || num_l.is_some() || num_r.is_some() {
                let l_nums: Vec<Option<f64>> = if let Some(n) = num_l {
                    vec![if n.is_finite() { Some(n) } else { None }]
                } else {
                    let vals = eval_xpath_values_d(node, lhs, depth + 1);
                    if vals.is_empty() {
                        return false;
                    }
                    vals.into_iter().map(|s| parse_xpath_finite_f64(&s)).collect()
                };
                let r_nums: Vec<Option<f64>> = if let Some(n) = num_r {
                    vec![if n.is_finite() { Some(n) } else { None }]
                } else {
                    let vals = eval_xpath_values_d(node, rhs, depth + 1);
                    if vals.is_empty() {
                        return false;
                    }
                    vals.into_iter().map(|s| parse_xpath_finite_f64(&s)).collect()
                };
                for &a in &l_nums {
                    for &b in &r_nums {
                        let matched = match (a, b) {
                            (Some(x), Some(y)) => match op {
                                "=" => (x - y).abs() < 1e-9,
                                "!=" => (x - y).abs() >= 1e-9,
                                "<" => x < y,
                                "<=" => x <= y,
                                ">" => x > y,
                                ">=" => x >= y,
                                _ => false,
                            },
                            _ => op == "!=",
                        };
                        if matched {
                            return true;
                        }
                    }
                }
                return false;
            }
            let l_vals = eval_xpath_values_d(node, lhs, depth + 1);
            let r_vals = eval_xpath_values_d(node, rhs, depth + 1);
            if l_vals.is_empty() || r_vals.is_empty() {
                return false;
            }
            for a in &l_vals {
                for b in &r_vals {
                    let matched = match op {
                        "=" => a == b,
                        "!=" => a != b,
                        _ => false,
                    };
                    if matched {
                        return true;
                    }
                }
            }
            return false;
        }
    }

    // 6. String/boolean functions: contains, starts-with, ends-with, and standalone string-truthiness functions
    if let Some(inner) = strip_func_call(e, "contains") {
        let args = split_top_level(inner, ',');
        if args.len() == 2 {
            let hay = eval_xpath_string_expr_d(node, &args[0], depth + 1);
            let needle = eval_xpath_string_expr_d(node, &args[1], depth + 1);
            return hay.contains(&needle);
        }
    }
    if let Some(inner) = strip_func_call(e, "starts-with") {
        let args = split_top_level(inner, ',');
        if args.len() == 2 {
            let hay = eval_xpath_string_expr_d(node, &args[0], depth + 1);
            let needle = eval_xpath_string_expr_d(node, &args[1], depth + 1);
            return hay.starts_with(&needle);
        }
    }
    if let Some(inner) = strip_func_call(e, "ends-with") {
        let args = split_top_level(inner, ',');
        if args.len() == 2 {
            let hay = eval_xpath_string_expr_d(node, &args[0], depth + 1);
            let needle = eval_xpath_string_expr_d(node, &args[1], depth + 1);
            return hay.ends_with(&needle);
        }
    }
    if strip_func_call(e, "normalize-space").is_some()
        || strip_func_call(e, "string").is_some()
        || strip_func_call(e, "concat").is_some()
        || strip_func_call(e, "translate").is_some()
        || strip_func_call(e, "substring").is_some()
        || strip_func_call(e, "substring-before").is_some()
        || strip_func_call(e, "substring-after").is_some()
        || strip_func_call(e, "name").is_some()
        || strip_func_call(e, "local-name").is_some()
    {
        return eval_xpath_opt_string_d(node, e, depth + 1)
            .map(|s| !s.is_empty())
            .unwrap_or(false);
    }

    // 7. Attribute presence `[@href]` or `[@*]`
    if let Some(attr) = e.strip_prefix('@') {
        let a = attr.trim();
        if a == "*" {
            return !node.attrs().is_empty();
        }
        return node.attr(a).is_some();
    }

    // 8. Child/subpath or absolute existence `[span]`, `[a[@href]]`, `[//h1]`
    if let Ok((is_abs, steps)) = parse_xpath_steps(e) {
        let start_id = if is_abs { node.tree.root().id } else { node.id };
        if let Ok(vals) = eval_steps_from_nodes_d(node.tree, vec![start_id], &steps, depth + 1) {
            return !vals.is_empty();
        }
    }

    false
}

fn node_matches_test(node: &NodeRef<'_>, test: &XPathNodeTest) -> bool {
    match test {
        XPathNodeTest::AnyElement => node.is_element(),
        XPathNodeTest::AnyNode => true,
        XPathNodeTest::Tag(tag) => {
            node.is_element()
                && node
                    .node_name()
                    .map(|n| n.eq_ignore_ascii_case(tag))
                    .unwrap_or(false)
        }
        XPathNodeTest::Text => node.is_text(),
        XPathNodeTest::Attr(_) | XPathNodeTest::AnyAttr => false,
    }
}

fn eval_str_num_expr(s: &str, expr: &str, pos: usize, total: usize, depth: usize) -> Option<f64> {
    if depth > MAX_EXPR_DEPTH {
        return None;
    }
    let e = unwrap_outer_parens(expr);
    if e.is_empty() {
        return None;
    }
    if let Some(n) = parse_xpath_finite_f64(e) {
        return Some(n);
    }
    if e == "position()" {
        return Some(pos as f64);
    }
    if e == "last()" {
        return Some(total as f64);
    }
    if let Some((idx, op)) = find_rightmost_add_sub(e) {
        let a = eval_str_num_expr(s, &e[..idx], pos, total, depth + 1)?;
        let b = eval_str_num_expr(s, &e[idx + 1..], pos, total, depth + 1)?;
        return Some(if op == b'+' { a + b } else { a - b });
    }
    if let Some((idx, op_len, op)) = find_rightmost_mul_div_mod(e) {
        let a = eval_str_num_expr(s, &e[..idx], pos, total, depth + 1)?;
        let b = eval_str_num_expr(s, &e[idx + op_len..], pos, total, depth + 1)?;
        return Some(match op {
            MulOp::Mul => a * b,
            MulOp::Div => a / b,
            MulOp::Mod => a % b,
        });
    }
    if let Some(inner) = strip_func_call(e, "string-length") {
        let val = if inner.is_empty() || inner == "." {
            s.to_string()
        } else {
            eval_str_expr(s, inner, depth + 1)
        };
        return Some(val.chars().count() as f64);
    }
    if let Some(inner) = strip_func_call(e, "floor") {
        return eval_str_num_expr(s, inner, pos, total, depth + 1).map(f64::floor);
    }
    if let Some(inner) = strip_func_call(e, "ceiling") {
        return eval_str_num_expr(s, inner, pos, total, depth + 1).map(f64::ceil);
    }
    if let Some(inner) = strip_func_call(e, "round") {
        return eval_str_num_expr(s, inner, pos, total, depth + 1).map(xpath_round);
    }
    None
}

fn eval_str_expr(s: &str, expr: &str, depth: usize) -> String {
    if depth > MAX_EXPR_DEPTH {
        return String::new();
    }
    let e = expr.trim();
    if let Some(lit) = unquote_literal(e) {
        return lit;
    }
    if e == "." || e == "string(.)" || e == "text()" {
        return s.to_string();
    }
    if let Some(inner) = strip_func_call(e, "normalize-space") {
        let v = if inner.is_empty() || inner == "." {
            s.to_string()
        } else {
            eval_str_expr(s, inner, depth + 1)
        };
        return normalize_ws(&v);
    }
    if let Some(inner) = strip_func_call(e, "string") {
        return if inner.is_empty() || inner == "." {
            s.to_string()
        } else {
            eval_str_expr(s, inner, depth + 1)
        };
    }
    if let Some(inner) = strip_func_call(e, "concat") {
        let args = split_top_level(inner, ',');
        if args.len() >= 2 {
            let mut out = String::new();
            for a in &args {
                out.push_str(&eval_str_expr(s, a, depth + 1));
            }
            return out;
        }
    }
    if let Some(inner) = strip_func_call(e, "translate") {
        let args = split_top_level(inner, ',');
        if args.len() == 3 {
            return xpath_translate(
                &eval_str_expr(s, &args[0], depth + 1),
                &eval_str_expr(s, &args[1], depth + 1),
                &eval_str_expr(s, &args[2], depth + 1),
            );
        }
    }
    if let Some(inner) = strip_func_call(e, "substring") {
        let args = split_top_level(inner, ',');
        if args.len() == 2 || args.len() == 3 {
            let src = eval_str_expr(s, &args[0], depth + 1);
            let start = eval_str_num_expr(s, &args[1], 1, 1, depth + 1)
                .or_else(|| parse_xpath_finite_f64(&eval_str_expr(s, &args[1], depth + 1)))
                .unwrap_or(f64::NAN);
            let len_opt = if args.len() == 3 {
                Some(
                    eval_str_num_expr(s, &args[2], 1, 1, depth + 1)
                        .or_else(|| parse_xpath_finite_f64(&eval_str_expr(s, &args[2], depth + 1)))
                        .unwrap_or(f64::NAN),
                )
            } else {
                None
            };
            return xpath_substring(&src, start, len_opt);
        }
    }
    if let Some(inner) = strip_func_call(e, "substring-before") {
        let args = split_top_level(inner, ',');
        if args.len() == 2 {
            let hay = eval_str_expr(s, &args[0], depth + 1);
            let sep = eval_str_expr(s, &args[1], depth + 1);
            if sep.is_empty() {
                return String::new();
            }
            return hay.find(&sep).map(|i| hay[..i].to_string()).unwrap_or_default();
        }
    }
    if let Some(inner) = strip_func_call(e, "substring-after") {
        let args = split_top_level(inner, ',');
        if args.len() == 2 {
            let hay = eval_str_expr(s, &args[0], depth + 1);
            let sep = eval_str_expr(s, &args[1], depth + 1);
            if sep.is_empty() {
                return hay;
            }
            return hay.find(&sep).map(|i| hay[i + sep.len()..].to_string()).unwrap_or_default();
        }
    }
    String::new()
}

fn eval_str_predicate_d(s: &str, pred: &str, pos: usize, total: usize, depth: usize) -> bool {
    if depth > MAX_EXPR_DEPTH {
        return false;
    }
    let e = unwrap_outer_parens(pred);
    if e.is_empty() || e == "true()" {
        return true;
    }
    if e == "false()" {
        return false;
    }
    let or_parts = split_top_level_keyword(e, "or");
    if or_parts.len() > 1 {
        return or_parts.iter().any(|p| eval_str_predicate_d(s, p, pos, total, depth + 1));
    }
    let and_parts = split_top_level_keyword(e, "and");
    if and_parts.len() > 1 {
        return and_parts.iter().all(|p| eval_str_predicate_d(s, p, pos, total, depth + 1));
    }
    if let Some(inner) = strip_func_call(e, "not") {
        return !eval_str_predicate_d(s, inner, pos, total, depth + 1);
    }
    if let Some(num) = eval_str_num_expr(s, e, pos, total, depth + 1) {
        return (pos as f64 - num).abs() < 1e-9;
    }
    for op in ["!=", "<=", ">=", "=", "<", ">"] {
        if let Some(idx) = find_top_level_op(e, op) {
            let lhs = e[..idx].trim();
            let rhs = e[idx + op.len()..].trim();
            let num_l = eval_str_num_expr(s, lhs, pos, total, depth + 1);
            let num_r = eval_str_num_expr(s, rhs, pos, total, depth + 1);
            if matches!(op, "<=" | ">=" | "<" | ">") || num_l.is_some() || num_r.is_some() {
                let a = num_l.or_else(|| parse_xpath_finite_f64(&eval_str_expr(s, lhs, depth + 1)));
                let b = num_r.or_else(|| parse_xpath_finite_f64(&eval_str_expr(s, rhs, depth + 1)));
                return match (a, b) {
                    (Some(x), Some(y)) => match op {
                        "=" => (x - y).abs() < 1e-9,
                        "!=" => (x - y).abs() >= 1e-9,
                        "<" => x < y,
                        "<=" => x <= y,
                        ">" => x > y,
                        ">=" => x >= y,
                        _ => false,
                    },
                    _ => op == "!=",
                };
            }
            let a = eval_str_expr(s, lhs, depth + 1);
            let b = eval_str_expr(s, rhs, depth + 1);
            return match op {
                "=" => a == b,
                "!=" => a != b,
                _ => false,
            };
        }
    }
    if let Some(inner) = strip_func_call(e, "contains") {
        let args = split_top_level(inner, ',');
        if args.len() == 2 {
            return eval_str_expr(s, &args[0], depth + 1).contains(&eval_str_expr(s, &args[1], depth + 1));
        }
    }
    if let Some(inner) = strip_func_call(e, "starts-with") {
        let args = split_top_level(inner, ',');
        if args.len() == 2 {
            return eval_str_expr(s, &args[0], depth + 1).starts_with(&eval_str_expr(s, &args[1], depth + 1));
        }
    }
    if let Some(inner) = strip_func_call(e, "ends-with") {
        let args = split_top_level(inner, ',');
        if args.len() == 2 {
            return eval_str_expr(s, &args[0], depth + 1).ends_with(&eval_str_expr(s, &args[1], depth + 1));
        }
    }
    if strip_func_call(e, "normalize-space").is_some()
        || strip_func_call(e, "string").is_some()
        || strip_func_call(e, "concat").is_some()
        || strip_func_call(e, "translate").is_some()
        || strip_func_call(e, "substring").is_some()
        || strip_func_call(e, "substring-before").is_some()
        || strip_func_call(e, "substring-after").is_some()
        || e == "."
    {
        return !eval_str_expr(s, e, depth + 1).is_empty();
    }
    false
}

fn filter_str_predicates(mut items: Vec<String>, predicates: &[String]) -> Vec<String> {
    for p in predicates {
        let total = items.len();
        let mut filtered = Vec::new();
        for (i, s) in items.into_iter().enumerate() {
            let pos = i + 1;
            if eval_str_predicate_d(&s, p, pos, total, 0) {
                filtered.push(s);
            }
        }
        items = filtered;
    }
    items
}

fn filter_text_nodes_predicates(
    mut items: Vec<(NodeId, String)>,
    predicates: &[String],
) -> Vec<(NodeId, String)> {
    for p in predicates {
        let total = items.len();
        let mut filtered = Vec::new();
        for (i, (id, s)) in items.into_iter().enumerate() {
            let pos = i + 1;
            if eval_str_predicate_d(&s, p, pos, total, 0) {
                filtered.push((id, s));
            }
        }
        items = filtered;
    }
    items
}

fn direct_text_children_with_ids(node: &NodeRef<'_>) -> Vec<(NodeId, String)> {
    node.children()
        .into_iter()
        .filter(|c| c.is_text())
        .map(|c| (c.id, c.text().to_string()))
        .filter(|(_, s)| !s.is_empty())
        .collect()
}

fn all_text_descendants_with_ids(node: &NodeRef<'_>) -> Vec<(NodeId, String)> {
    node.descendants()
        .into_iter()
        .filter(|c| c.is_text())
        .map(|c| (c.id, c.text().to_string()))
        .filter(|(_, s)| !s.is_empty())
        .collect()
}

fn eval_steps_from_nodes_d(
    tree: &dom_query::Tree,
    initial: Vec<NodeId>,
    steps: &[XPathStep],
    depth: usize,
) -> Result<Vec<XPathValue>, String> {
    if depth > MAX_EXPR_DEPTH {
        return Ok(Vec::new());
    }
    let mut current: Vec<NodeId> = initial;
    let mut str_results: Option<Vec<String>> = None;

    for (step_idx, step) in steps.iter().enumerate() {
        let is_last_step = step_idx + 1 == steps.len();

        if matches!(step.axis, XPathAxis::Attribute) {
            let mut strs = Vec::new();
            for &nid in &current {
                let Some(nr) = tree.get(&nid) else { continue };
                if !nr.is_element() {
                    continue;
                }
                let mut per_node = Vec::new();
                match &step.test {
                    XPathNodeTest::Attr(name) => {
                        if let Some(val) = nr.attr(name) {
                            per_node.push(val.to_string());
                        }
                    }
                    XPathNodeTest::AnyAttr => {
                        for attr in nr.attrs() {
                            per_node.push(attr.value.to_string());
                        }
                    }
                    _ => {}
                }
                if !step.predicates.is_empty() {
                    per_node = filter_str_predicates(per_node, &step.predicates);
                }
                strs.extend(per_node);
            }
            str_results = Some(strs);
            current.clear();
            if !is_last_step {
                return Err("Cannot traverse child steps after an attribute selector".to_string());
            }
            break;
        }

        if matches!(step.test, XPathNodeTest::Text) {
            let mut strs = Vec::new();
            let mut seen_text_ids = HashSet::new();
            for &nid in &current {
                let Some(nr) = tree.get(&nid) else { continue };
                if matches!(step.axis, XPathAxis::DescendantChild) {
                    let mut parents = Vec::new();
                    if nr.is_document() || nr.is_element() {
                        parents.push(nr);
                    }
                    for d in nr.descendants() {
                        if d.is_element() {
                            parents.push(d);
                        }
                    }
                    for parent in parents {
                        let mut per_parent = direct_text_children_with_ids(&parent);
                        if !step.predicates.is_empty() {
                            per_parent = filter_text_nodes_predicates(per_parent, &step.predicates);
                        }
                        for (tid, text_val) in per_parent {
                            if seen_text_ids.insert(tid) {
                                strs.push(text_val);
                            }
                        }
                    }
                    continue;
                }
                let mut per_node: Vec<(NodeId, String)> = match step.axis {
                    XPathAxis::SelfAxis => {
                        if nr.is_text() {
                            vec![(nr.id, nr.text().to_string())]
                        } else {
                            Vec::new()
                        }
                    }
                    XPathAxis::Child => direct_text_children_with_ids(&nr),
                    XPathAxis::Descendant => all_text_descendants_with_ids(&nr),
                    XPathAxis::DescendantOrSelf => {
                        let mut out = Vec::new();
                        if nr.is_text() {
                            out.push((nr.id, nr.text().to_string()));
                        }
                        out.extend(all_text_descendants_with_ids(&nr));
                        out
                    }
                    XPathAxis::FollowingSibling => {
                        let mut out = Vec::new();
                        let mut cur_sib = nr.next_sibling();
                        while let Some(sib) = cur_sib {
                            if sib.is_text() {
                                out.push((sib.id, sib.text().to_string()));
                            }
                            cur_sib = sib.next_sibling();
                        }
                        out
                    }
                    XPathAxis::PrecedingSibling => {
                        let mut out = Vec::new();
                        let mut cur_sib = nr.prev_sibling();
                        while let Some(sib) = cur_sib {
                            if sib.is_text() {
                                out.push((sib.id, sib.text().to_string()));
                            }
                            cur_sib = sib.prev_sibling();
                        }
                        out
                    }
                    XPathAxis::Following => {
                        let mut out = Vec::new();
                        let mut chain = vec![nr];
                        chain.extend(nr.ancestors(None));
                        for anc in chain {
                            let mut cur_sib = anc.next_sibling();
                            while let Some(sib) = cur_sib {
                                if sib.is_text() {
                                    out.push((sib.id, sib.text().to_string()));
                                }
                                out.extend(all_text_descendants_with_ids(&sib));
                                cur_sib = sib.next_sibling();
                            }
                        }
                        out
                    }
                    XPathAxis::Preceding => {
                        let mut out = Vec::new();
                        let mut chain = vec![nr];
                        chain.extend(nr.ancestors(None));
                        for anc in chain {
                            let mut cur_sib = anc.prev_sibling();
                            while let Some(sib) = cur_sib {
                                let descs = all_text_descendants_with_ids(&sib);
                                out.extend(descs.into_iter().rev());
                                if sib.is_text() {
                                    out.push((sib.id, sib.text().to_string()));
                                }
                                cur_sib = sib.prev_sibling();
                            }
                        }
                        out
                    }
                    XPathAxis::Parent
                    | XPathAxis::Ancestor
                    | XPathAxis::AncestorOrSelf
                    | XPathAxis::Attribute
                    | XPathAxis::DescendantChild => Vec::new(),
                };
                if !step.predicates.is_empty() {
                    per_node = filter_text_nodes_predicates(per_node, &step.predicates);
                }
                for (tid, text_val) in per_node {
                    if seen_text_ids.insert(tid) {
                        strs.push(text_val);
                    }
                }
            }
            str_results = Some(strs);
            current.clear();
            if !is_last_step {
                return Err("Cannot traverse child steps after text()".to_string());
            }
            break;
        }

        let mut next_nodes = Vec::new();
        let mut seen = HashSet::new();

        for &nid in &current {
            let Some(nr) = tree.get(&nid) else { continue };
            if matches!(step.axis, XPathAxis::DescendantChild) {
                let mut parents = Vec::new();
                if nr.is_document() || nr.is_element() {
                    parents.push(nr);
                }
                for d in nr.descendants() {
                    if d.is_element() {
                        parents.push(d);
                    }
                }
                for parent in parents {
                    let mut cands: Vec<NodeId> = Vec::new();
                    for c in parent.children() {
                        if node_matches_test(&c, &step.test) {
                            cands.push(c.id);
                        }
                    }
                    if cands.is_empty() {
                        continue;
                    }
                    for pred in &step.predicates {
                        let last = cands.len();
                        let mut filtered = Vec::with_capacity(cands.len());
                        for (i, cid) in cands.into_iter().enumerate() {
                            if let Some(cnr) = tree.get(&cid) {
                                if eval_xpath_predicate_d(&cnr, pred, i + 1, last, depth + 1) {
                                    filtered.push(cid);
                                }
                            }
                        }
                        cands = filtered;
                        if cands.is_empty() {
                            break;
                        }
                    }
                    for cid in cands {
                        if seen.insert(cid) {
                            next_nodes.push(cid);
                        }
                    }
                }
                continue;
            }
            let mut candidates: Vec<NodeId> = Vec::new();
            match step.axis {
                XPathAxis::SelfAxis => {
                    if node_matches_test(&nr, &step.test) {
                        candidates.push(nr.id);
                    }
                }
                XPathAxis::Child => {
                    for c in nr.children() {
                        if node_matches_test(&c, &step.test) {
                            candidates.push(c.id);
                        }
                    }
                }
                XPathAxis::Descendant => {
                    for d in nr.descendants() {
                        if node_matches_test(&d, &step.test) {
                            candidates.push(d.id);
                        }
                    }
                }
                XPathAxis::DescendantOrSelf => {
                    if node_matches_test(&nr, &step.test) {
                        candidates.push(nr.id);
                    }
                    for d in nr.descendants() {
                        if node_matches_test(&d, &step.test) {
                            candidates.push(d.id);
                        }
                    }
                }
                XPathAxis::Parent => {
                    if let Some(p) = nr.parent() {
                        if node_matches_test(&p, &step.test) {
                            candidates.push(p.id);
                        }
                    }
                }
                XPathAxis::Ancestor => {
                    for a in nr.ancestors(None) {
                        if node_matches_test(&a, &step.test) {
                            candidates.push(a.id);
                        }
                    }
                }
                XPathAxis::AncestorOrSelf => {
                    if node_matches_test(&nr, &step.test) {
                        candidates.push(nr.id);
                    }
                    for a in nr.ancestors(None) {
                        if node_matches_test(&a, &step.test) {
                            candidates.push(a.id);
                        }
                    }
                }
                XPathAxis::FollowingSibling => {
                    let mut cur_sib = nr.next_sibling();
                    while let Some(sib) = cur_sib {
                        if node_matches_test(&sib, &step.test) {
                            candidates.push(sib.id);
                        }
                        cur_sib = sib.next_sibling();
                    }
                }
                XPathAxis::PrecedingSibling => {
                    let mut cur_sib = nr.prev_sibling();
                    while let Some(sib) = cur_sib {
                        if node_matches_test(&sib, &step.test) {
                            candidates.push(sib.id);
                        }
                        cur_sib = sib.prev_sibling();
                    }
                }
                XPathAxis::Following => {
                    let mut chain = vec![nr];
                    chain.extend(nr.ancestors(None));
                    for anc in chain {
                        let mut cur_sib = anc.next_sibling();
                        while let Some(sib) = cur_sib {
                            if node_matches_test(&sib, &step.test) {
                                candidates.push(sib.id);
                            }
                            for d in sib.descendants() {
                                if node_matches_test(&d, &step.test) {
                                    candidates.push(d.id);
                                }
                            }
                            cur_sib = sib.next_sibling();
                        }
                    }
                }
                XPathAxis::Preceding => {
                    let mut chain = vec![nr];
                    chain.extend(nr.ancestors(None));
                    for anc in chain {
                        let mut cur_sib = anc.prev_sibling();
                        while let Some(sib) = cur_sib {
                            let descs = sib.descendants();
                            for d in descs.into_iter().rev() {
                                if node_matches_test(&d, &step.test) {
                                    candidates.push(d.id);
                                }
                            }
                            if node_matches_test(&sib, &step.test) {
                                candidates.push(sib.id);
                            }
                            cur_sib = sib.prev_sibling();
                        }
                    }
                }
                XPathAxis::Attribute | XPathAxis::DescendantChild => {}
            }

            for pred in &step.predicates {
                let last = candidates.len();
                let mut filtered = Vec::with_capacity(candidates.len());
                for (i, cid) in candidates.into_iter().enumerate() {
                    if let Some(cnr) = tree.get(&cid) {
                        if eval_xpath_predicate_d(&cnr, pred, i + 1, last, depth + 1) {
                            filtered.push(cid);
                        }
                    }
                }
                candidates = filtered;
            }

            for cid in candidates {
                if seen.insert(cid) {
                    next_nodes.push(cid);
                }
            }
        }
        current = next_nodes;
    }

    if let Some(strs) = str_results {
        Ok(strs.into_iter().map(XPathValue::Str).collect())
    } else {
        Ok(current.into_iter().map(XPathValue::Node).collect())
    }
}

fn split_leading_predicates(s: &str) -> Result<(Vec<String>, &str), String> {
    let mut preds = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'[' {
            break;
        }
        let start = i + 1;
        let mut depth = 1i32;
        let mut quote: Option<u8> = None;
        i += 1;
        while i < bytes.len() && depth > 0 {
            let b = bytes[i];
            if let Some(q) = quote {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    quote = None;
                }
            } else {
                match b {
                    b'\'' | b'"' => quote = Some(b),
                    b'[' => depth += 1,
                    b']' => depth -= 1,
                    _ => {}
                }
            }
            i += 1;
        }
        if depth != 0 {
            return Err(format!("Unclosed '[' predicate in '{s}'"));
        }
        preds.push(s[start..i - 1].trim().to_string());
    }
    Ok((preds, s[i..].trim()))
}

fn eval_id_function(tree: &dom_query::Tree, ctx_node: &NodeRef<'_>, arg: &str, depth: usize) -> Vec<NodeId> {
    let raw_ids = eval_xpath_values_d(ctx_node, arg, depth + 1);
    let mut target_ids: HashSet<String> = HashSet::new();
    for s in raw_ids {
        for tok in s.split_whitespace() {
            if !tok.is_empty() {
                target_ids.insert(tok.to_string());
            }
        }
    }
    if target_ids.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for desc in tree.root().descendants() {
        if desc.is_element() {
            if let Some(id_val) = desc.attr("id") {
                if target_ids.contains(id_val.as_ref()) {
                    out.push(desc.id);
                }
            }
        }
    }
    out
}

pub(crate) fn eval_xpath_branch(
    tree: &dom_query::Tree,
    context_id: NodeId,
    branch: &str,
) -> Result<Vec<XPathValue>, String> {
    eval_xpath_branch_d(tree, context_id, branch, 0)
}

fn eval_xpath_branch_d(
    tree: &dom_query::Tree,
    context_id: NodeId,
    branch: &str,
    depth: usize,
) -> Result<Vec<XPathValue>, String> {
    if depth > MAX_EXPR_DEPTH {
        return Err("XPath expression exceeds maximum nesting depth".to_string());
    }
    let trimmed = branch.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    // Support top-level `id(...)` with optional predicates and trailing `/...` steps (e.g. `id('main')/p`)
    if trimmed.len() >= 4 && trimmed.as_bytes()[..3].eq_ignore_ascii_case(b"id(") {
        let bytes = trimmed.as_bytes();
        let mut pdepth = 0i32;
        let mut quote: Option<u8> = None;
        let mut close_idx = None;
        let mut i = 2usize;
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
                b'(' => pdepth += 1,
                b')' => {
                    pdepth -= 1;
                    if pdepth == 0 {
                        close_idx = Some(i);
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        if let Some(cidx) = close_idx {
            let arg = trimmed[3..cidx].trim();
            let after = trimmed[cidx + 1..].trim();
            let Some(ctx_nr) = tree.get(&context_id) else {
                return Ok(Vec::new());
            };
            let mut ids = eval_id_function(tree, &ctx_nr, arg, depth + 1);
            let (preds, tail) = split_leading_predicates(after)?;
            for pred in &preds {
                let total = ids.len();
                let mut filtered = Vec::with_capacity(total);
                for (i, nid) in ids.into_iter().enumerate() {
                    if let Some(nr) = tree.get(&nid) {
                        if eval_xpath_predicate_d(&nr, pred, i + 1, total, depth + 1) {
                            filtered.push(nid);
                        }
                    }
                }
                ids = filtered;
            }
            if tail.is_empty() {
                return Ok(ids.into_iter().map(XPathValue::Node).collect());
            }
            let Some(rel_expr) = tail.strip_prefix('/') else {
                return Err(format!("Unexpected trailing XPath token '{tail}'"));
            };
            if ids.is_empty() {
                return Ok(Vec::new());
            }
            let step_expr = if tail.starts_with("//") {
                format!(".{tail}")
            } else {
                rel_expr.to_string()
            };
            let (_, steps) = parse_xpath_steps(&step_expr)?;
            return eval_steps_from_nodes_d(tree, ids, &steps, depth + 1);
        }
    }

    // Support parenthesized XPath groups such as `(//div[@class='card'])[1]/@data-id`
    if trimmed.starts_with('(') {
        let bytes = trimmed.as_bytes();
        let mut pdepth = 0i32;
        let mut quote: Option<u8> = None;
        let mut close_idx = None;
        for (i, &b) in bytes.iter().enumerate() {
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
                continue;
            }
            match b {
                b'\'' | b'"' => quote = Some(b),
                b'(' => pdepth += 1,
                b')' => {
                    pdepth -= 1;
                    if pdepth == 0 {
                        close_idx = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(cidx) = close_idx else {
            return Err(format!("Unclosed '(' in XPath '{trimmed}'"));
        };
        let inner = trimmed[1..cidx].trim();
        let after = trimmed[cidx + 1..].trim();

        let mut group_vals = Vec::new();
        let mut seen = HashSet::new();
        for sub in split_top_level(inner, '|') {
            for v in eval_xpath_branch_d(tree, context_id, &sub, depth + 1)? {
                match &v {
                    XPathValue::Node(id) => {
                        if seen.insert(*id) {
                            group_vals.push(v);
                        }
                    }
                    _ => group_vals.push(v),
                }
            }
        }

        let (preds, tail) = split_leading_predicates(after)?;
        for pred in &preds {
            let total = group_vals.len();
            let mut filtered = Vec::with_capacity(total);
            for (idx, val) in group_vals.into_iter().enumerate() {
                let pos = idx + 1;
                let keep = match &val {
                    XPathValue::Node(nid) => tree
                        .get(nid)
                        .map(|nr| eval_xpath_predicate_d(&nr, pred, pos, total, depth + 1))
                        .unwrap_or(false),
                    XPathValue::Str(s) => eval_str_predicate_d(s, pred, pos, total, depth + 1),
                    XPathValue::Num(n) => {
                        let s = format_xpath_num(*n);
                        eval_str_predicate_d(&s, pred, pos, total, depth + 1)
                    }
                    XPathValue::Bool(b) => {
                        let s = if *b { "true" } else { "false" };
                        eval_str_predicate_d(s, pred, pos, total, depth + 1)
                    }
                };
                if keep {
                    filtered.push(val);
                }
            }
            group_vals = filtered;
        }

        if tail.is_empty() {
            return Ok(group_vals);
        }
        let Some(rel_expr) = tail.strip_prefix('/') else {
            return Err(format!("Unexpected trailing XPath token '{tail}'"));
        };
        let node_ids: Vec<NodeId> = group_vals
            .into_iter()
            .filter_map(|v| match v {
                XPathValue::Node(id) => Some(id),
                _ => None,
            })
            .collect();
        if node_ids.is_empty() {
            return Ok(Vec::new());
        }
        let step_expr = if tail.starts_with("//") {
            format!(".{tail}")
        } else {
            rel_expr.to_string()
        };
        let (_, steps) = parse_xpath_steps(&step_expr)?;
        return eval_steps_from_nodes_d(tree, node_ids, &steps, depth + 1);
    }

    // Top-level scalar XPath function calls (e.g. `normalize-space(//h1)`, `count(//li)`, `concat(...)`)
    if let Some(ctx_nr) = tree.get(&context_id) {
        if strip_func_call(trimmed, "normalize-space").is_some()
            || strip_func_call(trimmed, "string").is_some()
            || strip_func_call(trimmed, "concat").is_some()
            || strip_func_call(trimmed, "translate").is_some()
            || strip_func_call(trimmed, "substring").is_some()
            || strip_func_call(trimmed, "substring-before").is_some()
            || strip_func_call(trimmed, "substring-after").is_some()
            || strip_func_call(trimmed, "name").is_some()
            || strip_func_call(trimmed, "local-name").is_some()
        {
            return Ok(vec![XPathValue::Str(eval_xpath_string_expr_d(
                &ctx_nr,
                trimmed,
                depth + 1,
            ))]);
        }
        if strip_func_call(trimmed, "count").is_some()
            || strip_func_call(trimmed, "string-length").is_some()
            || strip_func_call(trimmed, "sum").is_some()
            || strip_func_call(trimmed, "number").is_some()
            || strip_func_call(trimmed, "floor").is_some()
            || strip_func_call(trimmed, "ceiling").is_some()
            || strip_func_call(trimmed, "round").is_some()
        {
            let n = eval_xpath_number_expr_d(&ctx_nr, trimmed, 1, 1, depth + 1).unwrap_or(f64::NAN);
            return Ok(vec![XPathValue::Num(n)]);
        }
        if strip_func_call(trimmed, "boolean").is_some()
            || strip_func_call(trimmed, "not").is_some()
            || strip_func_call(trimmed, "contains").is_some()
            || strip_func_call(trimmed, "starts-with").is_some()
            || strip_func_call(trimmed, "ends-with").is_some()
            || trimmed == "true()"
            || trimmed == "false()"
            || !split_top_level_keyword(trimmed, "or").is_empty()
            || !split_top_level_keyword(trimmed, "and").is_empty()
            || ["!=", "<=", ">=", "=", "<", ">"]
                .iter()
                .any(|op| find_top_level_op(trimmed, op).is_some())
        {
            return Ok(vec![XPathValue::Bool(eval_xpath_predicate_d(
                &ctx_nr,
                trimmed,
                1,
                1,
                depth + 1,
            ))]);
        }
        if find_rightmost_add_sub(trimmed).is_some()
            || find_rightmost_mul_div_mod(trimmed).is_some()
        {
            if let Some(n) = eval_xpath_number_expr_d(&ctx_nr, trimmed, 1, 1, depth + 1) {
                return Ok(vec![XPathValue::Num(n)]);
            }
        }
    }

    let (is_abs, steps) = parse_xpath_steps(trimmed)?;
    let start_id = if is_abs { tree.root().id } else { context_id };
    eval_steps_from_nodes_d(tree, vec![start_id], &steps, depth + 1)
}

#[cfg(feature = "python")]
fn xpath_num_to_py(py: Python<'_>, n: f64) -> PyResult<Py<PyAny>> {
    if n.is_finite() && n.fract() == 0.0 && n.abs() < (1i64 << 53) as f64 {
        Ok((n as i64).into_pyobject(py)?.into_any().unbind())
    } else {
        Ok(n.into_pyobject(py)?.into_any().unbind())
    }
}

#[allow(dead_code)]
fn xpath_num_to_json(n: f64) -> Value {
    if n.is_finite() && n.fract() == 0.0 && n.abs() < (1i64 << 53) as f64 {
        Value::from(n as i64)
    } else if let Some(num) = serde_json::Number::from_f64(n) {
        Value::Number(num)
    } else {
        Value::Null
    }
}

#[cfg(feature = "python")]
pub(crate) fn eval_xpath<'py>(
    py: Python<'py>,
    doc_arc: &SharedDoc,
    context_id: Option<NodeId>,
    expr: &str,
    first_only: bool,
) -> PyResult<Vec<Py<PyAny>>> {
    let guard = doc_arc.lock().unwrap_or_else(|e| e.into_inner());
    let doc = &guard.0;
    let branches = split_top_level(expr.trim(), '|');
    let mut out = Vec::new();
    let mut seen_nodes = HashSet::new();
    let ctx_id = context_id.unwrap_or_else(|| doc.tree.root().id);

    for branch in branches {
        if branch.is_empty() {
            continue;
        }
        let vals = eval_xpath_branch(&doc.tree, ctx_id, &branch)
            .map_err(|e| PyValueError::new_err(format!("XPath evaluation failed '{expr}': {e}")))?;

        for val in vals {
            match val {
                XPathValue::Str(s) => {
                    out.push(s.into_pyobject(py)?.into_any().unbind());
                }
                XPathValue::Num(n) => {
                    out.push(xpath_num_to_py(py, n)?);
                }
                XPathValue::Bool(b) => {
                    out.push(b.into_pyobject(py)?.to_owned().into_any().unbind());
                }
                XPathValue::Node(id) => {
                    if seen_nodes.insert(id) {
                        let elem = NativeElement {
                            doc: Arc::clone(doc_arc),
                            id,
                        };
                        out.push(Py::new(py, elem)?.into_any());
                    } else {
                        continue;
                    }
                }
            }
            if first_only {
                return Ok(out);
            }
        }
    }
    Ok(out)
}

#[allow(dead_code)]
pub(crate) fn extract_xpath_json(
    html: &str,
    expr: &str,
    first_only: bool,
) -> Result<Vec<Value>, String> {
    let doc = Document::from(html);
    let branches = split_top_level(expr.trim(), '|');
    let mut out = Vec::new();
    let mut seen_nodes = HashSet::new();
    let ctx_id = doc.tree.root().id;

    for branch in branches {
        if branch.is_empty() {
            continue;
        }
        let vals = eval_xpath_branch(&doc.tree, ctx_id, &branch)
            .map_err(|e| format!("XPath evaluation failed '{expr}': {e}"))?;

        for val in vals {
            match val {
                XPathValue::Str(s) => out.push(Value::String(s)),
                XPathValue::Num(n) => out.push(xpath_num_to_json(n)),
                XPathValue::Bool(b) => out.push(Value::Bool(b)),
                XPathValue::Node(id) => {
                    if seen_nodes.insert(id) {
                        if let Some(node) = doc.tree.get(&id) {
                            out.push(node_to_json(&node));
                        } else {
                            continue;
                        }
                    } else {
                        continue;
                    }
                }
            }
            if first_only {
                return Ok(out);
            }
        }
    }
    Ok(out)
}

const XPATH_AXES: &[&str] = &[
    "child::",
    "descendant::",
    "descendant-or-self::",
    "parent::",
    "ancestor::",
    "ancestor-or-self::",
    "following-sibling::",
    "preceding-sibling::",
    "following::",
    "preceding::",
    "self::",
    "attribute::",
];

const XPATH_TOP_FUNCS: &[&str] = &[
    "normalize-space(",
    "substring-before(",
    "substring-after(",
    "substring(",
    "string-length(",
    "string(",
    "concat(",
    "translate(",
    "count(",
    "sum(",
    "number(",
    "floor(",
    "ceiling(",
    "round(",
    "boolean(",
    "contains(",
    "starts-with(",
    "ends-with(",
    "local-name(",
    "name(",
    "not(",
    "id(",
];

#[allow(dead_code)]
pub fn is_xpath_query(q: &str) -> bool {
    if q.starts_with('/')
        || q.starts_with("./")
        || q.starts_with("../")
        || q.starts_with('(')
        || q.starts_with('@')
    {
        return true;
    }
    let bytes = q.as_bytes();
    for func in XPATH_TOP_FUNCS {
        if bytes.len() >= func.len() && bytes[..func.len()].eq_ignore_ascii_case(func.as_bytes()) {
            return true;
        }
    }
    let mut quote: Option<u8> = None;
    let mut bracket = 0i32;
    for (i, &b) in bytes.iter().enumerate() {
        if let Some(qc) = quote {
            if b == qc {
                quote = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' => quote = Some(b),
            b'[' => bracket += 1,
            b']' => bracket = (bracket - 1).max(0),
            _ if bracket == 0 => {
                let prev_is_ident = i > 0
                    && (bytes[i - 1].is_ascii_alphanumeric()
                        || bytes[i - 1] == b'_'
                        || bytes[i - 1] == b'-'
                        || bytes[i - 1] == b'.'
                        || bytes[i - 1] == b'#');
                if !prev_is_ident {
                    let tail = &bytes[i..];
                    for axis in XPATH_AXES {
                        if let Some(after) = tail.strip_prefix(axis.as_bytes()) {
                            let is_css_pseudo = after.starts_with(b"attr(")
                                || (after.starts_with(b"text")
                                    && after
                                        .get(4)
                                        .is_none_or(|&c| c.is_ascii_whitespace() || c == b','))
                                || (after.starts_with(b"direct-text")
                                    && after
                                        .get(11)
                                        .is_none_or(|&c| c.is_ascii_whitespace() || c == b','))
                                || (after.starts_with(b"own-text")
                                    && after
                                        .get(8)
                                        .is_none_or(|&c| c.is_ascii_whitespace() || c == b','));
                            if !is_css_pseudo {
                                return true;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    false
}
