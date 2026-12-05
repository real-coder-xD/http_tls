// Language: Rust 2021 | File: src/extract.rs | Target: Pure Rust HTML5 CSS3, XPath 1.0, JSON Path & DFA Regex Extraction Engine
//! Zero-Python-dependency extraction layer embedded directly in `http_tls._core`:
//! - WHATWG HTML5 DOM parsing & CSS3 selectors (`:has()`, `:contains()`, `:has-text()`, `::text`, `::attr(name)`) via `dom_query` (`html5ever`)
//! - Native Rust XPath 1.0 evaluator walking `dom_query::NodeRef` directly (axes, predicates, functions, unions)
//! - Linear-time DFA regex extraction (`re`, `re_first`) & delimiter slicing (`between`) via `regex`
//! - Structured JSON path extraction (`json_path`) supporting dot paths, negative indices, and `[*]` wildcards via `serde_json`

use dom_query::{Document, Matcher, NodeId, NodeRef, Selection};
#[cfg(feature = "python")]
use pyo3::exceptions::PyValueError;
#[cfg(feature = "python")]
use pyo3::prelude::*;
#[cfg(feature = "python")]
use pyo3::types::{PyDict, PyList};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
#[cfg(feature = "python")]
use std::sync::Arc;
use std::sync::{Mutex, OnceLock};

/// Thread-safe confinement wrapper around `dom_query::Document`.
///
/// # Safety
/// Every read/traversal of the inner `Document` (including its non-atomic `StrTendril`
/// and `RefCell` internals) occurs strictly while holding the enclosing `Mutex`, and
/// zero `NodeRef`/`Tendril` references ever escape the lock guard (PyO3 methods return
/// only owned `String`s, `HashMap<String, String>`, and `NodeId` values). `Arc`
/// guarantees exclusive drop on whichever thread releases the final reference.
#[cfg(feature = "python")]
struct SendDoc(Document);
#[cfg(feature = "python")]
unsafe impl Send for SendDoc {}

#[cfg(feature = "python")]
type SharedDoc = Arc<Mutex<SendDoc>>;

// ---------------------------------------------------------------------------
// CSS3 Pseudo-Element Parsing (::text, ::attr(name))
// ---------------------------------------------------------------------------
#[derive(Debug, PartialEq, Eq)]
enum CssExtractMode {
    Elements,
    Text,
    Attr(String),
}

fn split_css_pseudo(raw: &str) -> (&str, CssExtractMode) {
    let trimmed = raw.trim();
    // Only split `::text` or `::attr(...)` when located at quote/bracket/paren depth 0 at the end.
    let bytes = trimmed.as_bytes();
    let mut quote: Option<u8> = None;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut last_top_pseudo: Option<usize> = None;
    let mut i = 0;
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
            b'"' | b'\'' => quote = Some(b),
            b'(' => paren += 1,
            b')' => paren = (paren - 1).max(0),
            b'[' => bracket += 1,
            b']' => bracket = (bracket - 1).max(0),
            b':' if paren == 0 && bracket == 0 && i + 1 < bytes.len() && bytes[i + 1] == b':' => {
                last_top_pseudo = Some(i);
                i += 2;
                continue;
            }
            _ => {}
        }
        i += 1;
    }

    if let Some(idx) = last_top_pseudo {
        let tail = &trimmed[idx..];
        if tail == "::text" {
            let base = trimmed[..idx].trim();
            return (if base.is_empty() { "*" } else { base }, CssExtractMode::Text);
        }
        if let Some(rest) = tail.strip_prefix("::attr(") {
            if let Some(inner) = rest.strip_suffix(')') {
                // Ensure no extra unquoted `)` appears before the end (e.g. `::attr(href):not(.x)`)
                if !inner.contains(')') {
                    let attr_name = inner.trim().trim_matches(|c| c == '"' || c == '\'');
                    let base = trimmed[..idx].trim();
                    return (
                        if base.is_empty() { "*" } else { base },
                        CssExtractMode::Attr(attr_name.to_string()),
                    );
                }
            }
        }
    }
    (trimmed, CssExtractMode::Elements)
}

#[cfg(feature = "python")]
fn eval_css_single<'py>(
    py: Python<'py>,
    doc: &SharedDoc,
    sel: &Selection<'_>,
    css_expr: &str,
    mode: &CssExtractMode,
    first_only: bool,
    out: &mut Vec<Py<PyAny>>,
) -> PyResult<()> {
    let matcher = Matcher::new(css_expr)
        .map_err(|_| PyValueError::new_err(format!("Invalid CSS selector: '{css_expr}'")))?;
    let matched = sel.select_matcher(&matcher);
    for node in matched.nodes() {
        match mode {
            CssExtractMode::Elements => {
                let elem = NativeElement {
                    doc: Arc::clone(doc),
                    id: node.id,
                };
                out.push(Py::new(py, elem)?.into_any());
            }
            CssExtractMode::Text => {
                out.push(node.text().to_string().into_pyobject(py)?.into_any().unbind());
            }
            CssExtractMode::Attr(name) => {
                if let Some(val) = node.attr(name) {
                    out.push(val.to_string().into_pyobject(py)?.into_any().unbind());
                } else {
                    continue;
                }
            }
        }
        if first_only {
            break;
        }
    }
    Ok(())
}

#[cfg(feature = "python")]
fn run_css_on_selection<'py>(
    py: Python<'py>,
    doc: &SharedDoc,
    sel: Selection<'_>,
    selector: &str,
    first_only: bool,
) -> PyResult<Vec<Py<PyAny>>> {
    let mut out = Vec::new();
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return Err(PyValueError::new_err("Invalid CSS selector: ''"));
    }

    // Fast path when no Scrapy ::text / ::attr(...) pseudo-elements are present
    if !trimmed.contains("::text") && !trimmed.contains("::attr(") {
        eval_css_single(py, doc, &sel, trimmed, &CssExtractMode::Elements, first_only, &mut out)?;
        return Ok(out);
    }

    let raw_branches = split_top_level(trimmed, ',');
    let parsed: Vec<(String, CssExtractMode)> = raw_branches
        .into_iter()
        .filter(|b| !b.is_empty())
        .map(|b| {
            let (base, mode) = split_css_pseudo(&b);
            (base.to_string(), mode)
        })
        .collect();
    if parsed.is_empty() {
        return Err(PyValueError::new_err(format!("Invalid CSS selector: '{trimmed}'")));
    }

    // If every comma branch shares the same extraction mode (e.g. "h1::text, h2::text"),
    // combine into a single Matcher so results preserve exact document order.
    let first_mode = &parsed[0].1;
    if parsed.iter().all(|(_, m)| m == first_mode) {
        let combined = parsed
            .iter()
            .map(|(b, _)| b.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        eval_css_single(py, doc, &sel, &combined, first_mode, first_only, &mut out)?;
        return Ok(out);
    }

    // Mixed extraction modes (e.g. "h1::text, a::attr(href)"): match combined selector in DOM order
    // and dispatch each node to its matching branch mode so results follow exact document order.
    let combined = parsed
        .iter()
        .map(|(b, _)| b.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let combined_matcher = Matcher::new(&combined)
        .map_err(|_| PyValueError::new_err(format!("Invalid CSS selector: '{trimmed}'")))?;
    let mut branch_matchers: Vec<(Matcher, &CssExtractMode)> = Vec::with_capacity(parsed.len());
    for (base, mode) in &parsed {
        let m = Matcher::new(base)
            .map_err(|_| PyValueError::new_err(format!("Invalid CSS selector: '{base}'")))?;
        branch_matchers.push((m, mode));
    }
    for node in sel.select_matcher(&combined_matcher).nodes() {
        let node_sel = Selection::from(*node);
        for (bm, mode) in &branch_matchers {
            if !node_sel.is_matcher(bm) {
                continue;
            }
            match mode {
                CssExtractMode::Elements => {
                    let elem = NativeElement {
                        doc: Arc::clone(doc),
                        id: node.id,
                    };
                    out.push(Py::new(py, elem)?.into_any());
                }
                CssExtractMode::Text => {
                    out.push(node.text().to_string().into_pyobject(py)?.into_any().unbind());
                }
                CssExtractMode::Attr(name) => {
                    if let Some(val) = node.attr(name) {
                        out.push(val.to_string().into_pyobject(py)?.into_any().unbind());
                    } else {
                        continue;
                    }
                }
            }
            if first_only {
                return Ok(out);
            }
            break;
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Native Rust XPath 1.0 Evaluator over dom_query HTML5 DOM
// ---------------------------------------------------------------------------
#[derive(Clone, Debug)]
enum XPathAxis {
    Child,
    Descendant,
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

enum XPathValue {
    Node(NodeId),
    Str(String),
}

fn split_top_level(s: &str, sep: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth_sq = 0i32;
    let mut depth_pr = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, ch) in s.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '[' => depth_sq += 1,
            ']' => depth_sq = (depth_sq - 1).max(0),
            '(' => depth_pr += 1,
            ')' => depth_pr = (depth_pr - 1).max(0),
            c if c == sep && depth_sq == 0 && depth_pr == 0 => {
                parts.push(s[start..i].trim().to_string());
                start = i + ch.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(s[start..].trim().to_string());
    parts
}

fn split_top_level_keyword(s: &str, kw: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let bytes = s.as_bytes();
    let kw_bytes = kw.as_bytes();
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
                && i + kw_bytes.len() <= bytes.len()
                && bytes[i..i + kw_bytes.len()].eq_ignore_ascii_case(kw_bytes) =>
            {
                let left_ok = i > 0
                    && (bytes[i - 1].is_ascii_whitespace()
                        || bytes[i - 1] == b')'
                        || bytes[i - 1] == b']');
                let right_idx = i + kw_bytes.len();
                let right_ok = right_idx < bytes.len()
                    && (bytes[right_idx].is_ascii_whitespace()
                        || bytes[right_idx] == b'('
                        || bytes[right_idx] == b'[');
                if left_ok
                    && right_ok
                    && !s[start..i].trim().is_empty()
                    && !s[right_idx..].trim().is_empty()
                {
                    parts.push(s[start..i].trim().to_string());
                    start = right_idx;
                    i = right_idx;
                    continue;
                }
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

fn find_top_level_op(s: &str, op: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let op_bytes = op.as_bytes();
    let mut depth_sq = 0i32;
    let mut depth_pr = 0i32;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i + op_bytes.len() <= bytes.len() {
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
            _ if depth_sq == 0 && depth_pr == 0 && &bytes[i..i + op_bytes.len()] == op_bytes => {
                // Prevent '=' from matching inside '!=', '<=', '>='
                if op == "=" {
                    let prev = if i > 0 { bytes[i - 1] } else { 0 };
                    if prev == b'!' || prev == b'<' || prev == b'>' {
                        i += 1;
                        continue;
                    }
                }
                if op == "<" || op == ">" {
                    let next = bytes.get(i + 1).copied().unwrap_or(0);
                    if next == b'=' {
                        i += 2;
                        continue;
                    }
                }
                return Some(i);
            }
            _ => {}
        }
        i += 1;
    }
    None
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

    // Tokenize path steps respecting quotes and [...]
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
        // XPath 1.0 `//` expands to `/descendant-or-self::node()/`. When the following step
        // uses `@attr` or an explicit `axis::`, emit the descendant-or-self step explicitly
        // so `//@href` and `//div//following-sibling::p` preserve descendant traversal.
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
    // Extract node-test head and chained `[...]` predicates first so `.[@class='x']` / `..[@id='main']` work.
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
        (XPathAxis::Descendant, head)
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

#[cfg(feature = "python")]
fn all_text_descendants(node: &NodeRef<'_>) -> Vec<String> {
    node.descendants()
        .into_iter()
        .filter(|c| c.is_text())
        .map(|c| c.text().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

const MAX_EXPR_DEPTH: usize = 64;

fn unquote_literal(s: &str) -> Option<String> {
    let t = s.trim();
    if t.len() < 2 {
        return None;
    }
    let q = t.as_bytes()[0];
    if (q != b'"' && q != b'\'') || t.as_bytes()[t.len() - 1] != q {
        return None;
    }
    let inner = &t[1..t.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                match next {
                    '"' => out.push('"'),
                    '\'' => out.push('\''),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
                continue;
            }
            // Trailing lone backslash escapes the closing quote -> unclosed literal
            return None;
        }
        if ch == q as char {
            // Unescaped interior matching quote (e.g. `'a', 'b'`)
            return None;
        }
        out.push(ch);
    }
    Some(out)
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
    // Child/subpath or absolute XPath node-set values (all matched nodes for XPath 1.0 §3.4 existential comparison)
    if let Ok((is_abs, steps)) = parse_xpath_steps(e) {
        let start_id = if is_abs { node.tree.root().id } else { node.id };
        if let Ok(vals) = eval_steps_from_nodes_d(node.tree, vec![start_id], &steps, depth + 1) {
            let mut out = Vec::with_capacity(vals.len());
            for v in vals {
                match v {
                    XPathValue::Str(s) => out.push(s),
                    XPathValue::Node(id) => {
                        if let Some(nr) = node.tree.get(&id) {
                            out.push(nr.text().to_string());
                        }
                    }
                }
            }
            return out;
        }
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
                // Only treat `-` as binary subtraction if preceded by whitespace, `)`, `]`, or digit
                // (avoids splitting NCNames like `string-length`, `data-item`, `following-sibling`).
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
    if e == "position()" {
        return Some(pos as f64);
    }
    if e == "last()" {
        return Some(last as f64);
    }
    if let Ok(n) = e.parse::<f64>() {
        return Some(n);
    }
    if let Some((idx, op)) = find_rightmost_add_sub(e) {
        let lhs = e[..idx].trim();
        let rhs = e[idx + 1..].trim();
        if !lhs.is_empty() && !rhs.is_empty() {
            if let (Some(a), Some(b)) = (
                eval_xpath_number_expr_d(node, lhs, pos, last, depth + 1),
                eval_xpath_number_expr_d(node, rhs, pos, last, depth + 1),
            ) {
                return Some(if op == b'+' { a + b } else { a - b });
            }
        }
    }
    if let Some(inner) = strip_func_call(e, "string-length") {
        let s = eval_xpath_string_expr_d(node, if inner.is_empty() { "." } else { inner }, depth + 1);
        return Some(s.chars().count() as f64);
    }
    if let Some(inner) = strip_func_call(e, "count") {
        if let Ok((is_abs, steps)) = parse_xpath_steps(inner) {
            let start_id = if is_abs { node.tree.root().id } else { node.id };
            if let Ok(vals) = eval_steps_from_nodes_d(node.tree, vec![start_id], &steps, depth + 1) {
                return Some(vals.len() as f64);
            }
        }
    }
    None
}

fn strip_func_call<'a>(expr: &'a str, name: &str) -> Option<&'a str> {
    let t = expr.trim();
    let tb = t.as_bytes();
    let nb = name.as_bytes();
    // Byte-safe prefix comparison (avoids UTF-8 char-boundary panics) and supports 0-arg `fn()`.
    if tb.len() < nb.len() + 2 || tb[tb.len() - 1] != b')' {
        return None;
    }
    if !tb[..nb.len()].eq_ignore_ascii_case(nb) || tb[nb.len()] != b'(' {
        return None;
    }
    // Verify that the opening `(` at `nb.len()` matches the final `)` at `tb.len() - 1`.
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    for (i, &b) in tb[nb.len()..].iter().enumerate() {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            continue;
        }
        match b {
            b'\'' | b'"' => quote = Some(b),
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    if nb.len() + i == tb.len() - 1 {
                        return Some(t[nb.len() + 1..tb.len() - 1].trim());
                    }
                    return None;
                }
            }
            _ => {}
        }
    }
    None
}

fn unwrap_outer_parens(s: &str) -> &str {
    let mut cur = s.trim();
    loop {
        if !(cur.starts_with('(') && cur.ends_with(')')) {
            return cur;
        }
        let bytes = cur.as_bytes();
        let mut depth = 0i32;
        let mut q: Option<u8> = None;
        let mut matched_end = false;
        for (i, &b) in bytes.iter().enumerate() {
            if let Some(qc) = q {
                if b == qc {
                    q = None;
                }
                continue;
            }
            match b {
                b'\'' | b'"' => q = Some(b),
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        matched_end = i == bytes.len() - 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        if matched_end {
            cur = cur[1..cur.len() - 1].trim();
        } else {
            return cur;
        }
    }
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

    // 3. Negation `not(...)`
    if let Some(inner) = strip_func_call(e, "not") {
        return !eval_xpath_predicate_d(node, inner, pos, last, depth + 1);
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
                            // XPath 1.0 §3.4: NaN != anything is true; all other numeric ops with NaN are false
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
        || strip_func_call(e, "substring-before").is_some()
        || strip_func_call(e, "substring-after").is_some()
        || e == "name()"
        || e == "local-name()"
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
    if let Some(inner) = strip_func_call(e, "string-length") {
        let val = if inner.is_empty() || inner == "." {
            s.to_string()
        } else {
            eval_str_expr(s, inner, depth + 1)
        };
        return Some(val.chars().count() as f64);
    }
    if let Some((idx, op)) = find_rightmost_add_sub(e) {
        let a = eval_str_num_expr(s, &e[..idx], pos, total, depth + 1)?;
        let b = eval_str_num_expr(s, &e[idx + 1..], pos, total, depth + 1)?;
        return Some(if op == b'+' { a + b } else { a - b });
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
    if e.is_empty() {
        return true;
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

        // Attribute extraction step (`@href`, `@*`) — apply predicates per context node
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

        // Text extraction step (`text()`) — traverse full axis, evaluate predicates per context node,
        // and deduplicate text nodes by `NodeId` so `//div//text()` never emits duplicate strings.
        if matches!(step.test, XPathNodeTest::Text) {
            let mut strs = Vec::new();
            let mut seen_text_ids = HashSet::new();
            for &nid in &current {
                let Some(nr) = tree.get(&nid) else { continue };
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
                    XPathAxis::Parent | XPathAxis::Ancestor | XPathAxis::AncestorOrSelf | XPathAxis::Attribute => {
                        Vec::new()
                    }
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
                    // Document order: all following siblings (and their descendants) of self and ancestors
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
                    // Reverse document order: nearest preceding nodes first (excluding ancestors)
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
                XPathAxis::Attribute => {}
            }

            // Apply predicates sequentially to this candidate axis set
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

fn eval_xpath_branch(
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
                    XPathValue::Str(_) => group_vals.push(v),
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
                XPathValue::Str(_) => None,
            })
            .collect();
        if node_ids.is_empty() {
            return Ok(Vec::new());
        }
        // Preserve leading `//` as descendant step when tail was `//...`
        let step_expr = if tail.starts_with("//") {
            format!(".{tail}")
        } else {
            rel_expr.to_string()
        };
        let (_, steps) = parse_xpath_steps(&step_expr)?;
        return eval_steps_from_nodes_d(tree, node_ids, &steps, depth + 1);
    }

    let (is_abs, steps) = parse_xpath_steps(trimmed)?;
    let start_id = if is_abs { tree.root().id } else { context_id };
    eval_steps_from_nodes_d(tree, vec![start_id], &steps, depth + 1)
}

#[cfg(feature = "python")]
fn eval_xpath<'py>(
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

// ---------------------------------------------------------------------------
// Regex (Linear-Time DFA w/ Bounded Cache), Delimiter Slicing & JSON Path
// ---------------------------------------------------------------------------
const REGEX_CACHE_LIMIT: usize = 128;

fn get_cached_regex(pattern: &str) -> Result<Regex, String> {
    static CACHE: OnceLock<Mutex<HashMap<String, Regex>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(re) = guard.get(pattern) {
            return Ok(re.clone());
        }
    }
    let compiled = Regex::new(pattern)
        .map_err(|e| format!("Invalid regex pattern '{pattern}': {e}"))?;
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= REGEX_CACHE_LIMIT {
        guard.clear();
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
                // Fallback to first matched optional group or full match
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
pub fn extract_re(text: &str, pattern: &str) -> PyResult<Vec<String>> {
    extract_re_pure(text, pattern).map_err(PyValueError::new_err)
}

#[cfg(feature = "python")]
#[pyfunction]
pub fn extract_re_first(text: &str, pattern: &str) -> PyResult<Option<String>> {
    extract_re_first_pure(text, pattern).map_err(PyValueError::new_err)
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

#[derive(Debug)]
enum JsonToken {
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

fn parse_json_path(path: &str) -> Result<Vec<JsonToken>, String> {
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
            i += 1; // consume ']'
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

fn eval_json_tokens(val: &Value, tokens: &[JsonToken]) -> Option<Value> {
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
fn node_to_json(node: &NodeRef<'_>) -> Value {
    let tag = node
        .node_name()
        .map(|s| s.to_string().to_ascii_lowercase())
        .unwrap_or_default();
    let mut attrs = serde_json::Map::new();
    for a in node.attrs() {
        attrs.insert(a.name.local.to_string(), Value::String(a.value.to_string()));
    }
    json!({
        "tag": tag,
        "text": node.text().to_string(),
        "own_text": node.immediate_text().to_string(),
        "html": node.inner_html().to_string(),
        "outer_html": node.html().to_string(),
        "attrs": Value::Object(attrs),
    })
}

#[allow(dead_code)]
fn eval_css_single_json(
    sel: &Selection<'_>,
    css_expr: &str,
    mode: &CssExtractMode,
    first_only: bool,
    out: &mut Vec<Value>,
) -> Result<(), String> {
    let matcher =
        Matcher::new(css_expr).map_err(|_| format!("Invalid CSS selector: '{css_expr}'"))?;
    let matched = sel.select_matcher(&matcher);
    for node in matched.nodes() {
        match mode {
            CssExtractMode::Elements => out.push(node_to_json(node)),
            CssExtractMode::Text => out.push(Value::String(node.text().to_string())),
            CssExtractMode::Attr(name) => {
                if let Some(val) = node.attr(name) {
                    out.push(Value::String(val.to_string()));
                } else {
                    continue;
                }
            }
        }
        if first_only {
            break;
        }
    }
    Ok(())
}

#[allow(dead_code)]
pub(crate) fn extract_css_json(
    html: &str,
    selector: &str,
    first_only: bool,
) -> Result<Vec<Value>, String> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return Err("Invalid CSS selector: ''".to_string());
    }
    let doc = Document::from(html);
    let root_sel = Selection::from(doc.root());
    let mut out = Vec::new();

    if !trimmed.contains("::text") && !trimmed.contains("::attr(") {
        eval_css_single_json(&root_sel, trimmed, &CssExtractMode::Elements, first_only, &mut out)?;
        return Ok(out);
    }

    let raw_branches = split_top_level(trimmed, ',');
    let parsed: Vec<(String, CssExtractMode)> = raw_branches
        .into_iter()
        .filter(|b| !b.is_empty())
        .map(|b| {
            let (base, mode) = split_css_pseudo(&b);
            (base.to_string(), mode)
        })
        .collect();
    if parsed.is_empty() {
        return Err(format!("Invalid CSS selector: '{trimmed}'"));
    }

    let first_mode = &parsed[0].1;
    if parsed.iter().all(|(_, m)| m == first_mode) {
        let combined = parsed
            .iter()
            .map(|(b, _)| b.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        eval_css_single_json(&root_sel, &combined, first_mode, first_only, &mut out)?;
        return Ok(out);
    }

    let combined = parsed
        .iter()
        .map(|(b, _)| b.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let combined_matcher = Matcher::new(&combined)
        .map_err(|_| format!("Invalid CSS selector: '{trimmed}'"))?;
    let mut branch_matchers: Vec<(Matcher, &CssExtractMode)> = Vec::with_capacity(parsed.len());
    for (base, mode) in &parsed {
        let m = Matcher::new(base)
            .map_err(|_| format!("Invalid CSS selector: '{base}'"))?;
        branch_matchers.push((m, mode));
    }
    for node in root_sel.select_matcher(&combined_matcher).nodes() {
        let node_sel = Selection::from(*node);
        for (bm, mode) in &branch_matchers {
            if !node_sel.is_matcher(bm) {
                continue;
            }
            match mode {
                CssExtractMode::Elements => out.push(node_to_json(node)),
                CssExtractMode::Text => out.push(Value::String(node.text().to_string())),
                CssExtractMode::Attr(name) => {
                    if let Some(val) = node.attr(name) {
                        out.push(Value::String(val.to_string()));
                    } else {
                        continue;
                    }
                }
            }
            if first_only {
                return Ok(out);
            }
            break;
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
pub fn parse_json(text: &str) -> PyResult<NativeJsonDoc> {
    let root: Value = serde_json::from_str(text)
        .map_err(|e| PyValueError::new_err(format!("Invalid JSON payload: {e}")))?;
    Ok(NativeJsonDoc {
        root: Arc::new(root),
    })
}

#[cfg(feature = "python")]
#[pymethods]
impl NativeJsonDoc {
    #[new]
    pub fn new(text: &str) -> PyResult<Self> {
        parse_json(text)
    }

    pub fn query(&self, py: Python<'_>, path: &str) -> PyResult<(bool, Py<PyAny>)> {
        let tokens = parse_json_path(path).map_err(PyValueError::new_err)?;
        match eval_json_tokens(&self.root, &tokens) {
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
    let tokens = parse_json_path(path).map_err(PyValueError::new_err)?;
    let root: Value = serde_json::from_str(text)
        .map_err(|e| PyValueError::new_err(format!("Invalid JSON payload: {e}")))?;
    match eval_json_tokens(&root, &tokens) {
        Some(v) => Ok((true, json_value_to_py(py, &v)?)),
        None => Ok((false, py.None())),
    }
}

// ---------------------------------------------------------------------------
// PyO3 Classes: HtmlDocument & Element (Send + Sync via Mutex confinement)
// ---------------------------------------------------------------------------
#[cfg(feature = "python")]
#[pyclass(name = "HtmlDocument")]
pub struct NativeDocument {
    doc: SharedDoc,
}

#[cfg(feature = "python")]
#[pyfunction]
pub fn parse_html(html: &str) -> NativeDocument {
    NativeDocument {
        doc: Arc::new(Mutex::new(SendDoc(Document::from(html)))),
    }
}

#[cfg(feature = "python")]
#[pymethods]
impl NativeDocument {
    #[new]
    pub fn new(html: &str) -> Self {
        parse_html(html)
    }

    pub fn css<'py>(&self, py: Python<'py>, selector: &str) -> PyResult<Vec<Py<PyAny>>> {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        let root_sel = Selection::from(guard.0.tree.root());
        run_css_on_selection(py, &self.doc, root_sel, selector, false)
    }

    #[pyo3(signature = (selector, default = None))]
    pub fn css_first<'py>(
        &self,
        py: Python<'py>,
        selector: &str,
        default: Option<Py<PyAny>>,
    ) -> PyResult<Option<Py<PyAny>>> {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        let root_sel = Selection::from(guard.0.tree.root());
        Ok(run_css_on_selection(py, &self.doc, root_sel, selector, true)?
            .into_iter()
            .next()
            .or(default))
    }

    pub fn select<'py>(&self, py: Python<'py>, selector: &str) -> PyResult<Vec<Py<PyAny>>> {
        self.css(py, selector)
    }

    #[pyo3(signature = (selector, default = None))]
    pub fn select_one<'py>(
        &self,
        py: Python<'py>,
        selector: &str,
        default: Option<Py<PyAny>>,
    ) -> PyResult<Option<Py<PyAny>>> {
        self.css_first(py, selector, default)
    }

    pub fn xpath<'py>(&self, py: Python<'py>, expr: &str) -> PyResult<Vec<Py<PyAny>>> {
        eval_xpath(py, &self.doc, None, expr, false)
    }

    #[pyo3(signature = (expr, default = None))]
    pub fn xpath_first<'py>(
        &self,
        py: Python<'py>,
        expr: &str,
        default: Option<Py<PyAny>>,
    ) -> PyResult<Option<Py<PyAny>>> {
        Ok(eval_xpath(py, &self.doc, None, expr, true)?
            .into_iter()
            .next()
            .or(default))
    }

    #[pyo3(signature = (query, default = None))]
    pub fn find<'py>(
        &self,
        py: Python<'py>,
        query: &str,
        default: Option<Py<PyAny>>,
    ) -> PyResult<Option<Py<PyAny>>> {
        let q = query.trim();
        if is_xpath_query(q) {
            self.xpath_first(py, q, default)
        } else {
            self.css_first(py, q, default)
        }
    }

    pub fn find_all<'py>(&self, py: Python<'py>, query: &str) -> PyResult<Vec<Py<PyAny>>> {
        let q = query.trim();
        if is_xpath_query(q) {
            self.xpath(py, q)
        } else {
            self.css(py, q)
        }
    }

    #[pyo3(name = "get_text", signature = (separator = " ", strip = true))]
    pub fn doc_get_text(&self, separator: &str, strip: bool) -> String {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        let root = guard.0.tree.root();
        let parts: Vec<String> = all_text_descendants(&root)
            .into_iter()
            .filter_map(|s| {
                if strip {
                    let t = s.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(t.to_string())
                    }
                } else {
                    Some(s)
                }
            })
            .collect();
        parts.join(separator)
    }

    #[getter(text)]
    pub fn prop_text(&self) -> String {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        guard.0.text().to_string()
    }

    #[getter]
    pub fn html(&self) -> String {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        guard.0.html().to_string()
    }

    pub fn __repr__(&self) -> String {
        "<HtmlDocument>".to_string()
    }
}

#[cfg(feature = "python")]
#[pyclass(name = "Element")]
pub struct NativeElement {
    doc: SharedDoc,
    id: NodeId,
}

#[cfg(feature = "python")]
#[pymethods]
impl NativeElement {
    #[getter]
    pub fn tag(&self) -> String {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .0
            .tree
            .get(&self.id)
            .and_then(|n| n.node_name())
            .map(|s| s.to_string().to_ascii_lowercase())
            .unwrap_or_default()
    }

    #[getter(text)]
    pub fn prop_text(&self) -> String {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .0
            .tree
            .get(&self.id)
            .map(|n| n.text().to_string())
            .unwrap_or_default()
    }

    #[getter]
    pub fn own_text(&self) -> String {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .0
            .tree
            .get(&self.id)
            .map(|n| direct_text_children(&n).join(""))
            .unwrap_or_default()
    }

    #[pyo3(name = "get_text", signature = (separator = " ", strip = true))]
    pub fn elem_get_text(&self, separator: &str, strip: bool) -> String {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        let Some(node) = guard.0.tree.get(&self.id) else {
            return String::new();
        };
        let parts: Vec<String> = all_text_descendants(&node)
            .into_iter()
            .filter_map(|s| {
                if strip {
                    let t = s.trim();
                    if t.is_empty() {
                        None
                    } else {
                        Some(t.to_string())
                    }
                } else {
                    Some(s)
                }
            })
            .collect();
        parts.join(separator)
    }

    #[getter]
    pub fn html(&self) -> String {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .0
            .tree
            .get(&self.id)
            .map(|n| n.inner_html().to_string())
            .unwrap_or_default()
    }

    #[getter]
    pub fn outer_html(&self) -> String {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .0
            .tree
            .get(&self.id)
            .map(|n| n.html().to_string())
            .unwrap_or_default()
    }

    #[getter]
    pub fn attrs(&self) -> HashMap<String, String> {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        let mut map = HashMap::new();
        if let Some(n) = guard.0.tree.get(&self.id) {
            for attr in n.attrs() {
                map.insert(attr.name.local.to_string(), attr.value.to_string());
            }
        }
        map
    }

    #[getter]
    pub fn attrib(&self) -> HashMap<String, String> {
        self.attrs()
    }

    #[pyo3(signature = (name, default = None))]
    pub fn attr(&self, name: &str, default: Option<String>) -> Option<String> {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .0
            .tree
            .get(&self.id)
            .and_then(|n| n.attr(name))
            .map(|v| v.to_string())
            .or(default)
    }

    #[getter]
    pub fn parent(&self) -> Option<NativeElement> {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        let node = guard.0.tree.get(&self.id)?;
        let p = node.parent()?;
        if p.is_element() {
            Some(NativeElement {
                doc: Arc::clone(&self.doc),
                id: p.id,
            })
        } else {
            None
        }
    }

    #[getter]
    pub fn children(&self) -> Vec<NativeElement> {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        let Some(node) = guard.0.tree.get(&self.id) else {
            return Vec::new();
        };
        node.children()
            .into_iter()
            .filter(|c| c.is_element())
            .map(|c| NativeElement {
                doc: Arc::clone(&self.doc),
                id: c.id,
            })
            .collect()
    }

    #[getter]
    pub fn next_sibling(&self) -> Option<NativeElement> {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        let mut cur = guard.0.tree.get(&self.id)?.next_sibling();
        while let Some(sib) = cur {
            if sib.is_element() {
                return Some(NativeElement {
                    doc: Arc::clone(&self.doc),
                    id: sib.id,
                });
            }
            cur = sib.next_sibling();
        }
        None
    }

    #[getter]
    pub fn prev_sibling(&self) -> Option<NativeElement> {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        let mut cur = guard.0.tree.get(&self.id)?.prev_sibling();
        while let Some(sib) = cur {
            if sib.is_element() {
                return Some(NativeElement {
                    doc: Arc::clone(&self.doc),
                    id: sib.id,
                });
            }
            cur = sib.prev_sibling();
        }
        None
    }

    #[getter]
    pub fn ancestors(&self) -> Vec<NativeElement> {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        let Some(node) = guard.0.tree.get(&self.id) else {
            return Vec::new();
        };
        node.ancestors(None)
            .into_iter()
            .filter(|a| a.is_element())
            .map(|a| NativeElement {
                doc: Arc::clone(&self.doc),
                id: a.id,
            })
            .collect()
    }

    pub fn css<'py>(&self, py: Python<'py>, selector: &str) -> PyResult<Vec<Py<PyAny>>> {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        let Some(node) = guard.0.tree.get(&self.id) else {
            return Ok(Vec::new());
        };
        run_css_on_selection(py, &self.doc, Selection::from(node), selector, false)
    }

    #[pyo3(signature = (selector, default = None))]
    pub fn css_first<'py>(
        &self,
        py: Python<'py>,
        selector: &str,
        default: Option<Py<PyAny>>,
    ) -> PyResult<Option<Py<PyAny>>> {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        let Some(node) = guard.0.tree.get(&self.id) else {
            return Ok(default);
        };
        Ok(
            run_css_on_selection(py, &self.doc, Selection::from(node), selector, true)?
                .into_iter()
                .next()
                .or(default),
        )
    }

    pub fn select<'py>(&self, py: Python<'py>, selector: &str) -> PyResult<Vec<Py<PyAny>>> {
        self.css(py, selector)
    }

    #[pyo3(signature = (selector, default = None))]
    pub fn select_one<'py>(
        &self,
        py: Python<'py>,
        selector: &str,
        default: Option<Py<PyAny>>,
    ) -> PyResult<Option<Py<PyAny>>> {
        self.css_first(py, selector, default)
    }

    pub fn xpath<'py>(&self, py: Python<'py>, expr: &str) -> PyResult<Vec<Py<PyAny>>> {
        eval_xpath(py, &self.doc, Some(self.id), expr, false)
    }

    #[pyo3(signature = (expr, default = None))]
    pub fn xpath_first<'py>(
        &self,
        py: Python<'py>,
        expr: &str,
        default: Option<Py<PyAny>>,
    ) -> PyResult<Option<Py<PyAny>>> {
        Ok(eval_xpath(py, &self.doc, Some(self.id), expr, true)?
            .into_iter()
            .next()
            .or(default))
    }

    #[pyo3(signature = (query, default = None))]
    pub fn find<'py>(
        &self,
        py: Python<'py>,
        query: &str,
        default: Option<Py<PyAny>>,
    ) -> PyResult<Option<Py<PyAny>>> {
        let q = query.trim();
        if is_xpath_query(q) {
            self.xpath_first(py, q, default)
        } else {
            self.css_first(py, q, default)
        }
    }

    pub fn find_all<'py>(&self, py: Python<'py>, query: &str) -> PyResult<Vec<Py<PyAny>>> {
        let q = query.trim();
        if is_xpath_query(q) {
            self.xpath(py, q)
        } else {
            self.css(py, q)
        }
    }

    pub fn re(&self, pattern: &str) -> PyResult<Vec<String>> {
        extract_re(&self.prop_text(), pattern)
    }

    #[pyo3(signature = (pattern, default = None))]
    pub fn re_first(&self, pattern: &str, default: Option<String>) -> PyResult<Option<String>> {
        Ok(extract_re_first(&self.prop_text(), pattern)?.or(default))
    }

    #[pyo3(signature = (left, right, default = None))]
    pub fn between(&self, left: &str, right: &str, default: Option<String>) -> Option<String> {
        extract_between(&self.prop_text(), left, right).or(default)
    }

    pub fn between_all(&self, left: &str, right: &str) -> Vec<String> {
        extract_between_all(&self.prop_text(), left, right)
    }

    pub fn __getitem__(&self, key: &str) -> PyResult<String> {
        self.attr(key, None)
            .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err(key.to_string()))
    }

    pub fn __contains__(&self, key: &str) -> bool {
        let guard = self.doc.lock().unwrap_or_else(|e| e.into_inner());
        guard.0.tree.get(&self.id).and_then(|n| n.attr(key)).is_some()
    }

    pub fn __str__(&self) -> String {
        self.prop_text()
    }

    pub fn __repr__(&self) -> String {
        let tag = self.tag();
        let id_attr = self
            .attr("id", None)
            .map(|v| format!(" id=\"{v}\""))
            .unwrap_or_default();
        let cls_attr = self
            .attr("class", None)
            .map(|v| format!(" class=\"{v}\""))
            .unwrap_or_default();
        format!("<Element <{tag}{id_attr}{cls_attr}>>")
    }
}

#[allow(dead_code)]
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
    // Only match XPath axis tokens outside quoted strings and CSS `[...]` attribute selectors.
    let bytes = q.as_bytes();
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
                // Require a non-identifier boundary before an XPath axis token and exclude
                // CSS pseudo-elements (`::text`, `::attr(`) so e.g. `div.parent::text` stays CSS.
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
                                    && after.get(4).is_none_or(|&c| {
                                        c.is_ascii_whitespace() || c == b','
                                    }));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xpath_vs_css_pseudo_routing() {
        assert!(!is_xpath_query("div.price::text"));
        assert!(!is_xpath_query("a.buy::attr(href)"));
        assert!(is_xpath_query("//div/a/@href"));
        assert!(is_xpath_query(".//span/text()"));
        assert!(is_xpath_query("(//div)[1]/@id"));
        assert!(is_xpath_query("following-sibling::span[1]"));
        assert!(is_xpath_query("following::h2[1]"));
        assert!(is_xpath_query("preceding::h2[1]"));
    }

    #[test]
    fn test_between_and_between_all_utf8() {
        let s = "Giá: 100₫ | Giá: 250₫ | Giá: 999₫";
        assert_eq!(extract_between(s, "Giá: ", "₫"), Some("100".to_string()));
        assert_eq!(
            extract_between_all(s, "Giá: ", "₫"),
            vec!["100".to_string(), "250".to_string(), "999".to_string()]
        );
        assert_eq!(extract_between_all(s, "NONE", "₫"), Vec::<String>::new());
    }

    #[test]
    fn test_json_path_filters_slices_and_recursive() {
        let raw = r#"{"meta":{"price":5},"items":[{"id":1,"name":"a","price":10,"ok":true},{"id":2,"name":"b","price":25,"ok":true},{"id":3,"name":"c","price":40,"ok":false}]}"#;
        let root: Value = serde_json::from_str(raw).unwrap();

        let toks = parse_json_path("items[?(@.price > 15 && @.ok == true)].name").unwrap();
        assert_eq!(
            eval_json_tokens(&root, &toks),
            Some(serde_json::json!(["b"]))
        );

        let toks_slice = parse_json_path("items[0:2].id").unwrap();
        assert_eq!(
            eval_json_tokens(&root, &toks_slice),
            Some(serde_json::json!([1, 2]))
        );

        let toks_rec = parse_json_path("$..price").unwrap();
        let mut prices: Vec<i64> = eval_json_tokens(&root, &toks_rec)
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_i64().unwrap())
            .collect();
        prices.sort();
        assert_eq!(prices, vec![5, 10, 25, 40]);
    }

    #[test]
    fn test_extraction_regression_fixes() {
        // 1. UTF-8 safe strip_func_call, 0-arg functions, and balanced parens
        assert_eq!(strip_func_call("string-length()", "string-length"), Some(""));
        assert_eq!(strip_func_call("not(@a) = not(@b)", "not"), None);
        assert_eq!(strip_func_call("đây_là_utf8()", "not"), None);
        assert_eq!(unquote_literal("'a', 'b'"), None);
        assert_eq!(unquote_literal("'hello'"), Some("hello".to_string()));

        // 2. CSS pseudo splitting & XPath axis routing inside quotes/brackets
        assert!(!is_xpath_query(r#"a[href*="descendant::"]"#));
        assert_eq!(
            split_css_pseudo(r#"div[data-x="a::text"]::attr(data-x)"#),
            (r#"div[data-x="a::text"]"#, CssExtractMode::Attr("data-x".to_string()))
        );

        // 3. XPath //@href, numeric equality, left-to-right arithmetic, count(//li), recursion guard
        let html = r#"<html><body><ul><li data-price="10.0">A</li><li data-price="20">B</li></ul><a href="/x">X</a><a href="/y">Y</a></body></html>"#;
        let doc = Document::from(html);
        let root_id = doc.tree.root().id;
        let to_strs = |expr: &str| -> Vec<String> {
            eval_xpath_branch(&doc.tree, root_id, expr)
                .unwrap()
                .into_iter()
                .filter_map(|v| match v {
                    XPathValue::Str(s) => Some(s),
                    XPathValue::Node(_) => None,
                })
                .collect()
        };
        assert_eq!(to_strs("//@href"), vec!["/x".to_string(), "/y".to_string()]);
        assert_eq!(to_strs("//li[@data-price = 10]/text()"), vec!["A".to_string()]);
        assert_eq!(to_strs("//li[10 - 3 - 6]/text()"), vec!["A".to_string()]);
        assert_eq!(to_strs("//a[count(//li) = 2]/@href"), vec!["/x".to_string(), "/y".to_string()]);
        let deep = format!("{}@href{}", "not(".repeat(80), ")".repeat(80));
        let _ = eval_xpath_branch(&doc.tree, root_id, &format!("//a[{deep}]"));

        // 4. JSONPath isize::MIN, != on missing key, exact 64-bit int comparison, $..*
        let raw = r#"{"big":9007199254740993,"items":[{"id":1,"tag":"x"},{"id":2}]}"#;
        let root: Value = serde_json::from_str(raw).unwrap();
        let t_big = parse_json_path("$[?(@.big == 9007199254740992)]").unwrap();
        assert!(eval_json_tokens(&root, &t_big).is_none() || eval_json_tokens(&root, &t_big) == Some(serde_json::json!([])));
        let t_neq = parse_json_path("items[?(@.tag != 'x')].id").unwrap();
        assert_eq!(eval_json_tokens(&root, &t_neq), Some(serde_json::json!([2])));
        let t_min = parse_json_path("items[-9223372036854775808]").unwrap();
        assert_eq!(eval_json_tokens(&root, &t_min), None);
        let t_wild = parse_json_path("items..*").unwrap();
        assert!(eval_json_tokens(&root, &t_wild).is_some());
    }

    #[test]
    fn test_second_pass_extraction_regressions() {
        // 1. Multi-byte UTF-8 CSS queries must never panic in is_xpath_query
        assert!(!is_xpath_query("div.café"));
        assert!(!is_xpath_query("p:contains(Giá)"));
        assert!(is_xpath_query("following-sibling::div.café"));

        // 2. Per-node positional text() and axis traversal for text()
        let html = r#"<html><body><div>First<span>x</span>Second</div><div>Third</div><p><b>Label:</b> value</p><a>No href</a><a href="">Empty</a><a href="/ok">Ok</a></body></html>"#;
        let doc = Document::from(html);
        let root_id = doc.tree.root().id;
        let to_strs = |expr: &str| -> Vec<String> {
            eval_xpath_branch(&doc.tree, root_id, expr)
                .unwrap()
                .into_iter()
                .filter_map(|v| match v {
                    XPathValue::Str(s) => Some(s),
                    XPathValue::Node(_) => None,
                })
                .collect()
        };
        assert_eq!(
            to_strs("//div/text()[1]"),
            vec!["First".to_string(), "Third".to_string()]
        );
        assert_eq!(
            to_strs("//b/following-sibling::text()"),
            vec![" value".to_string()]
        );

        // 3. Missing @href comparisons follow XPath 1.0 §3.4 (empty node-set -> false)
        assert_eq!(to_strs("//a[@href = '']/text()"), vec!["Empty".to_string()]);
        assert_eq!(to_strs("//a[@href != 'foo']/text()"), vec!["Empty".to_string(), "Ok".to_string()]);

        // 4. Deep recursion cycles capped cleanly without stack overflow
        let nested_parens = format!("//a[{}1{}]", "(".repeat(90), ")".repeat(90));
        assert!(eval_xpath_branch(&doc.tree, root_id, &nested_parens).is_ok());

        let nested_pred = format!(
            "//a{}",
            "[self::a".repeat(80) + &"]".repeat(80)
        );
        assert!(eval_xpath_branch(&doc.tree, root_id, &nested_pred).is_ok());

        // 5. JSONPath u64 > i64::MAX exact comparison (no f64 precision loss)
        let big_json: Value = serde_json::from_str(
            r#"{"rows":[{"id":18446744073709551614},{"id":18446744073709551615}]}"#,
        )
        .unwrap();
        let t_u64 = parse_json_path("rows[?(@.id == 18446744073709551615)].id").unwrap();
        assert_eq!(
            eval_json_tokens(&big_json, &t_u64),
            Some(serde_json::json!([18446744073709551615u64]))
        );
    }

    #[test]
    fn test_third_pass_extraction_regressions() {
        // 1. XPath existential multi-node predicates, direct text(), normalize-space(), [@*], ..[@id]
        let html = r#"<html><body>
            <div class="card"><span>Tag1</span><span>Sale</span></div>
            <ul id="prices"><li>10</li><li>50</li></ul>
            <div id="mix">foo<span>inner</span>bar</div>
            <div id="nested"><span>only-child</span></div>
            <div id="ws">   </div><div id="ok">Hello</div>
            <div data-x="NaN">NaNVal</div><div data-x="infinity">InfVal</div>
            <div><div id="d2"><p>hi</p></div></div>
            <a href="http://a">A</a><a href="https://b">B</a>
        </body></html>"#;
        let doc = Document::from(html);
        let root_id = doc.tree.root().id;
        let to_strs = |expr: &str| -> Vec<String> {
            eval_xpath_branch(&doc.tree, root_id, expr)
                .unwrap()
                .into_iter()
                .filter_map(|v| match v {
                    XPathValue::Str(s) => Some(s),
                    XPathValue::Node(_) => None,
                })
                .collect()
        };
        assert_eq!(to_strs("//div[span = 'Sale']/@class"), vec!["card".to_string()]);
        assert_eq!(to_strs("//ul[li > 20]/@id"), vec!["prices".to_string()]);
        assert_eq!(to_strs("//div[text() = 'foo']/@id"), vec!["mix".to_string()]);
        assert_eq!(to_strs("//div[text() = 'bar']/@id"), vec!["mix".to_string()]);
        assert!(to_strs("//div[text() = 'only-child']/@id").is_empty());
        assert_eq!(to_strs("//div[@id='ws' or @id='ok'][normalize-space()]/@id"), vec!["ok".to_string()]);
        assert_eq!(to_strs("//div[@id='mix']/text()[contains(., 'bar')]"), vec!["bar".to_string()]);
        assert_eq!(to_strs("//a/@href[starts-with(., 'https')]"), vec!["https://b".to_string()]);
        assert_eq!(to_strs("//div[@id='d2']//text()"), vec!["hi".to_string()]);
        assert_eq!(to_strs("//div//p/..[@id='d2']/@id"), vec!["d2".to_string()]);
        assert!(to_strs("//div[@id='ok' and @*]/@id") == vec!["ok".to_string()]);
        assert_eq!(to_strs("//div[@data-x != 1]/text()"), vec!["NaNVal".to_string(), "InfVal".to_string()]);
        assert!(to_strs("//div[@data-x > 100]/text()").is_empty());
        assert!(to_strs("//div[or]/@id").is_empty());

        // 2. is_xpath_query preserves CSS selectors whose class/tag ends with an axis name
        assert!(!is_xpath_query("div.parent::text"));
        assert!(!is_xpath_query("span.self::text"));
        assert!(!is_xpath_query("li.child::attr(data-id)"));

        // 3. CSS backslash-escaped quotes & mixed-mode DOM order
        let css_html = r#"<a title='a"b,c' href="/1">Link</a><h1>Head</h1>"#;
        let mixed = extract_css_json(css_html, "h1::text, a::attr(href)", true).unwrap();
        assert_eq!(mixed, vec![serde_json::json!("/1")]);

        // 4. JSONPath escaped quotes, $..[index]/$..[filter], exact 64-bit relational comparison
        let jp: Value = serde_json::from_str(
            r#"{"a\"b": 7, "arr": [10, 20], "rows": [{"id": 9007199254740992, "p": 5}, {"id": 9007199254740993, "p": 25}]}"#,
        )
        .unwrap();
        let t_esc = parse_json_path(r#"$["a\"b"]"#).unwrap();
        assert_eq!(eval_json_tokens(&jp, &t_esc), Some(serde_json::json!(7)));
        let t_rec_idx = parse_json_path("$..[0]").unwrap();
        assert!(eval_json_tokens(&jp, &t_rec_idx)
            .unwrap()
            .as_array()
            .unwrap()
            .contains(&serde_json::json!(10)));
        let t_rec_f = parse_json_path("$..[?(@.p > 10)].p").unwrap();
        assert_eq!(eval_json_tokens(&jp, &t_rec_f), Some(serde_json::json!([25])));
        let t_rel64 = parse_json_path("rows[?(@.id > 9007199254740992)].id").unwrap();
        assert_eq!(
            eval_json_tokens(&jp, &t_rel64),
            Some(serde_json::json!([9007199254740993i64]))
        );
    }
}
