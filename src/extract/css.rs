// Language: Rust 2021 | File: src/extract/css.rs | Target: HTML5 CSS3 selector preprocessing & Scrapy pseudo-element extraction
use dom_query::{Document, Matcher, Selection};
#[cfg(feature = "python")]
use pyo3::exceptions::PyValueError;
#[cfg(feature = "python")]
use pyo3::prelude::*;
use serde_json::Value;
#[cfg(feature = "python")]
use std::sync::Arc;

use super::{node_to_json, split_top_level, unquote_literal};
#[cfg(feature = "python")]
use super::{NativeElement, SharedDoc};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CssExtractMode {
    Elements,
    Text,
    DirectText,
    Attr(String),
}

/// Auto-quote unquoted text arguments inside `:contains(...)`, `:has-text(...)`, and
/// `:contains-own(...)` pseudo-classes (e.g. `p:contains(Giá)` -> `p:contains("Giá")`)
/// so jQuery/BeautifulSoup/Playwright-style selectors work seamlessly alongside CSS3 syntax.
pub(crate) fn normalize_css_selector(raw: &str) -> String {
    const TEXT_PSEUDOS: &[&str] = &[":contains-own(", ":contains(", ":has-text("];
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len() + 8);
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut bracket = 0i32;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                let ch_len = raw[i + 1..].chars().next().map_or(1, char::len_utf8);
                out.push_str(&raw[i..i + 1 + ch_len]);
                i += 1 + ch_len;
                continue;
            }
            if b == q {
                quote = None;
            }
            let ch_len = raw[i..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&raw[i..i + ch_len]);
            i += ch_len;
            continue;
        }

        if b == b'"' || b == b'\'' {
            quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'[' {
            bracket += 1;
            out.push('[');
            i += 1;
            continue;
        }
        if b == b']' {
            bracket = (bracket - 1).max(0);
            out.push(']');
            i += 1;
            continue;
        }

        if b == b':' && bracket == 0 {
            // Skip `::` pseudo-elements
            if i + 1 < bytes.len() && bytes[i + 1] == b':' {
                out.push_str("::");
                i += 2;
                continue;
            }
            let mut matched_pseudo: Option<&str> = None;
            for &p in TEXT_PSEUDOS {
                if bytes.len() - i >= p.len() && bytes[i..i + p.len()].eq_ignore_ascii_case(p.as_bytes()) {
                    matched_pseudo = Some(p);
                    break;
                }
            }
            if let Some(p) = matched_pseudo {
                let arg_start = i + p.len();
                let mut j = arg_start;
                let mut pdepth = 1i32;
                let mut iq: Option<u8> = None;
                while j < bytes.len() && pdepth > 0 {
                    let jb = bytes[j];
                    if let Some(q) = iq {
                        if jb == b'\\' && j + 1 < bytes.len() {
                            j += 2;
                            continue;
                        }
                        if jb == q {
                            iq = None;
                        }
                    } else {
                        match jb {
                            b'"' | b'\'' => iq = Some(jb),
                            b'(' => pdepth += 1,
                            b')' => pdepth -= 1,
                            _ => {}
                        }
                    }
                    j += 1;
                }
                if pdepth == 0 {
                    let arg = raw[arg_start..j - 1].trim();
                    out.push_str(&raw[i..arg_start]);
                    let already_quoted = arg.len() >= 2
                        && ((arg.starts_with('"') && arg.ends_with('"'))
                            || (arg.starts_with('\'') && arg.ends_with('\'')));
                    if !arg.is_empty() && !already_quoted {
                        out.push('"');
                        for ch in arg.chars() {
                            if ch == '"' || ch == '\\' {
                                out.push('\\');
                            }
                            out.push(ch);
                        }
                        out.push('"');
                    } else {
                        out.push_str(arg);
                    }
                    out.push(')');
                    i = j;
                    continue;
                }
            }
        }

        let ch_len = raw[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&raw[i..i + ch_len]);
        i += ch_len;
    }

    out
}

pub(crate) fn split_css_pseudo(raw: &str) -> (&str, CssExtractMode) {
    let trimmed = raw.trim();
    // Only split `::text`, `::direct-text`, `::own-text`, or `::attr(...)` at quote/bracket/paren depth 0.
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
        if tail == "::direct-text" || tail == "::own-text" {
            let base = trimmed[..idx].trim();
            return (if base.is_empty() { "*" } else { base }, CssExtractMode::DirectText);
        }
        if let Some(rest) = tail.strip_prefix("::attr(") {
            if let Some(inner) = rest.strip_suffix(')') {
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

fn has_extract_pseudo(s: &str) -> bool {
    s.contains("::text")
        || s.contains("::direct-text")
        || s.contains("::own-text")
        || s.contains("::attr(")
        || s.contains(":contains-own(")
        || s.to_ascii_lowercase().contains(":contains-own(")
}

/// Extract `:contains-own(...)` filters on the final compound selector of a single CSS branch
/// (after the last top-level combinator ` `, `>`, `+`, `~`). Leaves any `:contains-own(...)`
/// inside earlier ancestor/sibling combinators untouched so `Matcher::new` rejects unsupported
/// positions cleanly rather than returning inaccurate matches.
fn extract_contains_own_filters(branch: &str) -> (String, Vec<String>) {
    let norm = normalize_css_selector(branch);
    let bytes = norm.as_bytes();
    let mut quote: Option<u8> = None;
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut last_comb_end = 0usize;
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
            b'"' | b'\'' => quote = Some(b),
            b'(' => paren += 1,
            b')' => paren = (paren - 1).max(0),
            b'[' => bracket += 1,
            b']' => bracket = (bracket - 1).max(0),
            b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'+' | b'~' if paren == 0 && bracket == 0 => {
                last_comb_end = i + 1;
            }
            _ => {}
        }
        i += 1;
    }

    let prefix = &norm[..last_comb_end];
    let tail = &norm[last_comb_end..];
    let tb = tail.as_bytes();
    let mut clean_tail = String::with_capacity(tail.len());
    let mut needles = Vec::new();
    let mut ti = 0usize;
    let mut tq: Option<u8> = None;
    let mut tbr = 0i32;
    let mut tp = 0i32;
    const NEEDLE_PREFIX: &[u8] = b":contains-own(";

    while ti < tb.len() {
        let b = tb[ti];
        if let Some(q) = tq {
            if b == b'\\' && ti + 1 < tb.len() {
                let ch_len = tail[ti + 1..].chars().next().map_or(1, char::len_utf8);
                clean_tail.push_str(&tail[ti..ti + 1 + ch_len]);
                ti += 1 + ch_len;
                continue;
            }
            if b == q {
                tq = None;
            }
            let ch_len = tail[ti..].chars().next().map_or(1, char::len_utf8);
            clean_tail.push_str(&tail[ti..ti + ch_len]);
            ti += ch_len;
            continue;
        }
        if b == b'"' || b == b'\'' {
            tq = Some(b);
            clean_tail.push(b as char);
            ti += 1;
            continue;
        }
        if b == b'[' {
            tbr += 1;
            clean_tail.push('[');
            ti += 1;
            continue;
        }
        if b == b']' {
            tbr = (tbr - 1).max(0);
            clean_tail.push(']');
            ti += 1;
            continue;
        }
        if b == b'(' {
            tp += 1;
            clean_tail.push('(');
            ti += 1;
            continue;
        }
        if b == b')' {
            tp = (tp - 1).max(0);
            clean_tail.push(')');
            ti += 1;
            continue;
        }
        if tbr == 0
            && tp == 0
            && tb.len() - ti >= NEEDLE_PREFIX.len()
            && tb[ti..ti + NEEDLE_PREFIX.len()].eq_ignore_ascii_case(NEEDLE_PREFIX)
        {
            let arg_start = ti + NEEDLE_PREFIX.len();
            let mut j = arg_start;
            let mut depth = 1i32;
            let mut iq: Option<u8> = None;
            while j < tb.len() && depth > 0 {
                let jb = tb[j];
                if let Some(q) = iq {
                    if jb == b'\\' && j + 1 < tb.len() {
                        j += 2;
                        continue;
                    }
                    if jb == q {
                        iq = None;
                    }
                } else {
                    match jb {
                        b'"' | b'\'' => iq = Some(jb),
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                }
                j += 1;
            }
            if depth == 0 {
                let raw_arg = tail[arg_start..j - 1].trim();
                let needle = unquote_literal(raw_arg).unwrap_or_else(|| raw_arg.to_string());
                needles.push(needle);
                ti = j;
                continue;
            }
        }
        let ch_len = tail[ti..].chars().next().map_or(1, char::len_utf8);
        clean_tail.push_str(&tail[ti..ti + ch_len]);
        ti += ch_len;
    }

    if needles.is_empty() {
        return (norm, needles);
    }
    let final_tail = if clean_tail.trim().is_empty() {
        "*"
    } else {
        clean_tail.as_str()
    };
    (format!("{prefix}{final_tail}"), needles)
}

#[cfg(feature = "python")]
#[allow(clippy::too_many_arguments)]
fn eval_css_single<'py>(
    py: Python<'py>,
    doc: &SharedDoc,
    sel: &Selection<'_>,
    css_expr: &str,
    mode: &CssExtractMode,
    own_filters: &[String],
    first_only: bool,
    out: &mut Vec<Py<PyAny>>,
) -> PyResult<()> {
    let norm = normalize_css_selector(css_expr);
    let matcher = Matcher::new(&norm)
        .map_err(|_| PyValueError::new_err(format!("Invalid CSS selector: '{css_expr}'")))?;
    let matched = sel.select_matcher(&matcher);
    for node in matched.nodes() {
        if !own_filters.is_empty() {
            let imm = node.immediate_text();
            if !own_filters.iter().all(|needle| imm.contains(needle.as_str())) {
                continue;
            }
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
            CssExtractMode::DirectText => {
                out.push(
                    node.immediate_text()
                        .to_string()
                        .into_pyobject(py)?
                        .into_any()
                        .unbind(),
                );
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
pub(crate) fn run_css_on_selection<'py>(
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

    if !has_extract_pseudo(trimmed) {
        eval_css_single(py, doc, &sel, trimmed, &CssExtractMode::Elements, &[], first_only, &mut out)?;
        return Ok(out);
    }

    let raw_branches = split_top_level(trimmed, ',');
    let parsed: Vec<(String, CssExtractMode, Vec<String>)> = raw_branches
        .into_iter()
        .filter(|b| !b.is_empty())
        .map(|b| {
            let (base, mode) = split_css_pseudo(&b);
            let (clean_base, own_filters) = extract_contains_own_filters(base);
            (clean_base, mode, own_filters)
        })
        .collect();
    if parsed.is_empty() {
        return Err(PyValueError::new_err(format!("Invalid CSS selector: '{trimmed}'")));
    }

    let first_mode = &parsed[0].1;
    if parsed.len() == 1 || (parsed.iter().all(|(_, m, f)| m == first_mode && f.is_empty())) {
        let combined = parsed
            .iter()
            .map(|(b, _, _)| b.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        eval_css_single(py, doc, &sel, &combined, first_mode, &parsed[0].2, first_only, &mut out)?;
        return Ok(out);
    }

    let combined = parsed
        .iter()
        .map(|(b, _, _)| b.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let combined_matcher = Matcher::new(&combined)
        .map_err(|_| PyValueError::new_err(format!("Invalid CSS selector: '{trimmed}'")))?;
    let mut branch_matchers: Vec<(Matcher, &CssExtractMode, &[String])> = Vec::with_capacity(parsed.len());
    for (base, mode, filters) in &parsed {
        let m = Matcher::new(base)
            .map_err(|_| PyValueError::new_err(format!("Invalid CSS selector: '{base}'")))?;
        branch_matchers.push((m, mode, filters.as_slice()));
    }
    for node in sel.select_matcher(&combined_matcher).nodes() {
        let node_sel = Selection::from(*node);
        for (bm, mode, own_filters) in &branch_matchers {
            if !node_sel.is_matcher(bm) {
                continue;
            }
            if !own_filters.is_empty() {
                let imm = node.immediate_text();
                if !own_filters.iter().all(|needle| imm.contains(needle.as_str())) {
                    continue;
                }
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
                CssExtractMode::DirectText => {
                    out.push(
                        node.immediate_text()
                            .to_string()
                            .into_pyobject(py)?
                            .into_any()
                            .unbind(),
                    );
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

#[allow(dead_code)]
fn eval_css_single_json(
    sel: &Selection<'_>,
    css_expr: &str,
    mode: &CssExtractMode,
    own_filters: &[String],
    first_only: bool,
    out: &mut Vec<Value>,
) -> Result<(), String> {
    let norm = normalize_css_selector(css_expr);
    let matcher =
        Matcher::new(&norm).map_err(|_| format!("Invalid CSS selector: '{css_expr}'"))?;
    let matched = sel.select_matcher(&matcher);
    for node in matched.nodes() {
        if !own_filters.is_empty() {
            let imm = node.immediate_text();
            if !own_filters.iter().all(|needle| imm.contains(needle.as_str())) {
                continue;
            }
        }
        match mode {
            CssExtractMode::Elements => out.push(node_to_json(node)),
            CssExtractMode::Text => out.push(Value::String(node.text().to_string())),
            CssExtractMode::DirectText => {
                out.push(Value::String(node.immediate_text().to_string()))
            }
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

    if !has_extract_pseudo(trimmed) {
        eval_css_single_json(&root_sel, trimmed, &CssExtractMode::Elements, &[], first_only, &mut out)?;
        return Ok(out);
    }

    let raw_branches = split_top_level(trimmed, ',');
    let parsed: Vec<(String, CssExtractMode, Vec<String>)> = raw_branches
        .into_iter()
        .filter(|b| !b.is_empty())
        .map(|b| {
            let (base, mode) = split_css_pseudo(&b);
            let (clean_base, own_filters) = extract_contains_own_filters(base);
            (clean_base, mode, own_filters)
        })
        .collect();
    if parsed.is_empty() {
        return Err(format!("Invalid CSS selector: '{trimmed}'"));
    }

    let first_mode = &parsed[0].1;
    if parsed.len() == 1 || parsed.iter().all(|(_, m, f)| m == first_mode && f.is_empty()) {
        let combined = parsed
            .iter()
            .map(|(b, _, _)| b.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        eval_css_single_json(&root_sel, &combined, first_mode, &parsed[0].2, first_only, &mut out)?;
        return Ok(out);
    }

    let combined = parsed
        .iter()
        .map(|(b, _, _)| b.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let combined_matcher = Matcher::new(&combined)
        .map_err(|_| format!("Invalid CSS selector: '{trimmed}'"))?;
    let mut branch_matchers: Vec<(Matcher, &CssExtractMode, &[String])> = Vec::with_capacity(parsed.len());
    for (base, mode, filters) in &parsed {
        let m = Matcher::new(base)
            .map_err(|_| format!("Invalid CSS selector: '{base}'"))?;
        branch_matchers.push((m, mode, filters.as_slice()));
    }
    for node in root_sel.select_matcher(&combined_matcher).nodes() {
        let node_sel = Selection::from(*node);
        for (bm, mode, own_filters) in &branch_matchers {
            if !node_sel.is_matcher(bm) {
                continue;
            }
            if !own_filters.is_empty() {
                let imm = node.immediate_text();
                if !own_filters.iter().all(|needle| imm.contains(needle.as_str())) {
                    continue;
                }
            }
            match mode {
                CssExtractMode::Elements => out.push(node_to_json(node)),
                CssExtractMode::Text => out.push(Value::String(node.text().to_string())),
                CssExtractMode::DirectText => {
                    out.push(Value::String(node.immediate_text().to_string()))
                }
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
