// Language: Rust 2021 | File: src/extract.rs | Target: Pure Rust HTML5 CSS3, XPath 1.0, JSON Path & DFA Regex Extraction Engine
//! Zero-Python-dependency extraction layer embedded directly in `http_tls._core`:
//! - `css`: WHATWG HTML5 DOM CSS3 selectors (`:has()`, `:contains()`, `:has-text()`, `:contains-own()`, `::text`, `::direct-text`, `::own-text`, `::attr(name)`) via `dom_query` (`html5ever`)
//! - `xpath`: Native Rust XPath 1.0 evaluator walking `dom_query::NodeRef` directly (axes, predicates, scalar/node functions, `*`/`div`/`mod`, unions)
//! - `jsonpath`: Linear-time DFA regex extraction (`re`, `re_first`), delimiter slicing (`between`), and JSONPath (`json_path`) via `regex` & `serde_json`

mod css;
mod jsonpath;
mod xpath;

#[cfg(feature = "python")]
use dom_query::{Document, NodeId, Selection};
use dom_query::NodeRef;
#[cfg(feature = "python")]
use pyo3::prelude::*;
use serde_json::{json, Value};
#[cfg(feature = "python")]
use std::collections::HashMap;
#[cfg(feature = "python")]
use std::sync::{Arc, Mutex};

#[cfg(feature = "python")]
use css::run_css_on_selection;
#[cfg(feature = "python")]
use xpath::eval_xpath;

#[allow(unused_imports)]
pub(crate) use css::extract_css_json;
#[allow(unused_imports)]
pub(crate) use jsonpath::{extract_json_path_val, extract_re_first_pure, extract_re_pure};
#[allow(unused_imports)]
pub use jsonpath::{extract_between, extract_between_all};
#[cfg(feature = "python")]
pub use jsonpath::{extract_json_path, extract_re, extract_re_first, parse_json, NativeJsonDoc};
#[allow(unused_imports)]
pub(crate) use xpath::extract_xpath_json;
#[allow(unused_imports)]
pub use xpath::is_xpath_query;

pub(crate) const MAX_EXPR_DEPTH: usize = 64;

/// Thread-safe confinement wrapper around `dom_query::Document`.
///
/// # Safety
/// Every read/traversal of the inner `Document` (including its non-atomic `StrTendril`
/// and `RefCell` internals) occurs strictly while holding the enclosing `Mutex`, and
/// zero `NodeRef`/`Tendril` references ever escape the lock guard (PyO3 methods return
/// only owned `String`s, `HashMap<String, String>`, and `NodeId` values). `Arc`
/// guarantees exclusive drop on whichever thread releases the final reference.
#[cfg(feature = "python")]
pub(crate) struct SendDoc(pub(crate) Document);
#[cfg(feature = "python")]
unsafe impl Send for SendDoc {}

#[cfg(feature = "python")]
pub(crate) type SharedDoc = Arc<Mutex<SendDoc>>;

// ---------------------------------------------------------------------------
// Shared Expression & DOM Helpers used across css / xpath / jsonpath
// ---------------------------------------------------------------------------
pub(crate) fn split_top_level(s: &str, sep: char) -> Vec<String> {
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

pub(crate) fn split_top_level_keyword(s: &str, kw: &str) -> Vec<String> {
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

pub(crate) fn find_top_level_op(s: &str, op: &str) -> Option<usize> {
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

pub(crate) fn unquote_literal(s: &str) -> Option<String> {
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

pub(crate) fn strip_func_call<'a>(expr: &'a str, name: &str) -> Option<&'a str> {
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

pub(crate) fn unwrap_outer_parens(s: &str) -> &str {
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

#[allow(dead_code)]
pub(crate) fn node_to_json(node: &NodeRef<'_>) -> Value {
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

#[cfg(feature = "python")]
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
pub fn parse_html(py: Python<'_>, html: &str) -> NativeDocument {
    let doc = py.allow_threads(|| SendDoc(Document::from(html)));
    NativeDocument {
        doc: Arc::new(Mutex::new(doc)),
    }
}

#[cfg(feature = "python")]
#[pymethods]
impl NativeDocument {
    #[new]
    pub fn new(py: Python<'_>, html: &str) -> Self {
        parse_html(py, html)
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
    pub(crate) doc: SharedDoc,
    pub(crate) id: NodeId,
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

    pub fn re(&self, py: Python<'_>, pattern: &str) -> PyResult<Vec<String>> {
        let text = self.prop_text();
        extract_re(py, &text, pattern)
    }

    #[pyo3(signature = (pattern, default = None))]
    pub fn re_first(
        &self,
        py: Python<'_>,
        pattern: &str,
        default: Option<String>,
    ) -> PyResult<Option<String>> {
        let text = self.prop_text();
        Ok(extract_re_first(py, &text, pattern)?.or(default))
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

#[cfg(test)]
mod tests {
    use super::css::{normalize_css_selector, split_css_pseudo, CssExtractMode};
    use super::jsonpath::{eval_json_tokens, parse_json_path};
    use super::xpath::{eval_xpath_branch, XPathValue};
    use super::*;
    use dom_query::Document;

    #[test]
    fn test_xpath_vs_css_pseudo_routing() {
        assert!(!is_xpath_query("div.price::text"));
        assert!(!is_xpath_query("div.price::direct-text"));
        assert!(!is_xpath_query("div.price::own-text"));
        assert!(!is_xpath_query("a.buy::attr(href)"));
        assert!(is_xpath_query("//div/a/@href"));
        assert!(is_xpath_query(".//span/text()"));
        assert!(is_xpath_query("(//div)[1]/@id"));
        assert!(is_xpath_query("following-sibling::span[1]"));
        assert!(is_xpath_query("following::h2[1]"));
        assert!(is_xpath_query("preceding::h2[1]"));
        assert!(is_xpath_query("normalize-space(//h1)"));
        assert!(is_xpath_query("count(//li)"));
        assert!(is_xpath_query("id('main')/p"));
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
        assert_eq!(strip_func_call("string-length()", "string-length"), Some(""));
        assert_eq!(strip_func_call("not(@a) = not(@b)", "not"), None);
        assert_eq!(strip_func_call("đây_là_utf8()", "not"), None);
        assert_eq!(unquote_literal("'a', 'b'"), None);
        assert_eq!(unquote_literal("'hello'"), Some("hello".to_string()));

        assert!(!is_xpath_query(r#"a[href*="descendant::"]"#));
        assert_eq!(
            split_css_pseudo(r#"div[data-x="a::text"]::attr(data-x)"#),
            (
                r#"div[data-x="a::text"]"#,
                CssExtractMode::Attr("data-x".to_string())
            )
        );

        let html = r#"<html><body><ul><li data-price="10.0">A</li><li data-price="20">B</li></ul><a href="/x">X</a><a href="/y">Y</a></body></html>"#;
        let doc = Document::from(html);
        let root_id = doc.tree.root().id;
        let to_strs = |expr: &str| -> Vec<String> {
            eval_xpath_branch(&doc.tree, root_id, expr)
                .unwrap()
                .into_iter()
                .filter_map(|v| match v {
                    XPathValue::Str(s) => Some(s),
                    _ => None,
                })
                .collect()
        };
        assert_eq!(to_strs("//@href"), vec!["/x".to_string(), "/y".to_string()]);
        assert_eq!(
            to_strs("//li[@data-price = 10]/text()"),
            vec!["A".to_string()]
        );
        assert_eq!(to_strs("//li[10 - 3 - 6]/text()"), vec!["A".to_string()]);
        assert_eq!(
            to_strs("//a[count(//li) = 2]/@href"),
            vec!["/x".to_string(), "/y".to_string()]
        );
        let deep = format!("{}@href{}", "not(".repeat(80), ")".repeat(80));
        let _ = eval_xpath_branch(&doc.tree, root_id, &format!("//a[{deep}]"));

        let raw = r#"{"big":9007199254740993,"items":[{"id":1,"tag":"x"},{"id":2}]}"#;
        let root: Value = serde_json::from_str(raw).unwrap();
        let t_big = parse_json_path("$[?(@.big == 9007199254740992)]").unwrap();
        assert!(
            eval_json_tokens(&root, &t_big).is_none()
                || eval_json_tokens(&root, &t_big) == Some(serde_json::json!([]))
        );
        let t_neq = parse_json_path("items[?(@.tag != 'x')].id").unwrap();
        assert_eq!(
            eval_json_tokens(&root, &t_neq),
            Some(serde_json::json!([2]))
        );
        let t_min = parse_json_path("items[-9223372036854775808]").unwrap();
        assert_eq!(eval_json_tokens(&root, &t_min), None);
        let t_wild = parse_json_path("items..*").unwrap();
        assert!(eval_json_tokens(&root, &t_wild).is_some());
    }

    #[test]
    fn test_second_pass_extraction_regressions() {
        assert!(!is_xpath_query("div.café"));
        assert!(!is_xpath_query("p:contains(Giá)"));
        assert!(is_xpath_query("following-sibling::div.café"));

        let html = r#"<html><body><div>First<span>x</span>Second</div><div>Third</div><p><b>Label:</b> value</p><a>No href</a><a href="">Empty</a><a href="/ok">Ok</a></body></html>"#;
        let doc = Document::from(html);
        let root_id = doc.tree.root().id;
        let to_strs = |expr: &str| -> Vec<String> {
            eval_xpath_branch(&doc.tree, root_id, expr)
                .unwrap()
                .into_iter()
                .filter_map(|v| match v {
                    XPathValue::Str(s) => Some(s),
                    _ => None,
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

        assert_eq!(
            to_strs("//a[@href = '']/text()"),
            vec!["Empty".to_string()]
        );
        assert_eq!(
            to_strs("//a[@href != 'foo']/text()"),
            vec!["Empty".to_string(), "Ok".to_string()]
        );

        let nested_parens = format!("//a[{}1{}]", "(".repeat(90), ")".repeat(90));
        assert!(eval_xpath_branch(&doc.tree, root_id, &nested_parens).is_ok());

        let nested_pred = format!("//a{}", "[self::a".repeat(80) + &"]".repeat(80));
        assert!(eval_xpath_branch(&doc.tree, root_id, &nested_pred).is_ok());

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
                    _ => None,
                })
                .collect()
        };
        assert_eq!(
            to_strs("//div[span = 'Sale']/@class"),
            vec!["card".to_string()]
        );
        assert_eq!(to_strs("//ul[li > 20]/@id"), vec!["prices".to_string()]);
        assert_eq!(to_strs("//div[text() = 'foo']/@id"), vec!["mix".to_string()]);
        assert_eq!(to_strs("//div[text() = 'bar']/@id"), vec!["mix".to_string()]);
        assert!(to_strs("//div[text() = 'only-child']/@id").is_empty());
        assert_eq!(
            to_strs("//div[@id='ws' or @id='ok'][normalize-space()]/@id"),
            vec!["ok".to_string()]
        );
        assert_eq!(
            to_strs("//div[@id='mix']/text()[contains(., 'bar')]"),
            vec!["bar".to_string()]
        );
        assert_eq!(
            to_strs("//a/@href[starts-with(., 'https')]"),
            vec!["https://b".to_string()]
        );
        assert_eq!(to_strs("//div[@id='d2']//text()"), vec!["hi".to_string()]);
        assert_eq!(
            to_strs("//div//p/..[@id='d2']/@id"),
            vec!["d2".to_string()]
        );
        assert!(to_strs("//div[@id='ok' and @*]/@id") == vec!["ok".to_string()]);
        assert_eq!(
            to_strs("//div[@data-x != 1]/text()"),
            vec!["NaNVal".to_string(), "InfVal".to_string()]
        );
        assert!(to_strs("//div[@data-x > 100]/text()").is_empty());
        assert!(to_strs("//div[or]/@id").is_empty());

        assert!(!is_xpath_query("div.parent::text"));
        assert!(!is_xpath_query("span.self::text"));
        assert!(!is_xpath_query("li.child::attr(data-id)"));

        let css_html = r#"<a title='a"b,c' href="/1">Link</a><h1>Head</h1>"#;
        let mixed = extract_css_json(css_html, "h1::text, a::attr(href)", true).unwrap();
        assert_eq!(mixed, vec![serde_json::json!("/1")]);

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
        assert_eq!(
            eval_json_tokens(&jp, &t_rec_f),
            Some(serde_json::json!([25]))
        );
        let t_rel64 = parse_json_path("rows[?(@.id > 9007199254740992)].id").unwrap();
        assert_eq!(
            eval_json_tokens(&jp, &t_rel64),
            Some(serde_json::json!([9007199254740993i64]))
        );
    }

    #[test]
    fn test_fourth_pass_xpath_css_upgrades() {
        // 1. CSS auto-quoting for :contains / :has-text / :contains-own and ::direct-text / ::own-text
        assert_eq!(
            normalize_css_selector("p:contains(Giá)"),
            r#"p:contains("Giá")"#
        );
        assert_eq!(
            normalize_css_selector(r#"p:contains("already")"#),
            r#"p:contains("already")"#
        );
        let html = r#"<html><body>
            <h1>  HELLO   World  </h1>
            <p class="price">Giá: 199k</p>
            <p class="promo">Sale 50%</p>
            <div class="box">Direct<span>Nested</span>End</div>
            <div id="target"><span>FoundById</span></div>
            <a href="/buy">Buy</a>
            <ul>
                <li data-n="10">One</li>
                <li data-n="20">Two</li>
                <li data-n="30">Three</li>
                <li data-n="40">Four</li>
            </ul>
        </body></html>"#;

        assert_eq!(
            extract_css_json(html, "p:contains(Giá)::text", false).unwrap(),
            vec![serde_json::json!("Giá: 199k")]
        );
        assert_eq!(
            extract_css_json(html, "p:has-text(Sale)::text", false).unwrap(),
            vec![serde_json::json!("Sale 50%")]
        );
        assert_eq!(
            extract_css_json(html, "div.box::direct-text", false).unwrap(),
            vec![serde_json::json!("DirectEnd")]
        );
        assert_eq!(
            extract_css_json(html, "div.box::own-text", false).unwrap(),
            vec![serde_json::json!("DirectEnd")]
        );
        assert_eq!(
            extract_css_json(html, "div:contains-own(Direct)::direct-text", false).unwrap(),
            vec![serde_json::json!("DirectEnd")]
        );
        assert!(
            extract_css_json(html, "div:contains-own(Nested)::direct-text", false)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            extract_xpath_json(html, "sum(//li/@data-n) div count(//li)", false).unwrap(),
            vec![serde_json::json!(25)]
        );
        assert_eq!(
            extract_xpath_json(html, "count(//li) = 4", false).unwrap(),
            vec![serde_json::json!(true)]
        );

        // 2. Top-level XPath scalar, math, string, boolean, and id() functions + * / div / mod
        assert_eq!(
            extract_xpath_json(html, "normalize-space(//h1)", false).unwrap(),
            vec![serde_json::json!("HELLO World")]
        );
        assert_eq!(
            extract_xpath_json(html, "count(//li)", false).unwrap(),
            vec![serde_json::json!(4)]
        );
        assert_eq!(
            extract_xpath_json(html, "sum(//li/@data-n)", false).unwrap(),
            vec![serde_json::json!(100)]
        );
        assert_eq!(
            extract_xpath_json(html, "concat('https://x.com', //a/@href)", false).unwrap(),
            vec![serde_json::json!("https://x.com/buy")]
        );
        assert_eq!(
            extract_xpath_json(html, "translate(normalize-space(//h1), 'HELLO', 'hello')", false)
                .unwrap(),
            vec![serde_json::json!("hello World")]
        );
        assert_eq!(
            extract_xpath_json(html, "substring(normalize-space(//h1), 7, 5)", false).unwrap(),
            vec![serde_json::json!("World")]
        );
        assert_eq!(
            extract_xpath_json(html, "floor(3.9)", false).unwrap(),
            vec![serde_json::json!(3)]
        );
        assert_eq!(
            extract_xpath_json(html, "ceiling(3.1)", false).unwrap(),
            vec![serde_json::json!(4)]
        );
        assert_eq!(
            extract_xpath_json(html, "round(2.5)", false).unwrap(),
            vec![serde_json::json!(3)]
        );
        assert_eq!(
            extract_xpath_json(html, "contains(//h1, 'World')", false).unwrap(),
            vec![serde_json::json!(true)]
        );
        assert_eq!(
            extract_xpath_json(html, "id('target')/span/text()", false).unwrap(),
            vec![serde_json::json!("FoundById")]
        );
        assert_eq!(
            extract_xpath_json(html, "//li[position() mod 2 = 0]/text()", false).unwrap(),
            vec![serde_json::json!("Two"), serde_json::json!("Four")]
        );
        assert_eq!(
            extract_xpath_json(html, "//li[@data-n * 2 >= 60]/text()", false).unwrap(),
            vec![serde_json::json!("Three"), serde_json::json!("Four")]
        );
        assert_eq!(
            extract_xpath_json(html, "//li[@data-n div 10 = 3]/text()", false).unwrap(),
            vec![serde_json::json!("Three")]
        );
        assert!(!is_xpath_query("div.parent::direct-text"));
        assert!(!is_xpath_query("div.parent::own-text"));
    }

    #[test]
    fn test_fuzz_adversarial_css_xpath_jsonpath_never_panics() {
        let html = r#"<html><body><div id="a" class="x y">Giá<span>10</span><b>20</b></div><a href="/p?q=1&b=2">Link</a></body></html>"#;
        let json_str = r#"{"a":1,"arr":[{"id":1,"p":10,"tag":"Giá"},{"id":2,"p":99}],"nested":{"k":"v"}}"#;
        let tokens: &[&str] = &[
            "/", "//", ".", "..", "@", "*", "|", "(", ")", "[", "]", "::", ":", ",",
            "'", "\"", "\\", "div", "span", "text()", "node()", "id(", "count(", "sum(",
            "normalize-space(", "concat(", "translate(", "substring(", "not(", "and", "or",
            "mod", "div", "+", "-", "=", "!=", "<=", ">=", ":contains(", ":contains-own(",
            ":has-text(", "::text", "::direct-text", "::own-text", "::attr(", "$", "$..",
            "[?(", "&&", "||", "==", "Giá", "đây", "🔥", "999999999999999999999", "-0", " ",
        ];
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u64 = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        for _ in 0..1200 {
            let n_toks = (next_u64() % 12) as usize + 1;
            let mut expr = String::with_capacity(64);
            for _ in 0..n_toks {
                let idx = (next_u64() as usize) % tokens.len();
                expr.push_str(tokens[idx]);
            }
            let _ = is_xpath_query(&expr);
            let _ = normalize_css_selector(&expr);
            let _ = split_css_pseudo(&expr);
            let _ = extract_css_json(html, &expr, false);
            let _ = extract_xpath_json(html, &expr, false);
            let _ = extract_json_path_val(json_str, &expr);
            let _ = extract_between_all(html, &expr, "</span>");
            let _ = extract_re_pure(html, &expr);
        }
    }
}
