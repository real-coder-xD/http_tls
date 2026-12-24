// Language: Rust 2021 | File: src/lib.rs | Target: Python PyO3 ABI3 Extension & Standalone C-ABI Shared Library | Runtime: Tokio + wreq (BoringSSL) + quinn/h3 (BoringSSL UDP QUIC + ECH + SOCKS5 UDP + DoH + TCP ECH)
mod doh;
mod error;
mod extract;
#[cfg(feature = "ffi")]
pub mod ffi;
mod h3_transport;
mod options;
mod presets;
mod quic_boring;
mod socks5_udp;
mod tcp_ech;
#[cfg(feature = "python")]
mod ws;

use doh::{DohResolver, EchCache, EchCacheInner, DEFAULT_DOH_URL};
pub(crate) use error::{CoreError, CoreResult};
pub(crate) use h3_transport::H3StreamDecoder;
use h3_transport::{
    clear_h3_pool_sync, decompress_h3_body, execute_h3_request, execute_h3_stream, H3Pool,
    H3PoolState, H3RequestSpec,
};
use options::{build_orig_headers, QuicOptions, RawHttp2Config};
#[cfg(feature = "python")]
use options::{parse_http2_options, parse_quic_options, parse_resolve_map, parse_tls_options};
use presets::{default_h3_browser_headers, resolve_emulation};
#[cfg(feature = "python")]
use presets::{is_verified_preset, supported_presets};
use quic_boring::TicketCache;
#[cfg(feature = "python")]
use ws::NativeWebSocket;

use bytes::Bytes;
use encoding_rs::{Encoding, UTF_8};
use futures_util::{Stream, StreamExt};
#[cfg(feature = "python")]
use pyo3::exceptions::PyValueError;
#[cfg(feature = "python")]
use pyo3::prelude::*;
#[cfg(feature = "python")]
use pyo3::types::{PyBytes, PyDict, PyList, PyTuple};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
#[cfg(feature = "python")]
use std::sync::atomic::AtomicU32;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use wreq::cookie::Jar;
use wreq::header::{HeaderMap, HeaderName, HeaderValue};
use wreq::http2::Http2Options;
use wreq::multipart::{Form, Part};
use wreq::redirect::{History, Policy};
use wreq::tls::keylog::KeyLog;
use wreq::tls::trust::{CertStore, Identity};
use wreq::tls::{TlsInfo, TlsOptions};
use wreq::{Client, IntoEmulation, Method, Proxy, RequestBuilder, Version};
use wreq_util::Emulation;

pub(crate) type BodyStream = Pin<Box<dyn Stream<Item = CoreResult<Bytes>> + Send + 'static>>;
pub(crate) type MultipartItem = (String, Option<String>, Vec<u8>, Option<String>);
pub(crate) type HistoryTuple = (u16, String, String, HashMap<String, String>);
pub(crate) type CookieTuple = (String, String, String, String, bool, bool);

// ---------------------------------------------------------------------------
// Fork-safe Shared Tokio runtime (pyo3-async-runtimes under Python, PID-aware
// AtomicPtr fallback after Unix `fork()` and under standalone C-ABI).
// ---------------------------------------------------------------------------
struct PidRuntime {
    pid: u32,
    rt: tokio::runtime::Runtime,
}

fn fork_safe_runtime() -> &'static tokio::runtime::Runtime {
    static RT_PTR: AtomicPtr<PidRuntime> = AtomicPtr::new(std::ptr::null_mut());
    let cur_pid = std::process::id();
    loop {
        let cur = RT_PTR.load(Ordering::Acquire);
        if !cur.is_null() {
            // SAFETY: `PidRuntime` instances installed in `RT_PTR` are leaked for process lifetime.
            let pr = unsafe { &*cur };
            if pr.pid == cur_pid {
                return &pr.rt;
            }
        }
        let built = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("http_tls: failed to initialize Tokio runtime");
        let fresh = Box::into_raw(Box::new(PidRuntime {
            pid: cur_pid,
            rt: built,
        }));
        match RT_PTR.compare_exchange(cur, fresh, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                // Never drop `cur` in a forked child: parent worker threads no longer exist.
                return unsafe { &(*fresh).rt };
            }
            Err(_) => unsafe {
                drop(Box::from_raw(fresh));
            },
        }
    }
}

#[cfg(feature = "python")]
static PY_RT_INIT_PID: AtomicU32 = AtomicU32::new(0);

#[cfg(feature = "python")]
pub(crate) fn is_forked_python_child() -> bool {
    let cur_pid = std::process::id();
    let init_pid = PY_RT_INIT_PID.load(Ordering::Acquire);
    if init_pid == cur_pid {
        return false;
    }
    if init_pid == 0 {
        return match PY_RT_INIT_PID.compare_exchange(0, cur_pid, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => false,
            Err(actual) => actual != cur_pid,
        };
    }
    true
}

#[cfg(feature = "python")]
pub(crate) fn runtime() -> &'static tokio::runtime::Runtime {
    if is_forked_python_child() {
        fork_safe_runtime()
    } else {
        pyo3_async_runtimes::tokio::get_runtime()
    }
}

#[cfg(not(feature = "python"))]
pub(crate) fn runtime() -> &'static tokio::runtime::Runtime {
    fork_safe_runtime()
}

#[cfg(feature = "python")]
pub(crate) fn future_into_py_compat<'py, F, T>(
    py: Python<'py>,
    fut: F,
) -> PyResult<Bound<'py, PyAny>>
where
    F: std::future::Future<Output = PyResult<T>> + Send + 'static,
    T: for<'a> IntoPyObject<'a> + Send + 'static,
{
    if !is_forked_python_child() {
        return pyo3_async_runtimes::tokio::future_into_py(py, fut);
    }
    let asyncio = py.import("asyncio")?;
    let py_loop = asyncio.call_method0("get_running_loop")?;
    let py_fut = py_loop.call_method0("create_future")?;
    let setter = py.eval(
        c"lambda f, ok, val: None if f.done() else (f.set_result(val) if ok else f.set_exception(val))",
        None,
        None,
    )?;
    let py_loop_owned: Py<PyAny> = py_loop.unbind();
    let py_fut_owned: Py<PyAny> = py_fut.clone().unbind();
    let setter_owned: Py<PyAny> = setter.unbind();

    fork_safe_runtime().spawn(async move {
        let outcome = fut.await;
        Python::with_gil(|py| {
            use pyo3::IntoPyObjectExt;
            let loop_b = py_loop_owned.bind(py);
            let fut_b = py_fut_owned.bind(py);
            let set_b = setter_owned.bind(py);
            match outcome {
                Ok(val) => match val.into_bound_py_any(py) {
                    Ok(obj) => {
                        let _ = loop_b.call_method1("call_soon_threadsafe", (set_b, fut_b, true, obj));
                    }
                    Err(py_err) => {
                        let err_val = py_err.value(py);
                        let _ = loop_b.call_method1("call_soon_threadsafe", (set_b, fut_b, false, err_val));
                    }
                },
                Err(py_err) => {
                    let err_val = py_err.value(py);
                    let _ = loop_b.call_method1("call_soon_threadsafe", (set_b, fut_b, false, err_val));
                }
            }
        });
    });
    Ok(py_fut)
}

pub(crate) fn safe_duration(secs: f64, min_secs: f64, max_secs: f64) -> Duration {
    if secs.is_finite() {
        Duration::from_secs_f64(secs.clamp(min_secs, max_secs))
    } else if secs.is_sign_negative() {
        Duration::from_secs_f64(min_secs)
    } else {
        Duration::from_secs_f64(max_secs)
    }
}

pub(crate) fn sanitize_redirect_headers(
    headers: &mut Vec<(String, String)>,
    from_url: &url::Url,
    to_url: &url::Url,
    stripped_body: bool,
) {
    let cross_origin = from_url.scheme() != to_url.scheme()
        || from_url.host_str() != to_url.host_str()
        || from_url.port_or_known_default() != to_url.port_or_known_default();
    headers.retain(|(k, _)| {
        let low = k.to_ascii_lowercase();
        if stripped_body
            && matches!(
                low.as_str(),
                "content-length" | "content-type" | "content-encoding" | "transfer-encoding"
            )
        {
            return false;
        }
        if cross_origin
            && matches!(
                low.as_str(),
                "authorization" | "proxy-authorization" | "cookie"
            )
        {
            return false;
        }
        true
    });
}

// ---------------------------------------------------------------------------
// Error classification: "[kind] clean message" mapped to requests/httpx/FFI errors.
// ---------------------------------------------------------------------------
fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut segments: Vec<String> = Vec::new();
    let mut push_clean = |raw: String| {
        let s = raw.trim().to_string();
        if s.is_empty() {
            return;
        }
        if segments
            .last()
            .map(|prev| prev.eq_ignore_ascii_case(&s) || prev.ends_with(&s))
            .unwrap_or(false)
        {
            return;
        }
        if matches!(
            s.to_ascii_lowercase().as_str(),
            "dns error" | "dns resolution error" | "client error (connect)"
        ) && segments
            .iter()
            .any(|p| p.to_ascii_lowercase().contains(&s.to_ascii_lowercase()))
        {
            return;
        }
        segments.push(s);
    };
    push_clean(e.to_string());
    let mut src = e.source();
    while let Some(s) = src {
        push_clean(s.to_string());
        src = s.source();
    }
    segments.join(": ")
}

pub(crate) fn net_err(e: wreq::Error) -> CoreError {
    let chain = error_chain(&e);
    let low = chain.to_lowercase();
    let kind = if e.is_timeout() {
        if e.is_connect() {
            "connect_timeout"
        } else {
            "timeout"
        }
    } else if e.is_redirect() {
        "redirect"
    } else if e.is_tls()
        || low.contains("certificate")
        || low.contains("handshake")
        || low.contains("verify failed")
        || low.contains("ssl")
    {
        "ssl"
    } else if e.is_connect() || e.is_proxy_connect() || e.is_dns() || e.is_connection_reset() {
        "connect"
    } else {
        "request"
    };
    CoreError::runtime(format!("[{kind}] {chain}"))
}

#[cfg(feature = "python")]
pub(crate) fn net_py_err(e: wreq::Error) -> PyErr {
    net_err(e).into()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
fn version_str(v: Version) -> String {
    match v {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2",
        Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/1.1",
    }
    .to_string()
}

fn collect_headers(h: &HeaderMap) -> HashMap<String, String> {
    let mut out: HashMap<String, String> = HashMap::new();
    for (name, value) in h {
        let v = String::from_utf8_lossy(value.as_bytes()).into_owned();
        match out.get_mut(name.as_str()) {
            Some(existing) => {
                existing.push_str(", ");
                existing.push_str(&v);
            }
            None => {
                out.insert(name.as_str().to_string(), v);
            }
        }
    }
    out
}

pub(crate) fn collect_cookies(jar: &Jar, uri_str: &str, _h: &HeaderMap) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for c in jar.matches(uri_str) {
        out.insert(c.name().to_string(), c.value().to_string());
    }
    out
}

fn collect_history(resp: &wreq::Response) -> Vec<HistoryTuple> {
    match resp.extensions().get::<History>() {
        None => Vec::new(),
        Some(h) => h
            .into_iter()
            .map(|e| {
                (
                    e.status.as_u16(),
                    e.previous.to_string(),
                    e.uri.to_string(),
                    collect_headers(&e.headers),
                )
            })
            .collect(),
    }
}

fn extract_peer_cert(resp: &wreq::Response) -> Option<Vec<u8>> {
    resp.extensions()
        .get::<TlsInfo>()
        .and_then(|info| info.peer_certificate())
        .map(|b| b.to_vec())
}

pub(crate) fn charset_of(h: &HeaderMap) -> Option<&'static Encoding> {
    let ct = h.get(wreq::header::CONTENT_TYPE)?.to_str().ok()?.to_ascii_lowercase();
    let label = ct
        .split(';')
        .map(str::trim)
        .find_map(|p| p.strip_prefix("charset="))?
        .trim_matches(|c| c == '"' || c == '\'')
        .to_string();
    Encoding::for_label(label.as_bytes())
}

pub(crate) fn decode_body(bytes: &[u8], h: &HeaderMap) -> (String, String) {
    let enc = charset_of(h).unwrap_or(UTF_8);
    let (text, used, _) = enc.decode(bytes);
    (text.into_owned(), used.name().to_ascii_lowercase())
}

#[cfg(feature = "python")]
fn dict_pairs(d: Option<&Bound<'_, PyDict>>) -> PyResult<Vec<(String, String)>> {
    let mut v = Vec::new();
    if let Some(d) = d {
        for (k, val) in d {
            if val.is_none() {
                continue;
            }
            v.push((k.str()?.to_string(), val.str()?.to_string()));
        }
    }
    Ok(v)
}

#[cfg(feature = "python")]
type PyHeaderPairs = (Vec<(String, String)>, Vec<String>);

#[cfg(feature = "python")]
fn dict_header_pairs(d: Option<&Bound<'_, PyDict>>) -> PyResult<PyHeaderPairs> {
    let mut set_hdrs = Vec::new();
    let mut removed = Vec::new();
    if let Some(d) = d {
        for (k, val) in d {
            let ks = k.str()?.to_string();
            if val.is_none() {
                removed.push(ks);
            } else {
                set_hdrs.push((ks, val.str()?.to_string()));
            }
        }
    }
    Ok((set_hdrs, removed))
}

fn header_map_to_ordered_pairs(map: &HeaderMap) -> Vec<(String, String)> {
    map.iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect()
}

fn is_non_navigate_request(
    fetch_mode: Option<&str>,
    caller_headers: &[(String, String)],
    removed_headers: &[String],
) -> bool {
    let is_removed = |name: &str| removed_headers.iter().any(|r| r.eq_ignore_ascii_case(name));
    let caller_val = |name: &str| -> Option<String> {
        if is_removed(name) {
            return None;
        }
        caller_headers
            .iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_ascii_lowercase())
    };

    let caller_sfm = caller_val("sec-fetch-mode");
    let caller_sfd = caller_val("sec-fetch-dest");

    if let Some(ref sfm) = caller_sfm {
        return sfm != "navigate";
    }

    if let Some(raw_mode) = fetch_mode {
        let m = raw_mode.trim().to_ascii_lowercase();
        if m == "navigate" {
            if let Some(ref sfd) = caller_sfd {
                return !matches!(
                    sfd.as_str(),
                    "document" | "iframe" | "frame" | "fencedframe" | "embed" | "object"
                );
            }
            return false;
        }
        if matches!(
            m.as_str(),
            "cors" | "xhr" | "fetch" | "api" | "same-origin" | "no-cors"
        ) {
            return true;
        }
    }

    if let Some(ref sfd) = caller_sfd {
        return !matches!(
            sfd.as_str(),
            "document" | "iframe" | "frame" | "fencedframe" | "embed" | "object"
        );
    }

    false
}

/// Merge preset default headers + dynamic UA/Client-Hints overrides + session defaults +
/// per-request overrides/deletions (`None`/`null`), adapting navigate-only defaults
/// (`upgrade-insecure-requests`, `sec-fetch-user`, `accept`, `priority`, `sec-fetch-*`)
/// whenever `fetch_mode` or Fetch Metadata headers indicate a non-navigation (XHR/fetch/CORS)
/// request. Preserves exact browser header insertion order without `HeaderMap::remove` swaps.
#[allow(clippy::too_many_arguments)]
fn resolve_effective_headers(
    base_preset: &[(String, String)],
    ua_ov: Option<&str>,
    ch_ov: Option<&str>,
    session_defaults: &[(String, String)],
    session_removed: &[String],
    req_headers: &[(String, String)],
    req_removed: &[String],
    fetch_mode: Option<&str>,
) -> (Vec<(String, String)>, Vec<String>) {
    let mut caller_headers: Vec<(String, String)> = Vec::with_capacity(
        session_defaults.len() + req_headers.len(),
    );
    for (k, v) in session_defaults {
        if req_removed.iter().any(|r| r.eq_ignore_ascii_case(k)) {
            continue;
        }
        if let Some(pos) = caller_headers
            .iter()
            .position(|(ek, _)| ek.eq_ignore_ascii_case(k))
        {
            caller_headers[pos] = (k.clone(), v.clone());
        } else {
            caller_headers.push((k.clone(), v.clone()));
        }
    }
    for (k, v) in req_headers {
        if let Some(pos) = caller_headers
            .iter()
            .position(|(ek, _)| ek.eq_ignore_ascii_case(k))
        {
            caller_headers[pos] = (k.clone(), v.clone());
        } else {
            caller_headers.push((k.clone(), v.clone()));
        }
    }

    let mut effective_removed: Vec<String> = Vec::with_capacity(
        session_removed.len() + req_removed.len(),
    );
    for r in session_removed {
        if !req_headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(r))
            && !effective_removed.iter().any(|x| x.eq_ignore_ascii_case(r))
        {
            effective_removed.push(r.to_ascii_lowercase());
        }
    }
    for r in req_removed {
        if !effective_removed.iter().any(|x| x.eq_ignore_ascii_case(r)) {
            effective_removed.push(r.to_ascii_lowercase());
        }
    }

    let is_removed = |name: &str| {
        effective_removed
            .iter()
            .any(|r| r.eq_ignore_ascii_case(name))
    };

    let non_nav = is_non_navigate_request(fetch_mode, &caller_headers, &effective_removed);
    let norm_fm = fetch_mode.map(|s| s.trim().to_ascii_lowercase());
    let default_non_nav_mode = if norm_fm.as_deref() == Some("no-cors") {
        "no-cors"
    } else {
        "cors"
    };
    let default_non_nav_site = if norm_fm.as_deref() == Some("same-origin") {
        "same-origin"
    } else {
        "cross-site"
    };

    let mut out: Vec<(String, String)> = Vec::with_capacity(base_preset.len() + caller_headers.len());
    let mut saw_ua = false;
    let mut saw_ch = false;

    for (k, v) in base_preset {
        let kl = k.to_ascii_lowercase();
        let mut val = v.clone();
        if non_nav {
            match kl.as_str() {
                "upgrade-insecure-requests" | "sec-fetch-user" => continue,
                "accept" => val = "*/*".to_string(),
                "priority" => val = "u=1, i".to_string(),
                "sec-fetch-dest" => val = "empty".to_string(),
                "sec-fetch-mode" => val = default_non_nav_mode.to_string(),
                "sec-fetch-site" => val = default_non_nav_site.to_string(),
                _ => {}
            }
        }
        if kl == "user-agent" {
            saw_ua = true;
            if let Some(ua) = ua_ov {
                val = ua.to_string();
            }
        } else if kl == "sec-ch-ua" {
            saw_ch = true;
            if let Some(ch) = ch_ov {
                val = ch.to_string();
            }
        }
        if is_removed(&kl) {
            continue;
        }
        out.push((k.clone(), val));
    }

    if !saw_ua && !is_removed("user-agent") {
        if let Some(ua) = ua_ov {
            out.push(("user-agent".to_string(), ua.to_string()));
        }
    }
    if !saw_ch && !is_removed("sec-ch-ua") {
        if let Some(ch) = ch_ov {
            out.push(("sec-ch-ua".to_string(), ch.to_string()));
        }
    }

    for (ck, cv) in caller_headers {
        if let Some(pos) = out.iter().position(|(ek, _)| ek.eq_ignore_ascii_case(&ck)) {
            out[pos].1 = cv;
        } else if ck.to_ascii_lowercase().starts_with("sec-ch-") {
            if let Some(last_ch) = out
                .iter()
                .rposition(|(ek, _)| ek.to_ascii_lowercase().starts_with("sec-ch-"))
            {
                out.insert(last_ch + 1, (ck, cv));
            } else {
                out.push((ck, cv));
            }
        } else {
            out.push((ck, cv));
        }
    }

    (out, effective_removed)
}

#[cfg(feature = "python")]
fn parse_multipart_items(files: Option<&Bound<'_, PyList>>) -> PyResult<Vec<MultipartItem>> {
    let mut items = Vec::new();
    if let Some(list) = files {
        for entry in list.iter() {
            let tup = entry.downcast::<PyTuple>()?;
            if tup.len() != 4 {
                return Err(PyValueError::new_err(
                    "files entries must be (field, filename, bytes, content_type)",
                ));
            }
            let field: String = tup.get_item(0)?.extract()?;
            let filename: Option<String> = tup.get_item(1)?.extract()?;
            let payload: Vec<u8> = tup.get_item(2)?.extract()?;
            let mime: Option<String> = tup.get_item(3)?.extract()?;
            items.push((field, filename, payload, mime));
        }
    }
    Ok(items)
}

fn build_cert_store(raw: &[u8]) -> CoreResult<CertStore> {
    CertStore::from_pem_stack(raw)
        .or_else(|_| CertStore::from_der_certs([raw]))
        .map_err(|e| {
            CoreError::value(format!(
                "Invalid CA bundle (expected PEM or DER): {}",
                error_chain(&e)
            ))
        })
}

fn build_identity(cert_pem: &[u8], key_pem: &[u8]) -> CoreResult<Identity> {
    Identity::from_pkcs8_pem(cert_pem, key_pem).map_err(|e| {
        CoreError::value(format!("Client certificate/key rejected: {}", error_chain(&e)))
    })
}

fn sanitize_multipart_param(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            '"' => out.push_str("%22"),
            other => out.push(other),
        }
    }
    out
}

fn encode_multipart_body(items: &[MultipartItem]) -> CoreResult<(String, Vec<u8>)> {
    let mut rnd = [0u8; 12];
    unsafe {
        btls_sys::RAND_bytes(rnd.as_mut_ptr(), rnd.len());
    }
    let mut boundary = String::from("----httpTlsBoundary");
    for b in rnd {
        use std::fmt::Write as _;
        let _ = write!(&mut boundary, "{b:02x}");
    }
    let mut body = Vec::new();
    for (field, filename, payload, mime) in items {
        body.extend_from_slice(b"--");
        body.extend_from_slice(boundary.as_bytes());
        body.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
        body.extend_from_slice(sanitize_multipart_param(field).as_bytes());
        body.push(b'"');
        if let Some(fname) = filename {
            body.extend_from_slice(b"; filename=\"");
            body.extend_from_slice(sanitize_multipart_param(fname).as_bytes());
            body.push(b'"');
        }
        body.extend_from_slice(b"\r\n");
        if let Some(ct) = mime {
            if ct.contains('\r') || ct.contains('\n') {
                return Err(CoreError::value(format!(
                    "Invalid MIME '{ct}': must not contain CR or LF"
                )));
            }
            body.extend_from_slice(b"Content-Type: ");
            body.extend_from_slice(ct.as_bytes());
            body.extend_from_slice(b"\r\n");
        } else if filename.is_some() {
            body.extend_from_slice(b"Content-Type: application/octet-stream\r\n");
        }
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(payload);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(b"--");
    body.extend_from_slice(boundary.as_bytes());
    body.extend_from_slice(b"--\r\n");
    Ok((format!("multipart/form-data; boundary={boundary}"), body))
}

// ---------------------------------------------------------------------------
// Response & Stream types (pure Rust structs + optional PyO3 bindings)
// ---------------------------------------------------------------------------
#[cfg_attr(feature = "python", pyclass(name = "Response"))]
pub struct NativeResponse {
    pub status_code: u16,
    pub headers: HashMap<String, String>,
    pub url: String,
    pub content: Vec<u8>,
    pub text: String,
    pub encoding: String,
    pub elapsed: f64,
    pub cookies: HashMap<String, String>,
    pub http_version: String,
    pub remote_addr: Option<String>,
    pub peer_certificate: Option<Vec<u8>>,
    pub history: Vec<HistoryTuple>,
    pub ech_accepted: bool,
    pub tls_resumed: bool,
}

#[cfg(feature = "python")]
#[pymethods]
impl NativeResponse {
    #[getter]
    pub fn status_code(&self) -> u16 {
        self.status_code
    }

    #[getter]
    pub fn headers(&self) -> HashMap<String, String> {
        self.headers.clone()
    }

    #[getter]
    pub fn url(&self) -> String {
        self.url.clone()
    }

    #[getter]
    pub fn text(&self) -> String {
        self.text.clone()
    }

    #[getter]
    pub fn encoding(&self) -> String {
        self.encoding.clone()
    }

    #[getter]
    pub fn elapsed(&self) -> f64 {
        self.elapsed
    }

    #[getter]
    pub fn cookies(&self) -> HashMap<String, String> {
        self.cookies.clone()
    }

    #[getter]
    pub fn http_version(&self) -> String {
        self.http_version.clone()
    }

    #[getter]
    pub fn remote_addr(&self) -> Option<String> {
        self.remote_addr.clone()
    }

    #[getter]
    pub fn history(&self) -> Vec<HistoryTuple> {
        self.history.clone()
    }

    #[getter]
    pub fn ech_accepted(&self) -> bool {
        self.ech_accepted
    }

    #[getter]
    pub fn tls_resumed(&self) -> bool {
        self.tls_resumed
    }

    #[getter]
    pub fn content<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.content)
    }

    #[getter]
    pub fn peer_certificate<'py>(&self, py: Python<'py>) -> Option<Bound<'py, PyBytes>> {
        self.peer_certificate.as_ref().map(|b| PyBytes::new(py, b))
    }

    pub fn json<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        py.import("json")?.getattr("loads")?.call1((&self.text,))
    }

    pub fn ok(&self) -> bool {
        self.status_code >= 200 && self.status_code < 400
    }

    pub fn __repr__(&self) -> String {
        format!("<Response [{}]>", self.status_code)
    }

    pub fn __bytes__<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.content)
    }
}

#[cfg_attr(feature = "python", pyclass(name = "StreamResponse"))]
#[allow(dead_code)]
pub struct NativeStream {
    pub status_code: u16,
    pub headers: HashMap<String, String>,
    pub url: String,
    pub encoding: String,
    pub elapsed: f64,
    pub cookies: HashMap<String, String>,
    pub http_version: String,
    pub remote_addr: Option<String>,
    pub peer_certificate: Option<Vec<u8>>,
    pub history: Vec<HistoryTuple>,
    pub ech_accepted: bool,
    pub tls_resumed: bool,
    pub(crate) inner: Arc<tokio::sync::Mutex<Option<BodyStream>>>,
    pub(crate) cancel: Arc<tokio::sync::Notify>,
    pub(crate) cancelled: Arc<AtomicBool>,
}

#[cfg(any(feature = "python", test))]
async fn read_next_stream_chunk(
    inner: Arc<tokio::sync::Mutex<Option<BodyStream>>>,
    cancel: Arc<tokio::sync::Notify>,
    cancelled: Arc<AtomicBool>,
) -> CoreResult<Option<Bytes>> {
    let notified = cancel.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    if cancelled.load(Ordering::Acquire) {
        return Ok(None);
    }
    let mut guard = tokio::select! {
        biased;
        _ = &mut notified => return Ok(None),
        g = inner.lock() => g,
    };
    if cancelled.load(Ordering::Acquire) {
        guard.take();
        return Ok(None);
    }
    let next = match guard.as_mut() {
        None => return Ok(None),
        Some(stream) => tokio::select! {
            biased;
            _ = &mut notified => None,
            item = stream.next() => match item {
                None => None,
                Some(Ok(b)) => Some(b),
                Some(Err(e)) => {
                    guard.take();
                    return Err(e);
                }
            }
        },
    };
    if next.is_none() {
        guard.take();
    }
    Ok(next)
}

#[cfg(feature = "python")]
#[pymethods]
impl NativeStream {
    #[getter]
    pub fn status_code(&self) -> u16 {
        self.status_code
    }

    #[getter]
    pub fn headers(&self) -> HashMap<String, String> {
        self.headers.clone()
    }

    #[getter]
    pub fn url(&self) -> String {
        self.url.clone()
    }

    #[getter]
    pub fn encoding(&self) -> String {
        self.encoding.clone()
    }

    #[getter]
    pub fn elapsed(&self) -> f64 {
        self.elapsed
    }

    #[getter]
    pub fn cookies(&self) -> HashMap<String, String> {
        self.cookies.clone()
    }

    #[getter]
    pub fn http_version(&self) -> String {
        self.http_version.clone()
    }

    #[getter]
    pub fn remote_addr(&self) -> Option<String> {
        self.remote_addr.clone()
    }

    #[getter]
    pub fn history(&self) -> Vec<HistoryTuple> {
        self.history.clone()
    }

    #[getter]
    pub fn ech_accepted(&self) -> bool {
        self.ech_accepted
    }

    #[getter]
    pub fn tls_resumed(&self) -> bool {
        self.tls_resumed
    }

    #[getter]
    pub fn peer_certificate<'py>(&self, py: Python<'py>) -> Option<Bound<'py, PyBytes>> {
        self.peer_certificate.as_ref().map(|b| PyBytes::new(py, b))
    }

    pub fn read_chunk(&self, py: Python<'_>) -> PyResult<Option<Py<PyBytes>>> {
        let rt = runtime();
        let inner = Arc::clone(&self.inner);
        let cancel = Arc::clone(&self.cancel);
        let cancelled = Arc::clone(&self.cancelled);
        let chunk = py.allow_threads(|| -> CoreResult<Option<Bytes>> {
            rt.block_on(read_next_stream_chunk(inner, cancel, cancelled))
        })?;
        Ok(chunk.map(|b| PyBytes::new(py, &b).unbind()))
    }

    pub fn aread_chunk<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = Arc::clone(&self.inner);
        let cancel = Arc::clone(&self.cancel);
        let cancelled = Arc::clone(&self.cancelled);
        future_into_py_compat(py, async move {
            read_next_stream_chunk(inner, cancel, cancelled)
                .await
                .map(|opt| opt.map(|b| b.to_vec()))
                .map_err(PyErr::from)
        })
    }

    pub fn close(&self, py: Python<'_>) {
        self.cancelled.store(true, Ordering::Release);
        self.cancel.notify_waiters();
        let inner = Arc::clone(&self.inner);
        py.allow_threads(|| {
            let closed = if let Ok(mut guard) = inner.try_lock() {
                guard.take();
                true
            } else {
                false
            };
            if !closed {
                runtime().spawn(async move {
                    inner.lock().await.take();
                });
            }
        });
    }

    pub fn aclose<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        self.cancelled.store(true, Ordering::Release);
        self.cancel.notify_waiters();
        let inner = Arc::clone(&self.inner);
        future_into_py_compat(py, async move {
            let _ = tokio::time::timeout(Duration::from_millis(500), async {
                inner.lock().await.take();
            })
            .await;
            Ok(())
        })
    }

    pub fn __repr__(&self) -> String {
        format!("<StreamResponse [{}]>", self.status_code)
    }
}

// ---------------------------------------------------------------------------
// Pure Rust Session Config & Request Input (shared by PyO3 & C-ABI FFI)
// ---------------------------------------------------------------------------
pub(crate) struct SessionConfig {
    pub impersonate: String,
    pub timeout: f64,
    pub follow_redirects: bool,
    pub max_redirects: usize,
    pub verify_ssl: bool,
    pub proxy: Option<String>,
    pub headers: Vec<(String, String)>,
    pub removed_headers: Vec<String>,
    pub ca_bundle: Option<Vec<u8>>,
    pub client_cert: Option<Vec<u8>>,
    pub client_key: Option<Vec<u8>>,
    pub header_order: Option<Vec<String>>,
    pub tls_options: Option<TlsOptions>,
    pub http2_options: Option<Http2Options>,
    pub http2_raw: Option<RawHttp2Config>,
    pub quic_options: Option<QuicOptions>,
    pub http1_only: bool,
    pub http2_only: bool,
    pub http3: bool,
    pub http3_only: bool,
    pub ech: bool,
    pub ech_doh_url: Option<String>,
    pub doh_url: Option<String>,
    pub resolve_entries: Vec<(String, Vec<SocketAddr>)>,
    pub local_address: Option<String>,
    pub interface: Option<String>,
    pub tls_info: bool,
    pub connect_timeout: Option<f64>,
    pub read_timeout: Option<f64>,
    pub pool_max_idle_per_host: Option<usize>,
    pub pool_idle_timeout: Option<f64>,
    pub keylog_file: Option<String>,
    pub system_dns: bool,
    pub tcp_nodelay: Option<bool>,
    pub tcp_keepalive: Option<f64>,
}

pub(crate) struct RequestInput {
    pub method: String,
    pub url: String,
    pub params: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub removed_headers: Vec<String>,
    pub fetch_mode: Option<String>,
    pub cookies: Vec<(String, String)>,
    pub data: Option<Vec<u8>>,
    pub json: Option<String>,
    pub files: Vec<MultipartItem>,
    pub timeout: Option<f64>,
    pub proxy: Option<String>,
    pub allow_redirects: Option<bool>,
    pub verify: Option<bool>,
    pub ca_bundle: Option<Vec<u8>>,
    pub header_order: Option<Vec<String>>,
    pub impersonate: Option<String>,
    pub local_address: Option<String>,
    pub http3: Option<bool>,
    pub alt_svc_port: Option<u16>,
    pub ech: Option<bool>,
    pub ech_config_list: Option<Vec<u8>>,
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------
#[derive(Clone, Hash, PartialEq, Eq)]
struct ClientKey {
    verify: bool,
    ca_hash: Option<Vec<u8>>,
    emu_gen: u64,
}

#[derive(Clone)]
struct EmulationState {
    emulation: Emulation,
    base_headers: Vec<(String, String)>,
    ua_override: Option<String>,
    sec_ch_ua_override: Option<String>,
    impersonate: String,
    generation: u64,
}

type EchDohClientKey = (Option<String>, Option<IpAddr>);

/// Runtime-bound connection pools & caches owned by a `NativeSession` for a single OS PID.
/// Replaced lock-free on Unix `fork()` so child processes never inherit dead Tokio handles
/// or mutexes locked by parent threads.
struct SessionPools {
    pid: u32,
    clients: Mutex<HashMap<ClientKey, Client>>,
    ech_doh_clients: Mutex<HashMap<EchDohClientKey, Client>>,
    h3_pool: H3Pool,
    ech_cache: EchCache,
    ticket_cache: TicketCache,
    doh_resolver: Option<DohResolver>,
}

impl SessionPools {
    fn new(pid: u32, doh_resolver: Option<DohResolver>) -> Self {
        Self {
            pid,
            clients: Mutex::new(HashMap::new()),
            ech_doh_clients: Mutex::new(HashMap::new()),
            h3_pool: Arc::new(H3PoolState::default()),
            ech_cache: Arc::new(tokio::sync::Mutex::new(EchCacheInner::default())),
            ticket_cache: Arc::new(Mutex::new(HashMap::new())),
            doh_resolver,
        }
    }
}

struct PidEmuState {
    pid: u32,
    state: Mutex<EmulationState>,
}

#[cfg_attr(feature = "python", pyclass(name = "Session"))]
pub struct NativeSession {
    jar: Arc<Jar>,
    pools: AtomicPtr<SessionPools>,
    doh_url_cfg: Option<String>,
    emu_gen: AtomicU64,
    emu_state: AtomicPtr<PidEmuState>,
    initial_impersonate: String,
    default_headers: Vec<(String, String)>,
    removed_default_headers: Vec<String>,
    header_order: Option<Vec<String>>,
    tls_options: Option<TlsOptions>,
    http2_options: Option<Http2Options>,
    http2_raw: Option<RawHttp2Config>,
    quic_options: Option<QuicOptions>,
    http1_only: bool,
    http2_only: bool,
    http3: bool,
    http3_only: bool,
    ech: bool,
    ech_doh_url: String,
    resolve_entries: Vec<(String, Vec<SocketAddr>)>,
    local_address: Option<IpAddr>,
    #[cfg(any(
        target_os = "android",
        target_os = "freebsd",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos"
    ))]
    interface: Option<String>,
    tls_info: bool,
    keylog_file: Option<String>,
    system_dns: bool,
    timeout: Duration,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    pool_max_idle_per_host: Option<usize>,
    pool_idle_timeout: Option<Duration>,
    tcp_nodelay: Option<bool>,
    tcp_keepalive: Option<Duration>,
    max_redirects: usize,
    ca_bundle: Option<Vec<u8>>,
    identity_pair: Option<(Vec<u8>, Vec<u8>)>,
    default_proxy: Option<String>,
    follow_redirects: bool,
    verify: bool,
}

impl NativeSession {
    pub(crate) fn from_config(cfg: SessionConfig) -> CoreResult<Self> {
        let proto_only_count =
            (cfg.http1_only as u8) + (cfg.http2_only as u8) + (cfg.http3_only as u8);
        if proto_only_count > 1 {
            return Err(CoreError::value(
                "http1_only, http2_only, and http3_only are mutually exclusive",
            ));
        }

        let default_headers = cfg.headers;
        let removed_default_headers = cfg.removed_headers;

        if let Some(ref raw) = cfg.ca_bundle {
            build_cert_store(raw)?;
        }
        let identity_pair = match (cfg.client_cert, cfg.client_key) {
            (Some(c), Some(k)) => {
                build_identity(&c, &k)?;
                Some((c, k))
            }
            (None, None) => None,
            _ => {
                return Err(CoreError::value(
                    "Both client_cert and client_key PEM bytes are required",
                ))
            }
        };
        if let Some(ref p) = cfg.proxy {
            Proxy::all(p.as_str())
                .map_err(|e| CoreError::value(format!("Invalid proxy '{p}': {}", error_chain(&e))))?;
        }

        let parsed_local_addr = match cfg.local_address {
            Some(ref s) => Some(
                IpAddr::from_str(s)
                    .map_err(|e| CoreError::value(format!("Invalid local_address '{s}': {e}")))?,
            ),
            None => None,
        };
        #[cfg(not(any(
            target_os = "android",
            target_os = "freebsd",
            target_os = "ios",
            target_os = "linux",
            target_os = "macos"
        )))]
        if cfg.interface.is_some() {
            return Err(CoreError::value(
                "interface binding is supported on Linux/macOS/Android/FreeBSD; use local_address on Windows",
            ));
        }

        let resolved = resolve_emulation(&cfg.impersonate);
        let parsed_doh_url = cfg.doh_url.filter(|s| !s.trim().is_empty());
        let doh_resolver = match parsed_doh_url {
            Some(ref u) => Some(
                DohResolver::new(u.clone(), cfg.proxy.as_deref())
                    .map_err(|e| CoreError::value(format!("Invalid doh_url '{u}': {e}")))?,
            ),
            None => None,
        };
        let effective_ech_doh = cfg
            .ech_doh_url
            .filter(|s| !s.trim().is_empty())
            .or_else(|| parsed_doh_url.clone())
            .unwrap_or_else(|| DEFAULT_DOH_URL.to_string());

        let cur_pid = std::process::id();
        let pools = Box::into_raw(Box::new(SessionPools::new(
            cur_pid,
            doh_resolver,
        )));
        let base_headers = header_map_to_ordered_pairs(&resolved.emulation.clone().into_emulation().headers);
        let emu_state = Box::into_raw(Box::new(PidEmuState {
            pid: cur_pid,
            state: Mutex::new(EmulationState {
                emulation: resolved.emulation,
                base_headers,
                ua_override: resolved.ua_override,
                sec_ch_ua_override: resolved.sec_ch_ua_override,
                impersonate: resolved.canonical_name,
                generation: 0,
            }),
        }));

        Ok(NativeSession {
            jar: Arc::new(Jar::default()),
            pools: AtomicPtr::new(pools),
            doh_url_cfg: parsed_doh_url,
            emu_gen: AtomicU64::new(0),
            emu_state: AtomicPtr::new(emu_state),
            initial_impersonate: cfg.impersonate,
            default_headers,
            removed_default_headers,
            header_order: cfg.header_order,
            tls_options: cfg.tls_options,
            http2_options: cfg.http2_options,
            http2_raw: cfg.http2_raw,
            quic_options: cfg.quic_options,
            http1_only: cfg.http1_only,
            http2_only: cfg.http2_only,
            http3: cfg.http3,
            http3_only: cfg.http3_only,
            ech: cfg.ech,
            ech_doh_url: effective_ech_doh,
            resolve_entries: cfg.resolve_entries,
            local_address: parsed_local_addr,
            #[cfg(any(
                target_os = "android",
                target_os = "freebsd",
                target_os = "ios",
                target_os = "linux",
                target_os = "macos"
            ))]
            interface: cfg.interface,
            tls_info: cfg.tls_info,
            keylog_file: cfg.keylog_file,
            system_dns: cfg.system_dns,
            timeout: safe_duration(cfg.timeout, 0.05, 86_400.0),
            connect_timeout: cfg.connect_timeout.map(|t| safe_duration(t, 0.05, 86_400.0)),
            read_timeout: cfg.read_timeout.map(|t| safe_duration(t, 0.05, 86_400.0)),
            pool_max_idle_per_host: cfg.pool_max_idle_per_host,
            pool_idle_timeout: cfg
                .pool_idle_timeout
                .map(|t| safe_duration(t, 0.05, 86_400.0)),
            tcp_nodelay: cfg.tcp_nodelay,
            tcp_keepalive: cfg.tcp_keepalive.map(|t| safe_duration(t, 1.0, 86_400.0)),
            max_redirects: cfg.max_redirects,
            ca_bundle: cfg.ca_bundle,
            identity_pair,
            default_proxy: cfg.proxy,
            follow_redirects: cfg.follow_redirects,
            verify: cfg.verify_ssl,
        })
    }

    fn pools(&self) -> &SessionPools {
        let cur_pid = std::process::id();
        loop {
            let ptr = self.pools.load(Ordering::Acquire);
            // SAFETY: `self.pools` always points to a valid heap `SessionPools` for the lifetime of `self`.
            let cur = unsafe { &*ptr };
            if cur.pid == cur_pid {
                return cur;
            }
            let doh = self
                .doh_url_cfg
                .as_ref()
                .and_then(|u| DohResolver::new(u.clone(), self.default_proxy.as_deref()).ok());
            let fresh = Box::into_raw(Box::new(SessionPools::new(cur_pid, doh)));
            match self
                .pools
                .compare_exchange(ptr, fresh, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    // Intentionally leak `ptr` in a forked child: dropping parent Tokio handles/mutexes can deadlock.
                    return unsafe { &*fresh };
                }
                Err(_) => unsafe {
                    drop(Box::from_raw(fresh));
                },
            }
        }
    }

    fn emu_state_lock(&self) -> &Mutex<EmulationState> {
        let cur_pid = std::process::id();
        loop {
            let ptr = self.emu_state.load(Ordering::Acquire);
            let cur = unsafe { &*ptr };
            if cur.pid == cur_pid {
                return &cur.state;
            }
            // Forked child: copy parent's emulation state non-blockingly if unlocked, else re-resolve initial preset.
            let copied = match cur.state.try_lock() {
                Ok(g) => g.clone(),
                Err(_) => {
                    let r = resolve_emulation(&self.initial_impersonate);
                    let base_headers =
                        header_map_to_ordered_pairs(&r.emulation.clone().into_emulation().headers);
                    EmulationState {
                        emulation: r.emulation,
                        base_headers,
                        ua_override: r.ua_override,
                        sec_ch_ua_override: r.sec_ch_ua_override,
                        impersonate: r.canonical_name,
                        generation: self.emu_gen.load(Ordering::Acquire),
                    }
                }
            };
            let fresh = Box::into_raw(Box::new(PidEmuState {
                pid: cur_pid,
                state: Mutex::new(copied),
            }));
            match self
                .emu_state
                .compare_exchange(ptr, fresh, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return unsafe { &(*fresh).state };
                }
                Err(_) => unsafe {
                    drop(Box::from_raw(fresh));
                },
            }
        }
    }

    fn snapshot_emulation(&self) -> EmulationState {
        self.emu_state_lock()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn client_for(
        &self,
        verify: bool,
        ca_override: Option<&[u8]>,
        emu_snap: &EmulationState,
    ) -> CoreResult<Client> {
        let pools = self.pools();
        let effective_ca: Option<&[u8]> = ca_override.or(self.ca_bundle.as_deref());
        let key = ClientKey {
            verify,
            ca_hash: effective_ca.map(|b| b.to_vec()),
            emu_gen: emu_snap.generation,
        };

        {
            let cache = pools.clients.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(c) = cache.get(&key) {
                return Ok(c.clone());
            }
        }

        // Build `wreq::Client` OUTSIDE the cache mutex so concurrent threads do not stall on PEM/SSL_CTX init.
        let mut b = Client::builder()
            .emulation(emu_snap.emulation.clone())
            .cookie_provider(Arc::clone(&self.jar))
            .timeout(self.timeout)
            .tls_cert_verification(verify)
            .tls_verify_hostname(verify)
            .tls_info(self.tls_info)
            .redirect(if self.follow_redirects {
                Policy::limited(self.max_redirects)
            } else {
                Policy::none()
            });

        if let Some(ct) = self.connect_timeout {
            b = b.connect_timeout(ct);
        }
        if let Some(rt) = self.read_timeout {
            b = b.read_timeout(rt);
        }
        if let Some(n) = self.pool_max_idle_per_host {
            b = b.pool_max_idle_per_host(n);
        }
        if let Some(it) = self.pool_idle_timeout {
            b = b.pool_idle_timeout(it);
        }
        if let Some(nd) = self.tcp_nodelay {
            b = b.tcp_nodelay(nd);
        }
        if let Some(ka) = self.tcp_keepalive {
            b = b.tcp_keepalive(ka);
        }
        if let Some(ref opts) = self.tls_options {
            b = b.tls_options(opts.clone());
        }
        if let Some(ref h2) = self.http2_options {
            b = b.http2_options(h2.clone());
        }
        if self.http1_only {
            b = b.http1_only();
        } else if self.http2_only {
            b = b.http2_only();
        }
        if let Some(ref order) = self.header_order {
            b = b.orig_headers(build_orig_headers(order));
        }
        if !self.default_headers.is_empty() {
            let mut def_map = HeaderMap::with_capacity(self.default_headers.len());
            for (k, v) in &self.default_headers {
                if let (Ok(hn), Ok(hv)) = (HeaderName::from_str(k), HeaderValue::from_str(v)) {
                    def_map.insert(hn, hv);
                }
            }
            if !def_map.is_empty() {
                b = b.default_headers(def_map);
            }
        }
        for (domain, addrs) in &self.resolve_entries {
            b = b.resolve_to_addrs(domain.clone(), addrs.iter().copied());
        }
        if let Some(ip) = self.local_address {
            b = b.local_address(ip);
        }
        if let Some(ref kl) = self.keylog_file {
            b = b.tls_keylog(KeyLog::from_file(kl));
        } else if std::env::var("SSLKEYLOGFILE")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
        {
            b = b.tls_keylog(KeyLog::from_env());
        }
        if let Some(ref doh) = pools.doh_resolver {
            b = b.dns_resolver(doh.clone());
        } else if self.system_dns {
            b = b.no_hickory_dns();
        }
        #[cfg(any(
            target_os = "android",
            target_os = "freebsd",
            target_os = "ios",
            target_os = "linux",
            target_os = "macos"
        ))]
        if let Some(ref iface) = self.interface {
            b = b.interface(iface.clone());
        }
        if let Some(ca_raw) = effective_ca {
            b = b.tls_cert_store(build_cert_store(ca_raw)?);
        }
        if let Some((ref cert_pem, ref key_pem)) = self.identity_pair {
            b = b.tls_identity(build_identity(cert_pem, key_pem)?);
        }
        if let Some(ref p) = self.default_proxy {
            let px = Proxy::all(p.as_str()).map_err(|e| {
                CoreError::value(format!("Invalid proxy '{p}': {}", error_chain(&e)))
            })?;
            b = b.proxy(px);
        }

        let client = b
            .build()
            .map_err(|e| CoreError::runtime(format!("[builder] {}", error_chain(&e))))?;

        let mut evicted: Option<Client> = None;
        let out = {
            let mut cache = pools.clients.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(existing) = cache.get(&key) {
                existing.clone()
            } else if self.emu_gen.load(Ordering::Acquire) == emu_snap.generation {
                if cache.len() >= 16 {
                    if let Some(drop_key) = cache.keys().next().cloned() {
                        evicted = cache.remove(&drop_key);
                    }
                }
                cache.insert(key, client.clone());
                client
            } else {
                client
            }
        };
        drop(evicted);
        Ok(out)
    }

    fn prepare_core(&self, req: &RequestInput, emu_snap: &EmulationState) -> CoreResult<PreparedWreq> {
        let m = Method::from_str(&req.method.to_uppercase())
            .map_err(|e| CoreError::value(format!("Invalid HTTP method: {e}")))?;

        let mut final_url = url::Url::parse(&req.url)
            .map_err(|e| CoreError::value(format!("Invalid URL '{}': {e}", req.url)))?;

        if !req.params.is_empty() {
            let mut pairs = final_url.query_pairs_mut();
            for (k, v) in &req.params {
                pairs.append_pair(k, v);
            }
        }

        let uri_str = final_url.as_str();

        let use_verify = req.verify.unwrap_or(self.verify);
        let client = self.client_for(use_verify, req.ca_bundle.as_deref(), emu_snap)?;

        let eff_redirects = req.allow_redirects.unwrap_or(self.follow_redirects);
        let use_cookie_redir = !req.cookies.is_empty() && eff_redirects && req.files.is_empty();

        let mut rb = client.request(m.clone(), uri_str);

        let req_timeout = req.timeout.map(|t| safe_duration(t, 0.05, 86_400.0));
        if let Some(t) = req_timeout {
            rb = rb.timeout(t);
        }
        if use_cookie_redir {
            rb = rb.redirect(Policy::none());
        } else if let Some(redir) = req.allow_redirects {
            rb = rb.redirect(if redir {
                Policy::limited(self.max_redirects)
            } else {
                Policy::none()
            });
        }
        let req_proxy = if let Some(ref p) = req.proxy {
            let px = Proxy::all(p.as_str()).map_err(|e| {
                CoreError::value(format!("Invalid proxy '{p}': {}", error_chain(&e)))
            })?;
            rb = rb.proxy(px.clone());
            Some(px)
        } else {
            None
        };
        let req_local_addr = if let Some(ref la) = req.local_address {
            let ip = IpAddr::from_str(la)
                .map_err(|e| CoreError::value(format!("Invalid local_address '{la}': {e}")))?;
            rb = rb.local_address(ip);
            Some(ip)
        } else {
            None
        };

        let (base_emu_hdrs, ua_ov, ch_ov) = if let Some(ref preset) = req.impersonate {
            let res = resolve_emulation(preset);
            let mut per_emu = res.emulation.into_emulation();
            let base_hdrs = header_map_to_ordered_pairs(&std::mem::take(&mut per_emu.headers));
            rb = rb.emulation(per_emu);
            (base_hdrs, res.ua_override, res.sec_ch_ua_override)
        } else {
            (
                emu_snap.base_headers.clone(),
                emu_snap.ua_override.clone(),
                emu_snap.sec_ch_ua_override.clone(),
            )
        };

        if let Some(ref order) = req.header_order {
            rb = rb.orig_headers(build_orig_headers(order));
        } else if req.impersonate.is_some() {
            if let Some(ref order) = self.header_order {
                rb = rb.orig_headers(build_orig_headers(order));
            }
        }

        let (mut eff_pairs, eff_removed) = resolve_effective_headers(
            &base_emu_hdrs,
            ua_ov.as_deref(),
            ch_ov.as_deref(),
            &self.default_headers,
            &self.removed_default_headers,
            &req.headers,
            &req.removed_headers,
            req.fetch_mode.as_deref(),
        );

        let ae_explicitly_removed = eff_removed
            .iter()
            .any(|r| r.eq_ignore_ascii_case("accept-encoding"))
            && !eff_pairs
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"));
        let has_eff_ct = eff_pairs
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
        let ct_explicitly_removed = eff_removed
            .iter()
            .any(|r| r.eq_ignore_ascii_case("content-type"));

        if !req.files.is_empty() {
            // Strip any pre-existing Content-Type so `wreq::RequestBuilder::multipart` sets
            // `multipart/form-data; boundary=...` instead of keeping a stale header.
            eff_pairs.retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
        } else if req.data.is_none() && req.json.is_some() && !has_eff_ct && !ct_explicitly_removed {
            eff_pairs.push(("content-type".to_string(), "application/json".to_string()));
        }

        let redir_pairs = if use_cookie_redir {
            eff_pairs.clone()
        } else {
            Vec::new()
        };

        if !req.cookies.is_empty() {
            let mut merged_cookie = self
                .jar
                .matches(uri_str)
                .map(|c| format!("{}={}", c.name(), c.value()))
                .collect::<Vec<_>>()
                .join("; ");
            if let Some((_, caller_c)) = eff_pairs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
            {
                merged_cookie = h3_transport::merge_cookie_header_values(&merged_cookie, caller_c);
            }
            let per_req: String = req
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            merged_cookie = h3_transport::merge_cookie_header_values(&merged_cookie, &per_req);
            if !merged_cookie.is_empty() {
                if let Some(pos) = eff_pairs
                    .iter()
                    .position(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                {
                    eff_pairs[pos].1 = merged_cookie;
                } else {
                    eff_pairs.push(("cookie".to_string(), merged_cookie));
                }
            }
        }

        let mut req_hdrs = HeaderMap::with_capacity(eff_pairs.len());
        for (k, v) in &eff_pairs {
            if let (Ok(hn), Ok(hv)) = (HeaderName::from_str(k), HeaderValue::from_str(v)) {
                req_hdrs.insert(hn, hv);
            }
        }

        // Disable wreq's static client default-header layer because `req_hdrs` already contains the
        // exact ordered preset + fetch_mode + override/removal header set. `orig_headers` still applies.
        rb = rb.default_headers(false);
        if ae_explicitly_removed {
            rb = rb.gzip(false).brotli(false).deflate(false).zstd(false);
        }
        if !req_hdrs.is_empty() {
            rb = rb.headers(req_hdrs);
        }

        let mut body_for_redir: Option<Vec<u8>> = None;
        if !req.files.is_empty() {
            let mut form = Form::new();
            for (field, filename, payload, mime) in &req.files {
                let mut part = Part::bytes(payload.clone());
                if let Some(fname) = filename {
                    part = part.file_name(fname.clone());
                }
                if let Some(ct) = mime {
                    part = part
                        .mime_str(ct)
                        .map_err(|e| CoreError::value(format!("Invalid MIME '{ct}': {e}")))?;
                }
                form = form.part(field.clone(), part);
            }
            rb = rb.multipart(form);
        } else if let Some(ref body) = req.data {
            if use_cookie_redir {
                body_for_redir = Some(body.clone());
            }
            rb = rb.body(body.clone());
        } else if let Some(ref j) = req.json {
            if use_cookie_redir {
                body_for_redir = Some(j.as_bytes().to_vec());
            }
            rb = rb.body(j.clone());
        }

        if use_cookie_redir {
            let eff_order = req
                .header_order
                .clone()
                .or_else(|| if req.impersonate.is_some() { self.header_order.clone() } else { None });
            Ok(PreparedWreq::CookieRedirect(Box::new(WreqCookieRedirect {
                first: rb,
                client,
                method: m.as_str().to_string(),
                url: final_url,
                headers: redir_pairs,
                per_req_cookies: req.cookies.clone(),
                body: body_for_redir,
                timeout: req_timeout,
                proxy: req_proxy,
                local_address: req_local_addr,
                header_order: eff_order,
                impersonate: req.impersonate.clone(),
                max_redirects: self.max_redirects,
                disable_accept_encoding: ae_explicitly_removed,
            })))
        } else {
            Ok(PreparedWreq::Direct(rb))
        }
    }

    fn prepare_h3_core(
        &self,
        req: &RequestInput,
        emu_snap: &EmulationState,
    ) -> CoreResult<(Option<H3RequestSpec>, Option<tcp_ech::TcpEchSpec>)> {
        if self.http3_only && req.http3 == Some(false) {
            return Err(CoreError::value(
                "Cannot disable http3 on a session configured with http3_only=True",
            ));
        }
        let explicit_ech = req.ech_config_list.is_some();
        let eff_ech = req.ech.unwrap_or(self.ech) || explicit_ech;
        let want_h3 = req.http3.unwrap_or(
            self.http3 || self.http3_only || (eff_ech && !self.http1_only && !self.http2_only),
        );
        let allow_h3 = want_h3 && !self.http1_only && !self.http2_only;
        let allow_tcp_ech = eff_ech && !self.http1_only && !self.http3_only;
        if !allow_h3 && !allow_tcp_ech {
            if explicit_ech {
                return Err(CoreError::runtime(
                    "[connect] Explicit ech_config_list requires HTTP/2 or HTTP/3; refusing cleartext SNI downgrade",
                ));
            }
            return Ok((None, None));
        }

        let eff_proxy = req.proxy.clone().or_else(|| self.default_proxy.clone());
        let socks5_proxy = match eff_proxy {
            Some(ref p) if socks5_udp::is_socks5_proxy(p) => Some(p.clone()),
            Some(_) => {
                if self.http3_only {
                    return Err(CoreError::runtime(
                        "[connect] http3_only=True requires direct UDP or a socks5:// / socks5h:// UDP ASSOCIATE proxy",
                    ));
                }
                if explicit_ech {
                    return Err(CoreError::runtime(
                        "[connect] Explicit ech_config_list requires direct connection or socks5:// / socks5h:// proxy; refusing cleartext SNI downgrade",
                    ));
                }
                return Ok((None, None));
            }
            None => None,
        };

        let mut final_url = url::Url::parse(&req.url)
            .map_err(|e| CoreError::value(format!("Invalid URL '{}': {e}", req.url)))?;
        if final_url.scheme() != "https" {
            if self.http3_only {
                return Err(CoreError::runtime(
                    "[connect] HTTP/3 (QUIC) requires an https:// URL",
                ));
            }
            if explicit_ech {
                return Err(CoreError::runtime(
                    "[connect] Explicit ech_config_list requires an https:// URL",
                ));
            }
            return Ok((None, None));
        }

        if !req.params.is_empty() {
            let mut pairs = final_url.query_pairs_mut();
            for (k, v) in &req.params {
                pairs.append_pair(k, v);
            }
        }

        let (preset_name, ua_ov, ch_ov) = if let Some(ref preset) = req.impersonate {
            let res = resolve_emulation(preset);
            (res.canonical_name, res.ua_override, res.sec_ch_ua_override)
        } else {
            (
                emu_snap.impersonate.clone(),
                emu_snap.ua_override.clone(),
                emu_snap.sec_ch_ua_override.clone(),
            )
        };

        let base_h3_defaults =
            default_h3_browser_headers(&preset_name, ua_ov.as_deref(), ch_ov.as_deref());
        let (mut merged_hdrs, eff_removed_h3) = resolve_effective_headers(
            &base_h3_defaults,
            ua_ov.as_deref(),
            ch_ov.as_deref(),
            &self.default_headers,
            &self.removed_default_headers,
            &req.headers,
            &req.removed_headers,
            req.fetch_mode.as_deref(),
        );
        if !req.cookies.is_empty() {
            let per_req: String = req
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            if let Some(pos) = merged_hdrs
                .iter()
                .position(|(k, _)| k.eq_ignore_ascii_case("cookie"))
            {
                let combined = h3_transport::merge_cookie_header_values(
                    merged_hdrs[pos].1.as_str(),
                    per_req.as_str(),
                );
                merged_hdrs[pos].1 = combined;
            } else {
                merged_hdrs.push(("cookie".to_string(), per_req));
            }
        }

        let ct_removed_h3 = eff_removed_h3
            .iter()
            .any(|r| r.eq_ignore_ascii_case("content-type"));
        let body = if !req.files.is_empty() {
            let (ct, encoded) = encode_multipart_body(&req.files)?;
            if let Some(pos) = merged_hdrs
                .iter()
                .position(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                merged_hdrs[pos].1 = ct;
            } else {
                merged_hdrs.push(("content-type".to_string(), ct));
            }
            Some(encoded)
        } else if let Some(ref b) = req.data {
            Some(b.clone())
        } else if let Some(ref j) = req.json {
            if !ct_removed_h3
                && !merged_hdrs
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                merged_hdrs.push(("content-type".to_string(), "application/json".to_string()));
            }
            Some(j.as_bytes().to_vec())
        } else {
            None
        };

        if let Some(ref b) = body {
            if !merged_hdrs
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            {
                merged_hdrs.push(("content-length".to_string(), b.len().to_string()));
            }
        }

        let eff_local_addr = match req.local_address {
            Some(ref la) => Some(
                IpAddr::from_str(la)
                    .map_err(|e| CoreError::value(format!("Invalid local_address '{la}': {e}")))?,
            ),
            None => self.local_address,
        };

        let eff_timeout = req
            .timeout
            .map(|t| safe_duration(t, 0.05, 86_400.0))
            .unwrap_or(self.timeout);
        let eff_connect_timeout = self
            .connect_timeout
            .unwrap_or_else(|| eff_timeout.min(Duration::from_secs(10)));
        let eff_header_order = req.header_order.clone().or_else(|| self.header_order.clone());
        let eff_allow_redir = req.allow_redirects.unwrap_or(self.follow_redirects);
        let eff_verify = req.verify.unwrap_or(self.verify);
        let eff_ca = req.ca_bundle.clone().or_else(|| self.ca_bundle.clone());

        let tcp_ech_spec = if allow_tcp_ech {
            Some(tcp_ech::TcpEchSpec {
                method: req.method.to_uppercase(),
                url: final_url.clone(),
                headers: merged_hdrs.clone(),
                header_order: eff_header_order.clone(),
                body: body.clone(),
                timeout: eff_timeout,
                connect_timeout: eff_connect_timeout,
                allow_redirects: eff_allow_redir,
                max_redirects: self.max_redirects,
                verify: eff_verify,
                ca_bundle: eff_ca.clone(),
                identity_pair: self.identity_pair.clone(),
                resolve_entries: self.resolve_entries.clone(),
                local_address: eff_local_addr,
                proxy: socks5_proxy.clone(),
                tls_info: self.tls_info,
                keylog_file: self.keylog_file.clone(),
                preset: preset_name.clone(),
                ech_doh_url: self.ech_doh_url.clone(),
                ech_config_list: req.ech_config_list.clone(),
                http2_config: self.http2_raw.clone(),
            })
        } else {
            None
        };

        let h3_spec = if allow_h3 {
            Some(H3RequestSpec {
                method: req.method.to_uppercase(),
                url: final_url,
                headers: merged_hdrs,
                header_order: eff_header_order,
                body,
                timeout: eff_timeout,
                connect_timeout: eff_connect_timeout,
                allow_redirects: eff_allow_redir,
                max_redirects: self.max_redirects,
                verify: eff_verify,
                ca_bundle: eff_ca,
                identity_pair: self.identity_pair.clone(),
                resolve_entries: self.resolve_entries.clone(),
                local_address: eff_local_addr,
                proxy: socks5_proxy,
                tls_info: self.tls_info,
                keylog_file: self.keylog_file.clone(),
                preset: preset_name,
                alt_svc_port: req.alt_svc_port,
                strict_h3: self.http3_only,
                ech: eff_ech,
                ech_doh_url: self.ech_doh_url.clone(),
                ech_config_list: req.ech_config_list.clone(),
                quic_options: self.quic_options.clone(),
            })
        } else {
            None
        };

        Ok((h3_spec, tcp_ech_spec))
    }

    fn ech_doh_client(
        &self,
        eff_proxy: Option<&str>,
        eff_local_addr: Option<IpAddr>,
    ) -> CoreResult<Client> {
        let pools = self.pools();
        let key: EchDohClientKey = (eff_proxy.map(ToString::to_string), eff_local_addr);
        {
            let guard = pools
                .ech_doh_clients
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(c) = guard.get(&key) {
                return Ok(c.clone());
            }
        }
        let mut b = Client::builder()
            .timeout(self.timeout)
            .tls_cert_verification(true)
            .tls_verify_hostname(true);
        if let Some(ct) = self.connect_timeout {
            b = b.connect_timeout(ct);
        }
        if let Some(ip) = eff_local_addr {
            b = b.local_address(ip);
        }
        #[cfg(any(
            target_os = "android",
            target_os = "freebsd",
            target_os = "ios",
            target_os = "linux",
            target_os = "macos"
        ))]
        if let Some(ref iface) = self.interface {
            b = b.interface(iface.clone());
        }
        if self.system_dns {
            b = b.no_hickory_dns();
        }
        if let Some(p) = eff_proxy {
            let px = Proxy::all(p).map_err(|e| {
                CoreError::value(format!("Invalid proxy '{p}': {}", error_chain(&e)))
            })?;
            b = b.proxy(px);
        }
        let client = b
            .build()
            .map_err(|e| CoreError::runtime(format!("[builder] {}", error_chain(&e))))?;
        let mut evicted: Option<Client> = None;
        let out = {
            let mut guard = pools
                .ech_doh_clients
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(existing) = guard.get(&key) {
                existing.clone()
            } else {
                if guard.len() >= 16 {
                    if let Some(drop_key) = guard.keys().next().cloned() {
                        evicted = guard.remove(&drop_key);
                    }
                }
                guard.insert(key, client.clone());
                client
            }
        };
        drop(evicted);
        Ok(out)
    }

    fn doh_client_for(
        &self,
        h3_spec: &Option<H3RequestSpec>,
        tcp_ech_spec: &Option<tcp_ech::TcpEchSpec>,
    ) -> CoreResult<Option<Client>> {
        let need_doh_ech = h3_spec
            .as_ref()
            .map(|s| s.ech && (s.ech_config_list.is_none() || s.allow_redirects))
            .unwrap_or(false)
            || tcp_ech_spec
                .as_ref()
                .map(|s| s.ech_config_list.is_none() || s.allow_redirects)
                .unwrap_or(false);
        if need_doh_ech {
            let eff_proxy = h3_spec
                .as_ref()
                .and_then(|s| s.proxy.as_deref())
                .or_else(|| tcp_ech_spec.as_ref().and_then(|s| s.proxy.as_deref()))
                .or(self.default_proxy.as_deref());
            let eff_local = h3_spec
                .as_ref()
                .and_then(|s| s.local_address)
                .or_else(|| tcp_ech_spec.as_ref().and_then(|s| s.local_address))
                .or(self.local_address);
            #[cfg(any(
                target_os = "android",
                target_os = "fuchsia",
                target_os = "linux",
                target_os = "macos",
                target_os = "ios",
                target_os = "tvos",
                target_os = "watchos",
                target_os = "visionos",
                target_os = "freebsd",
            ))]
            let has_interface = self.interface.is_some();
            #[cfg(not(any(
                target_os = "android",
                target_os = "fuchsia",
                target_os = "linux",
                target_os = "macos",
                target_os = "ios",
                target_os = "tvos",
                target_os = "watchos",
                target_os = "visionos",
                target_os = "freebsd",
            )))]
            let has_interface = false;
            let same_as_session = eff_proxy == self.default_proxy.as_deref()
                && eff_local == self.local_address
                && self.local_address.is_none()
                && !has_interface;
            if same_as_session {
                if let Some(ref doh) = self.pools().doh_resolver {
                    return Ok(Some(doh.client().clone()));
                }
            }
            Ok(Some(self.ech_doh_client(eff_proxy, eff_local)?))
        } else {
            Ok(None)
        }
    }

    #[allow(dead_code)]
    pub(crate) fn execute_sync_core(&self, req: &RequestInput) -> CoreResult<NativeResponse> {
        let emu_snap = self.snapshot_emulation();
        let (h3_spec, tcp_ech_spec) = self.prepare_h3_core(req, &emu_snap)?;
        let doh_client = self.doh_client_for(&h3_spec, &tcp_ech_spec)?;
        let rb = self.prepare_core(req, &emu_snap)?;
        let pools = self.pools();
        let jar = Arc::clone(&self.jar);
        let h3_pool = Arc::clone(&pools.h3_pool);
        let ech_cache = Arc::clone(&pools.ech_cache);
        let ticket_cache = Arc::clone(&pools.ticket_cache);
        let doh_resolver = pools.doh_resolver.clone();
        runtime().block_on(finish_dual_response(
            rb,
            h3_spec,
            tcp_ech_spec,
            jar,
            h3_pool,
            ech_cache,
            ticket_cache,
            doh_resolver,
            doh_client,
        ))
    }

    #[allow(dead_code)]
    pub(crate) fn execute_stream_sync_core(&self, req: &RequestInput) -> CoreResult<NativeStream> {
        let emu_snap = self.snapshot_emulation();
        let (h3_spec, tcp_ech_spec) = self.prepare_h3_core(req, &emu_snap)?;
        let doh_client = self.doh_client_for(&h3_spec, &tcp_ech_spec)?;
        let rb = self.prepare_core(req, &emu_snap)?;
        let pools = self.pools();
        let jar = Arc::clone(&self.jar);
        let h3_pool = Arc::clone(&pools.h3_pool);
        let ech_cache = Arc::clone(&pools.ech_cache);
        let ticket_cache = Arc::clone(&pools.ticket_cache);
        let doh_resolver = pools.doh_resolver.clone();
        runtime().block_on(start_dual_stream(
            rb,
            h3_spec,
            tcp_ech_spec,
            jar,
            h3_pool,
            ech_cache,
            ticket_cache,
            doh_resolver,
            doh_client,
        ))
    }

    #[allow(dead_code, clippy::type_complexity, clippy::too_many_arguments)]
    pub(crate) fn ws_connect_sync_core(
        &self,
        url: &str,
        headers: &[(String, String)],
        proxy: Option<&str>,
        verify: Option<bool>,
        ca_bundle: Option<&[u8]>,
        timeout: Option<f64>,
        impersonate: Option<&str>,
    ) -> CoreResult<(u16, HashMap<String, String>, Option<String>, wreq::ws::WebSocket)> {
        let emu_snap = self.snapshot_emulation();
        let client = self.client_for(verify.unwrap_or(self.verify), ca_bundle, &emu_snap)?;
        let mut ws_req = client.websocket(url);
        if let Some(preset) = impersonate {
            let res = resolve_emulation(preset);
            ws_req = ws_req.emulation(res.emulation);
        }
        let mut hdr_map = HeaderMap::new();
        for (k, v) in headers {
            if let (Ok(hn), Ok(hv)) = (HeaderName::from_str(k), HeaderValue::from_str(v)) {
                hdr_map.insert(hn, hv);
            }
        }
        if !hdr_map.is_empty() {
            ws_req = ws_req.headers(hdr_map);
        }
        if let Some(p) = proxy {
            let px = Proxy::all(p).map_err(|e| {
                CoreError::value(format!("Invalid proxy '{p}': {}", error_chain(&e)))
            })?;
            ws_req = ws_req.proxy(px);
        }
        let eff_timeout = timeout
            .map(|t| safe_duration(t, 0.05, 86_400.0))
            .unwrap_or(self.timeout);
        runtime().block_on(async move {
            let fut = async move {
                let ws_resp = ws_req.send().await.map_err(net_err)?;
                let status_code = ws_resp.status().as_u16();
                let resp_headers = collect_headers(ws_resp.headers());
                let ws = ws_resp.into_websocket().await.map_err(net_err)?;
                let protocol = ws
                    .protocol()
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                Ok::<_, CoreError>((status_code, resp_headers, protocol, ws))
            };
            tokio::time::timeout(eff_timeout, fut)
                .await
                .map_err(|_| CoreError::runtime("[timeout] WebSocket connect timed out"))?
        })
    }

    #[allow(dead_code)]
    pub(crate) fn gather_sync_core(
        &self,
        specs: &[RequestInput],
        concurrency: usize,
    ) -> CoreResult<Vec<CoreResult<NativeResponse>>> {
        let emu_snap = self.snapshot_emulation();
        let mut builders = Vec::with_capacity(specs.len());
        for spec in specs {
            let (h3_spec, tcp_ech_spec) = self.prepare_h3_core(spec, &emu_snap)?;
            let doh_client = self.doh_client_for(&h3_spec, &tcp_ech_spec)?;
            let rb = self.prepare_core(spec, &emu_snap)?;
            builders.push((rb, h3_spec, tcp_ech_spec, doh_client));
        }

        let pools = self.pools();
        let jar = Arc::clone(&self.jar);
        let h3_pool = Arc::clone(&pools.h3_pool);
        let ech_cache = Arc::clone(&pools.ech_cache);
        let ticket_cache = Arc::clone(&pools.ticket_cache);
        let doh_resolver = pools.doh_resolver.clone();
        let limit = concurrency.clamp(1, specs.len().max(1)).min(4096);

        let results = runtime().block_on(async move {
            futures_util::stream::iter(builders.into_iter().map(
                |(rb, h3_spec, tcp_ech_spec, doh_client)| {
                    finish_dual_response(
                        rb,
                        h3_spec,
                        tcp_ech_spec,
                        Arc::clone(&jar),
                        Arc::clone(&h3_pool),
                        Arc::clone(&ech_cache),
                        Arc::clone(&ticket_cache),
                        doh_resolver.clone(),
                        doh_client,
                    )
                },
            ))
            .buffered(limit)
            .collect::<Vec<_>>()
            .await
        });
        Ok(results)
    }

    pub(crate) fn cookies_for_core(&self, url: &str) -> HashMap<String, String> {
        collect_cookies(&self.jar, url, &HeaderMap::new())
    }

    pub(crate) fn all_cookies_core(&self) -> Vec<CookieTuple> {
        self.jar
            .get_all()
            .map(|c| {
                let dom = c
                    .domain()
                    .map(ToString::to_string)
                    .or_else(|| c.host().map(|h| h.to_string()))
                    .unwrap_or_default();
                (
                    c.name().to_string(),
                    c.value().to_string(),
                    dom,
                    c.path().unwrap_or("/").to_string(),
                    c.secure(),
                    c.http_only(),
                )
            })
            .collect()
    }

    pub(crate) fn add_raw_cookie_core(&self, cookie_header: &str, url: &str) {
        self.jar.add(cookie_header.to_string(), url);
    }

    pub(crate) fn set_cookie_core(
        &self,
        name: &str,
        value: &str,
        domain: Option<&str>,
        path: Option<&str>,
        secure: bool,
        http_only: bool,
    ) {
        let dom = domain.unwrap_or("").trim().trim_start_matches('.');
        if dom.is_empty() {
            return;
        }
        // Strip optional `:port` from hostnames or IPv4/bracketed IPv6 literals
        let clean_host = if let Some(rest) = dom.strip_prefix('[') {
            rest.split(']').next().unwrap_or(rest)
        } else if dom.parse::<IpAddr>().is_ok() {
            dom
        } else if let Some((h, p)) = dom.rsplit_once(':') {
            if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
                h
            } else {
                dom
            }
        } else {
            dom
        };
        if clean_host.is_empty() {
            return;
        }
        let cpath_owned = match path {
            Some(p) if !p.trim().is_empty() => {
                let pt = p.trim();
                if pt.starts_with('/') {
                    pt.to_string()
                } else {
                    format!("/{pt}")
                }
            }
            _ => "/".to_string(),
        };
        let cpath = cpath_owned.as_str();
        let parsed_ip = clean_host.parse::<IpAddr>().ok();
        let is_ip = parsed_ip.is_some();
        let mut raw = if is_ip {
            format!("{name}={value}; Path={cpath}")
        } else {
            format!("{name}={value}; Domain={clean_host}; Path={cpath}")
        };
        if secure {
            raw.push_str("; Secure");
        }
        if http_only {
            raw.push_str("; HttpOnly");
        }
        let host_part = if matches!(parsed_ip, Some(IpAddr::V6(_))) {
            format!("[{clean_host}]")
        } else {
            clean_host.to_string()
        };
        // Use synthetic `https://` origin so overwriting a prior `Secure` cookie with `secure=false` is never rejected by Jar.
        let url = format!("https://{host_part}{cpath}");
        self.jar.add(raw, &url);
    }

    pub(crate) fn delete_cookie_core(
        &self,
        name: &str,
        domain: Option<&str>,
        path: Option<&str>,
    ) {
        fn norm_cookie_host(raw: &str) -> String {
            let s = raw.trim().trim_start_matches('.');
            let clean = if let Some(rest) = s.strip_prefix('[') {
                rest.split(']').next().unwrap_or(rest)
            } else if s.parse::<IpAddr>().is_ok() {
                s
            } else if let Some((h, p)) = s.rsplit_once(':') {
                if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
                    h
                } else {
                    s
                }
            } else {
                s
            };
            clean.to_ascii_lowercase()
        }
        let dom_filter = domain.map(norm_cookie_host);
        let path_filter = path.map(|p| p.trim().to_string());
        let targets: Vec<(String, String, String)> = self
            .jar
            .get_all()
            .filter_map(|c| {
                if c.name() != name {
                    return None;
                }
                let dom = c
                    .domain()
                    .map(ToString::to_string)
                    .or_else(|| c.host().map(|h| h.to_string()))
                    .unwrap_or_default();
                let cpath = c.path().unwrap_or("/").to_string();
                if let Some(ref df) = dom_filter {
                    if !df.is_empty() && norm_cookie_host(&dom) != *df {
                        return None;
                    }
                }
                if let Some(ref pf) = path_filter {
                    if !pf.is_empty() && cpath != *pf {
                        return None;
                    }
                }
                Some((c.name().to_string(), dom, cpath))
            })
            .collect();

        for (cname, dom, cpath) in targets {
            let clean_dom = norm_cookie_host(&dom);
            if clean_dom.is_empty() {
                continue;
            }
            let norm_path = if cpath.starts_with('/') {
                cpath
            } else {
                format!("/{cpath}")
            };
            let host_part = if clean_dom.contains(':') {
                format!("[{clean_dom}]")
            } else {
                clean_dom
            };
            let uri = format!("https://{host_part}{norm_path}");
            self.jar.remove(cname, &uri);
        }
    }

    pub(crate) fn clear_cookies_core(&self) {
        self.jar.clear();
    }

    pub(crate) fn set_impersonate_core(&self, preset: &str) {
        let resolved = resolve_emulation(preset);
        let base_headers =
            header_map_to_ordered_pairs(&resolved.emulation.clone().into_emulation().headers);
        {
            let mut st = self
                .emu_state_lock()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let next_gen = st.generation.wrapping_add(1);
            st.emulation = resolved.emulation;
            st.base_headers = base_headers;
            st.ua_override = resolved.ua_override;
            st.sec_ch_ua_override = resolved.sec_ch_ua_override;
            st.impersonate = resolved.canonical_name;
            st.generation = next_gen;
            self.emu_gen.store(next_gen, Ordering::Release);
        }
        let pools = self.pools();
        let drained_clients: Vec<Client> = {
            let mut cache = pools.clients.lock().unwrap_or_else(|p| p.into_inner());
            cache.drain().map(|(_, c)| c).collect()
        };
        drop(drained_clients);
        clear_h3_pool_sync(&pools.h3_pool);
        pools
            .ticket_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }

    pub(crate) fn close_core(&self) {
        let pools = self.pools();
        let drained_clients: Vec<Client> = {
            let mut cache = pools.clients.lock().unwrap_or_else(|p| p.into_inner());
            cache.drain().map(|(_, c)| c).collect()
        };
        let drained_doh: Vec<Client> = {
            let mut cache = pools
                .ech_doh_clients
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            cache.drain().map(|(_, c)| c).collect()
        };
        drop(drained_clients);
        drop(drained_doh);
        clear_h3_pool_sync(&pools.h3_pool);
        pools
            .ticket_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }
}

impl Drop for NativeSession {
    fn drop(&mut self) {
        let cur_pid = std::process::id();
        let emu_ptr = self.emu_state.load(Ordering::Acquire);
        if !emu_ptr.is_null() && unsafe { (*emu_ptr).pid } == cur_pid {
            unsafe {
                drop(Box::from_raw(emu_ptr));
            }
        }
        let ptr = self.pools.load(Ordering::Acquire);
        if ptr.is_null() {
            return;
        }
        // SAFETY: Exclusive `&mut self` guarantees no concurrent readers of `self.pools`.
        let owner_pid = unsafe { (*ptr).pid };
        if owner_pid != cur_pid {
            // Forked child dropping parent's session without touching it: do not drop dead parent Tokio handles.
            return;
        }
        let pools = unsafe { Box::from_raw(ptr) };
        {
            let mut cache = pools.clients.lock().unwrap_or_else(|p| p.into_inner());
            cache.clear();
        }
        {
            let mut cache = pools
                .ech_doh_clients
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            cache.clear();
        }
        // If active `NativeStream`s still hold a clone of `h3_pool`, let `H3PoolInner::drop`
        // tear down the QUIC endpoints cleanly once the last stream closes.
        if Arc::strong_count(&pools.h3_pool) == 1 {
            clear_h3_pool_sync(&pools.h3_pool);
        }
        pools
            .ticket_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }
}

struct WreqCookieRedirect {
    first: RequestBuilder,
    client: Client,
    method: String,
    url: url::Url,
    headers: Vec<(String, String)>,
    per_req_cookies: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    timeout: Option<Duration>,
    proxy: Option<Proxy>,
    local_address: Option<IpAddr>,
    header_order: Option<Vec<String>>,
    impersonate: Option<String>,
    max_redirects: usize,
    disable_accept_encoding: bool,
}

#[allow(clippy::large_enum_variant)]
enum PreparedWreq {
    Direct(RequestBuilder),
    CookieRedirect(Box<WreqCookieRedirect>),
}

async fn send_wreq_with_cookie_redirects(
    ctx: WreqCookieRedirect,
    jar: &Arc<Jar>,
) -> CoreResult<(wreq::Response, Vec<HistoryTuple>)> {
    let WreqCookieRedirect {
        first,
        client,
        mut method,
        mut url,
        mut headers,
        mut per_req_cookies,
        mut body,
        timeout,
        proxy,
        local_address,
        header_order,
        impersonate,
        max_redirects,
        disable_accept_encoding,
    } = ctx;

    let mut history: Vec<HistoryTuple> = Vec::new();
    let mut resp = first.send().await.map_err(net_err)?;

    for hop in 0..=max_redirects {
        let status = resp.status().as_u16();
        let is_redir = matches!(status, 301 | 302 | 303 | 307 | 308);
        if !is_redir {
            return Ok((resp, history));
        }
        let Some(loc) = resp
            .headers()
            .get(wreq::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string)
        else {
            return Ok((resp, history));
        };
        if hop >= max_redirects {
            return Err(CoreError::runtime(format!(
                "[redirect] Too many redirects (max {max_redirects})"
            )));
        }
        let next_url = url
            .join(&loc)
            .map_err(|e| CoreError::value(format!("Invalid redirect URL '{loc}': {e}")))?;
        history.push((
            status,
            url.to_string(),
            next_url.to_string(),
            collect_headers(resp.headers()),
        ));
        let stripped_body =
            status == 303 || ((status == 301 || status == 302) && method == "POST");
        if stripped_body {
            if method != "HEAD" {
                method = "GET".to_string();
            }
            body = None;
        }
        let same_origin = url.scheme().eq_ignore_ascii_case(next_url.scheme())
            && url.host_str().map(str::to_ascii_lowercase)
                == next_url.host_str().map(str::to_ascii_lowercase)
            && url.port_or_known_default() == next_url.port_or_known_default();
        if !same_origin {
            per_req_cookies.clear();
        }
        sanitize_redirect_headers(&mut headers, &url, &next_url, stripped_body);
        url = next_url;

        let m = Method::from_str(&method)
            .map_err(|e| CoreError::value(format!("Invalid HTTP method: {e}")))?;
        let mut rb = client.request(m, url.as_str()).redirect(Policy::none());
        if let Some(t) = timeout {
            rb = rb.timeout(t);
        }
        if let Some(ref px) = proxy {
            rb = rb.proxy(px.clone());
        }
        if let Some(ip) = local_address {
            rb = rb.local_address(ip);
        }
        if let Some(ref preset) = impersonate {
            let mut per_emu = resolve_emulation(preset).emulation.into_emulation();
            per_emu.headers.clear();
            rb = rb.emulation(per_emu);
        }
        if let Some(ref order) = header_order {
            rb = rb.orig_headers(build_orig_headers(order));
        }

        let mut hop_pairs = headers.clone();
        if !per_req_cookies.is_empty() {
            let mut merged_cookie = jar
                .matches(url.as_str())
                .map(|c| format!("{}={}", c.name(), c.value()))
                .collect::<Vec<_>>()
                .join("; ");
            if let Some((_, caller_c)) = hop_pairs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
            {
                merged_cookie = h3_transport::merge_cookie_header_values(&merged_cookie, caller_c);
            }
            let per_req: String = per_req_cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            merged_cookie = h3_transport::merge_cookie_header_values(&merged_cookie, &per_req);
            if !merged_cookie.is_empty() {
                if let Some(pos) = hop_pairs
                    .iter()
                    .position(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                {
                    hop_pairs[pos].1 = merged_cookie;
                } else {
                    hop_pairs.push(("cookie".to_string(), merged_cookie));
                }
            }
        }
        let mut hdr_map = HeaderMap::with_capacity(hop_pairs.len());
        for (k, v) in &hop_pairs {
            if let (Ok(hn), Ok(hv)) = (HeaderName::from_str(k), HeaderValue::from_str(v)) {
                hdr_map.insert(hn, hv);
            }
        }
        rb = rb.default_headers(false);
        if disable_accept_encoding {
            rb = rb.gzip(false).brotli(false).deflate(false).zstd(false);
        }
        if !hdr_map.is_empty() {
            rb = rb.headers(hdr_map);
        }
        if let Some(ref b) = body {
            rb = rb.body(b.clone());
        }
        resp = rb.send().await.map_err(net_err)?;
    }
    Err(CoreError::runtime("[redirect] Too many redirects"))
}

fn tcp_ech_outcome_to_response(out: tcp_ech::TcpEchOutcome, jar: &Arc<Jar>) -> NativeResponse {
    let body_bytes = decompress_h3_body(out.raw_body, out.content_encoding.as_deref());
    let (text, encoding) = decode_body(&body_bytes, &out.wreq_headers);
    let cookies = collect_cookies(jar, &out.final_url, &out.wreq_headers);
    NativeResponse {
        status_code: out.status_code,
        headers: out.headers_map,
        cookies,
        url: out.final_url,
        content: body_bytes,
        text,
        encoding,
        elapsed: out.elapsed,
        http_version: "HTTP/2".to_string(),
        remote_addr: out.remote_addr,
        peer_certificate: out.peer_certificate,
        history: out.history,
        ech_accepted: out.ech_accepted,
        tls_resumed: out.tls_resumed,
    }
}

#[allow(clippy::too_many_arguments)]
async fn finish_dual_response(
    rb: PreparedWreq,
    h3_spec: Option<H3RequestSpec>,
    tcp_ech_spec: Option<tcp_ech::TcpEchSpec>,
    jar: Arc<Jar>,
    h3_pool: H3Pool,
    ech_cache: EchCache,
    ticket_cache: TicketCache,
    doh_resolver: Option<DohResolver>,
    doh_client: Option<Client>,
) -> CoreResult<NativeResponse> {
    let explicit_ech = h3_spec
        .as_ref()
        .is_some_and(|s| s.ech_config_list.is_some())
        || tcp_ech_spec
            .as_ref()
            .is_some_and(|s| s.ech_config_list.is_some());
    let mut last_ech_err: Option<CoreError> = None;

    if let Some(spec) = h3_spec {
        let strict = spec.strict_h3;
        match execute_h3_request(
            spec,
            Arc::clone(&jar),
            h3_pool,
            Arc::clone(&ech_cache),
            Arc::clone(&ticket_cache),
            doh_resolver.clone(),
            doh_client.clone(),
        )
        .await
        {
            Ok(resp) => return Ok(resp),
            Err(e) if strict || e.message().starts_with("[redirect_hop]") => return Err(e),
            Err(e) => {
                if explicit_ech {
                    last_ech_err = Some(e);
                }
            }
        }
    }
    if let Some(tspec) = tcp_ech_spec {
        match tcp_ech::execute_tcp_ech_request(
            tspec,
            Arc::clone(&jar),
            ech_cache,
            ticket_cache,
            doh_resolver,
            doh_client,
        )
        .await
        {
            Ok(out) => return Ok(tcp_ech_outcome_to_response(out, &jar)),
            Err(e) if explicit_ech || e.starts_with("[redirect_hop]") => {
                return Err(CoreError::runtime(e))
            }
            Err(_) => {}
        }
    } else if let Some(e) = last_ech_err {
        return Err(e);
    }
    finish_response(rb, jar).await
}

#[allow(clippy::too_many_arguments)]
async fn start_dual_stream(
    rb: PreparedWreq,
    h3_spec: Option<H3RequestSpec>,
    tcp_ech_spec: Option<tcp_ech::TcpEchSpec>,
    jar: Arc<Jar>,
    h3_pool: H3Pool,
    ech_cache: EchCache,
    ticket_cache: TicketCache,
    doh_resolver: Option<DohResolver>,
    doh_client: Option<Client>,
) -> CoreResult<NativeStream> {
    let explicit_ech = h3_spec
        .as_ref()
        .is_some_and(|s| s.ech_config_list.is_some())
        || tcp_ech_spec
            .as_ref()
            .is_some_and(|s| s.ech_config_list.is_some());
    let mut last_ech_err: Option<CoreError> = None;

    if let Some(spec) = h3_spec {
        let strict = spec.strict_h3;
        match execute_h3_stream(
            spec,
            Arc::clone(&jar),
            h3_pool,
            Arc::clone(&ech_cache),
            Arc::clone(&ticket_cache),
            doh_resolver.clone(),
            doh_client.clone(),
        )
        .await
        {
            Ok(stream) => return Ok(stream),
            Err(e) if strict || e.message().starts_with("[redirect_hop]") => return Err(e),
            Err(e) => {
                if explicit_ech {
                    last_ech_err = Some(e);
                }
            }
        }
    }
    if let Some(tspec) = tcp_ech_spec {
        match tcp_ech::execute_tcp_ech_stream(
            tspec,
            Arc::clone(&jar),
            ech_cache,
            ticket_cache,
            doh_resolver,
            doh_client,
        )
        .await
        {
            Ok(out) => {
                let encoding = charset_of(&out.wreq_headers)
                    .map(|e| e.name().to_ascii_lowercase())
                    .unwrap_or_default();
                let cookies = collect_cookies(&jar, &out.final_url, &out.wreq_headers);
                let stream: BodyStream =
                    Box::pin(out.body_stream.map(|res| res.map_err(CoreError::runtime)));
                return Ok(NativeStream {
                    status_code: out.status_code,
                    headers: out.headers_map,
                    cookies,
                    encoding,
                    url: out.final_url,
                    elapsed: out.elapsed,
                    http_version: "HTTP/2".to_string(),
                    remote_addr: out.remote_addr,
                    peer_certificate: out.peer_certificate,
                    history: out.history,
                    ech_accepted: out.ech_accepted,
                    tls_resumed: out.tls_resumed,
                    inner: Arc::new(tokio::sync::Mutex::new(Some(stream))),
                    cancel: Arc::new(tokio::sync::Notify::new()),
                    cancelled: Arc::new(AtomicBool::new(false)),
                });
            }
            Err(e) if explicit_ech || e.starts_with("[redirect_hop]") => {
                return Err(CoreError::runtime(e))
            }
            Err(_) => {}
        }
    } else if let Some(e) = last_ech_err {
        return Err(e);
    }
    start_stream(rb, jar).await
}

async fn finish_response(rb: PreparedWreq, jar: Arc<Jar>) -> CoreResult<NativeResponse> {
    let start = Instant::now();
    let (resp, history) = match rb {
        PreparedWreq::Direct(builder) => {
            let r = builder.send().await.map_err(net_err)?;
            let h = collect_history(&r);
            (r, h)
        }
        PreparedWreq::CookieRedirect(ctx) => send_wreq_with_cookie_redirects(*ctx, &jar).await?,
    };
    let status_code = resp.status().as_u16();
    let http_version = version_str(resp.version());
    let final_url = resp.uri().to_string();
    let remote_addr = resp.remote_addr().map(|a| a.to_string());
    let peer_certificate = extract_peer_cert(&resp);
    let hdrs = resp.headers().clone();
    let bytes = resp.bytes().await.map_err(net_err)?;
    let elapsed = start.elapsed().as_secs_f64();

    let (text, encoding) = decode_body(&bytes, &hdrs);
    Ok(NativeResponse {
        status_code,
        headers: collect_headers(&hdrs),
        cookies: collect_cookies(&jar, &final_url, &hdrs),
        url: final_url,
        content: bytes.to_vec(),
        text,
        encoding,
        elapsed,
        http_version,
        remote_addr,
        peer_certificate,
        history,
        ech_accepted: false,
        tls_resumed: false,
    })
}

async fn start_stream(rb: PreparedWreq, jar: Arc<Jar>) -> CoreResult<NativeStream> {
    let start = Instant::now();
    let (resp, history) = match rb {
        PreparedWreq::Direct(builder) => {
            let r = builder.send().await.map_err(net_err)?;
            let h = collect_history(&r);
            (r, h)
        }
        PreparedWreq::CookieRedirect(ctx) => send_wreq_with_cookie_redirects(*ctx, &jar).await?,
    };
    let elapsed = start.elapsed().as_secs_f64();
    let status_code = resp.status().as_u16();
    let http_version = version_str(resp.version());
    let final_url = resp.uri().to_string();
    let remote_addr = resp.remote_addr().map(|a| a.to_string());
    let peer_certificate = extract_peer_cert(&resp);
    let hdrs = resp.headers().clone();
    let encoding = charset_of(&hdrs)
        .map(|e| e.name().to_ascii_lowercase())
        .unwrap_or_default();
    let cookies = collect_cookies(&jar, &final_url, &hdrs);
    let headers = collect_headers(&hdrs);
    let stream: BodyStream = Box::pin(resp.bytes_stream().map(|res| res.map_err(net_err)));
    Ok(NativeStream {
        status_code,
        headers,
        cookies,
        encoding,
        url: final_url,
        elapsed,
        http_version,
        remote_addr,
        peer_certificate,
        history,
        ech_accepted: false,
        tls_resumed: false,
        inner: Arc::new(tokio::sync::Mutex::new(Some(stream))),
        cancel: Arc::new(tokio::sync::Notify::new()),
        cancelled: Arc::new(AtomicBool::new(false)),
    })
}

// ---------------------------------------------------------------------------
// PyO3 Session Methods & Module Registration
// ---------------------------------------------------------------------------
#[cfg(feature = "python")]
#[allow(clippy::too_many_arguments)]
fn build_py_request_input(
    method: &str,
    url: &str,
    params: Option<&Bound<'_, PyDict>>,
    headers: Option<&Bound<'_, PyDict>>,
    cookies: Option<&Bound<'_, PyDict>>,
    data: Option<Vec<u8>>,
    json: Option<&str>,
    files: Option<&Bound<'_, PyList>>,
    timeout: Option<f64>,
    proxy: Option<String>,
    allow_redirects: Option<bool>,
    verify: Option<bool>,
    ca_bundle: Option<Vec<u8>>,
    header_order: Option<Vec<String>>,
    impersonate: Option<String>,
    local_address: Option<String>,
    http3: Option<bool>,
    alt_svc_port: Option<u16>,
    ech: Option<bool>,
    ech_config_list: Option<Vec<u8>>,
    fetch_mode: Option<String>,
) -> PyResult<RequestInput> {
    let (hdr_pairs, removed_headers) = dict_header_pairs(headers)?;
    Ok(RequestInput {
        method: method.to_string(),
        url: url.to_string(),
        params: dict_pairs(params)?,
        headers: hdr_pairs,
        removed_headers,
        fetch_mode,
        cookies: dict_pairs(cookies)?,
        data,
        json: json.map(ToString::to_string),
        files: parse_multipart_items(files)?,
        timeout,
        proxy,
        allow_redirects,
        verify,
        ca_bundle,
        header_order,
        impersonate,
        local_address,
        http3,
        alt_svc_port,
        ech,
        ech_config_list,
    })
}

#[cfg(feature = "python")]
#[pymethods]
impl NativeSession {
    #[new]
    #[pyo3(signature = (
        impersonate = "chrome_149",
        timeout = 30.0,
        follow_redirects = true,
        max_redirects = 10,
        verify_ssl = true,
        proxy = None,
        headers = None,
        ca_bundle = None,
        client_cert = None,
        client_key = None,
        header_order = None,
        tls_options = None,
        http2_options = None,
        quic_options = None,
        http1_only = false,
        http2_only = false,
        http3 = false,
        http3_only = false,
        ech = false,
        ech_doh_url = None,
        doh_url = None,
        resolve = None,
        local_address = None,
        interface = None,
        tls_info = false,
        connect_timeout = None,
        read_timeout = None,
        pool_max_idle_per_host = None,
        pool_idle_timeout = None,
        keylog_file = None,
        system_dns = false,
        tcp_nodelay = None,
        tcp_keepalive = None
    ))]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        impersonate: &str,
        timeout: f64,
        follow_redirects: bool,
        max_redirects: usize,
        verify_ssl: bool,
        proxy: Option<String>,
        headers: Option<&Bound<'_, PyDict>>,
        ca_bundle: Option<Vec<u8>>,
        client_cert: Option<Vec<u8>>,
        client_key: Option<Vec<u8>>,
        header_order: Option<Vec<String>>,
        tls_options: Option<&Bound<'_, PyDict>>,
        http2_options: Option<&Bound<'_, PyDict>>,
        quic_options: Option<&Bound<'_, PyDict>>,
        http1_only: bool,
        http2_only: bool,
        http3: bool,
        http3_only: bool,
        ech: bool,
        ech_doh_url: Option<String>,
        doh_url: Option<String>,
        resolve: Option<&Bound<'_, PyDict>>,
        local_address: Option<String>,
        interface: Option<String>,
        tls_info: bool,
        connect_timeout: Option<f64>,
        read_timeout: Option<f64>,
        pool_max_idle_per_host: Option<usize>,
        pool_idle_timeout: Option<f64>,
        keylog_file: Option<String>,
        system_dns: bool,
        tcp_nodelay: Option<bool>,
        tcp_keepalive: Option<f64>,
    ) -> PyResult<Self> {
        let (http2_options, http2_raw) = match http2_options {
            Some(d) => {
                let (opt, raw) = parse_http2_options(d)?;
                (Some(opt), Some(raw))
            }
            None => (None, None),
        };
        let (session_headers, removed_headers) = dict_header_pairs(headers)?;
        let cfg = SessionConfig {
            impersonate: impersonate.to_string(),
            timeout,
            follow_redirects,
            max_redirects,
            verify_ssl,
            proxy,
            headers: session_headers,
            removed_headers,
            ca_bundle,
            client_cert,
            client_key,
            header_order,
            tls_options: match tls_options {
                Some(d) => Some(parse_tls_options(d)?),
                None => None,
            },
            http2_options,
            http2_raw,
            quic_options: match quic_options {
                Some(d) => Some(parse_quic_options(d)?),
                None => None,
            },
            http1_only,
            http2_only,
            http3,
            http3_only,
            ech,
            ech_doh_url,
            doh_url,
            resolve_entries: match resolve {
                Some(d) => parse_resolve_map(d)?,
                None => Vec::new(),
            },
            local_address,
            interface,
            tls_info,
            connect_timeout,
            read_timeout,
            pool_max_idle_per_host,
            pool_idle_timeout,
            keylog_file,
            system_dns,
            tcp_nodelay,
            tcp_keepalive,
        };
        Ok(Self::from_config(cfg)?)
    }

    #[pyo3(signature = (
        method, url, params = None, headers = None, cookies = None, data = None,
        json = None, files = None, timeout = None, proxy = None, allow_redirects = None,
        verify = None, ca_bundle = None, header_order = None, impersonate = None,
        local_address = None, http3 = None, alt_svc_port = None, ech = None,
        ech_config_list = None, fetch_mode = None
    ))]
    #[allow(clippy::too_many_arguments)]
    pub fn request(
        &self,
        py: Python<'_>,
        method: &str,
        url: &str,
        params: Option<&Bound<'_, PyDict>>,
        headers: Option<&Bound<'_, PyDict>>,
        cookies: Option<&Bound<'_, PyDict>>,
        data: Option<Vec<u8>>,
        json: Option<&str>,
        files: Option<&Bound<'_, PyList>>,
        timeout: Option<f64>,
        proxy: Option<String>,
        allow_redirects: Option<bool>,
        verify: Option<bool>,
        ca_bundle: Option<Vec<u8>>,
        header_order: Option<Vec<String>>,
        impersonate: Option<String>,
        local_address: Option<String>,
        http3: Option<bool>,
        alt_svc_port: Option<u16>,
        ech: Option<bool>,
        ech_config_list: Option<Vec<u8>>,
        fetch_mode: Option<String>,
    ) -> PyResult<NativeResponse> {
        let req = build_py_request_input(
            method, url, params, headers, cookies, data, json, files, timeout, proxy,
            allow_redirects, verify, ca_bundle, header_order, impersonate, local_address,
            http3, alt_svc_port, ech, ech_config_list, fetch_mode,
        )?;
        Ok(py.allow_threads(|| self.execute_sync_core(&req))?)
    }

    #[pyo3(signature = (
        method, url, params = None, headers = None, cookies = None, data = None,
        json = None, files = None, timeout = None, proxy = None, allow_redirects = None,
        verify = None, ca_bundle = None, header_order = None, impersonate = None,
        local_address = None, http3 = None, alt_svc_port = None, ech = None,
        ech_config_list = None, fetch_mode = None
    ))]
    #[allow(clippy::too_many_arguments)]
    pub fn async_request<'py>(
        &self,
        py: Python<'py>,
        method: &str,
        url: &str,
        params: Option<&Bound<'_, PyDict>>,
        headers: Option<&Bound<'_, PyDict>>,
        cookies: Option<&Bound<'_, PyDict>>,
        data: Option<Vec<u8>>,
        json: Option<&str>,
        files: Option<&Bound<'_, PyList>>,
        timeout: Option<f64>,
        proxy: Option<String>,
        allow_redirects: Option<bool>,
        verify: Option<bool>,
        ca_bundle: Option<Vec<u8>>,
        header_order: Option<Vec<String>>,
        impersonate: Option<String>,
        local_address: Option<String>,
        http3: Option<bool>,
        alt_svc_port: Option<u16>,
        ech: Option<bool>,
        ech_config_list: Option<Vec<u8>>,
        fetch_mode: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let req = build_py_request_input(
            method, url, params, headers, cookies, data, json, files, timeout, proxy,
            allow_redirects, verify, ca_bundle, header_order, impersonate, local_address,
            http3, alt_svc_port, ech, ech_config_list, fetch_mode,
        )?;
        let (rb, h3_spec, tcp_ech_spec, doh_client, jar, h3_pool, ech_cache, ticket_cache, doh_resolver) =
            py.allow_threads(|| -> CoreResult<_> {
                let emu_snap = self.snapshot_emulation();
                let (h3_spec, tcp_ech_spec) = self.prepare_h3_core(&req, &emu_snap)?;
                let doh_client = self.doh_client_for(&h3_spec, &tcp_ech_spec)?;
                let rb = self.prepare_core(&req, &emu_snap)?;
                let pools = self.pools();
                Ok((
                    rb,
                    h3_spec,
                    tcp_ech_spec,
                    doh_client,
                    Arc::clone(&self.jar),
                    Arc::clone(&pools.h3_pool),
                    Arc::clone(&pools.ech_cache),
                    Arc::clone(&pools.ticket_cache),
                    pools.doh_resolver.clone(),
                ))
            })?;
        future_into_py_compat(py, async move {
            finish_dual_response(
                rb,
                h3_spec,
                tcp_ech_spec,
                jar,
                h3_pool,
                ech_cache,
                ticket_cache,
                doh_resolver,
                doh_client,
            )
            .await
            .map_err(PyErr::from)
        })
    }

    #[pyo3(signature = (
        method, url, params = None, headers = None, cookies = None, data = None,
        json = None, files = None, timeout = None, proxy = None, allow_redirects = None,
        verify = None, ca_bundle = None, header_order = None, impersonate = None,
        local_address = None, http3 = None, alt_svc_port = None, ech = None,
        ech_config_list = None, fetch_mode = None
    ))]
    #[allow(clippy::too_many_arguments)]
    pub fn request_stream(
        &self,
        py: Python<'_>,
        method: &str,
        url: &str,
        params: Option<&Bound<'_, PyDict>>,
        headers: Option<&Bound<'_, PyDict>>,
        cookies: Option<&Bound<'_, PyDict>>,
        data: Option<Vec<u8>>,
        json: Option<&str>,
        files: Option<&Bound<'_, PyList>>,
        timeout: Option<f64>,
        proxy: Option<String>,
        allow_redirects: Option<bool>,
        verify: Option<bool>,
        ca_bundle: Option<Vec<u8>>,
        header_order: Option<Vec<String>>,
        impersonate: Option<String>,
        local_address: Option<String>,
        http3: Option<bool>,
        alt_svc_port: Option<u16>,
        ech: Option<bool>,
        ech_config_list: Option<Vec<u8>>,
        fetch_mode: Option<String>,
    ) -> PyResult<NativeStream> {
        let req = build_py_request_input(
            method, url, params, headers, cookies, data, json, files, timeout, proxy,
            allow_redirects, verify, ca_bundle, header_order, impersonate, local_address,
            http3, alt_svc_port, ech, ech_config_list, fetch_mode,
        )?;
        Ok(py.allow_threads(|| self.execute_stream_sync_core(&req))?)
    }

    #[pyo3(signature = (
        method, url, params = None, headers = None, cookies = None, data = None,
        json = None, files = None, timeout = None, proxy = None, allow_redirects = None,
        verify = None, ca_bundle = None, header_order = None, impersonate = None,
        local_address = None, http3 = None, alt_svc_port = None, ech = None,
        ech_config_list = None, fetch_mode = None
    ))]
    #[allow(clippy::too_many_arguments)]
    pub fn async_request_stream<'py>(
        &self,
        py: Python<'py>,
        method: &str,
        url: &str,
        params: Option<&Bound<'_, PyDict>>,
        headers: Option<&Bound<'_, PyDict>>,
        cookies: Option<&Bound<'_, PyDict>>,
        data: Option<Vec<u8>>,
        json: Option<&str>,
        files: Option<&Bound<'_, PyList>>,
        timeout: Option<f64>,
        proxy: Option<String>,
        allow_redirects: Option<bool>,
        verify: Option<bool>,
        ca_bundle: Option<Vec<u8>>,
        header_order: Option<Vec<String>>,
        impersonate: Option<String>,
        local_address: Option<String>,
        http3: Option<bool>,
        alt_svc_port: Option<u16>,
        ech: Option<bool>,
        ech_config_list: Option<Vec<u8>>,
        fetch_mode: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let req = build_py_request_input(
            method, url, params, headers, cookies, data, json, files, timeout, proxy,
            allow_redirects, verify, ca_bundle, header_order, impersonate, local_address,
            http3, alt_svc_port, ech, ech_config_list, fetch_mode,
        )?;
        let (rb, h3_spec, tcp_ech_spec, doh_client, jar, h3_pool, ech_cache, ticket_cache, doh_resolver) =
            py.allow_threads(|| -> CoreResult<_> {
                let emu_snap = self.snapshot_emulation();
                let (h3_spec, tcp_ech_spec) = self.prepare_h3_core(&req, &emu_snap)?;
                let doh_client = self.doh_client_for(&h3_spec, &tcp_ech_spec)?;
                let rb = self.prepare_core(&req, &emu_snap)?;
                let pools = self.pools();
                Ok((
                    rb,
                    h3_spec,
                    tcp_ech_spec,
                    doh_client,
                    Arc::clone(&self.jar),
                    Arc::clone(&pools.h3_pool),
                    Arc::clone(&pools.ech_cache),
                    Arc::clone(&pools.ticket_cache),
                    pools.doh_resolver.clone(),
                ))
            })?;
        future_into_py_compat(py, async move {
            start_dual_stream(
                rb,
                h3_spec,
                tcp_ech_spec,
                jar,
                h3_pool,
                ech_cache,
                ticket_cache,
                doh_resolver,
                doh_client,
            )
            .await
            .map_err(PyErr::from)
        })
    }

    #[pyo3(signature = (url, headers = None, proxy = None, verify = None))]
    pub fn ws_connect(
        &self,
        py: Python<'_>,
        url: &str,
        headers: Option<&Bound<'_, PyDict>>,
        proxy: Option<String>,
        verify: Option<bool>,
    ) -> PyResult<NativeWebSocket> {
        let header_pairs = dict_pairs(headers)?;
        let url_owned = url.to_string();
        Ok(py.allow_threads(|| -> CoreResult<NativeWebSocket> {
            let (status_code, resp_headers, protocol, ws) = self.ws_connect_sync_core(
                &url_owned,
                &header_pairs,
                proxy.as_deref(),
                verify,
                None,
                None,
                None,
            )?;
            Ok(NativeWebSocket::from_ws(
                status_code,
                resp_headers,
                protocol,
                ws,
            ))
        })?)
    }

    #[pyo3(signature = (url, headers = None, proxy = None, verify = None))]
    pub fn async_ws_connect<'py>(
        &self,
        py: Python<'py>,
        url: &str,
        headers: Option<&Bound<'_, PyDict>>,
        proxy: Option<String>,
        verify: Option<bool>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let header_pairs = dict_pairs(headers)?;
        let url_owned = url.to_string();
        let ws_req = py.allow_threads(|| -> CoreResult<_> {
            let emu_snap = self.snapshot_emulation();
            let client = self.client_for(verify.unwrap_or(self.verify), None, &emu_snap)?;
            let mut ws_req = client.websocket(&url_owned);
            let mut hdr_map = HeaderMap::new();
            for (k, v) in &header_pairs {
                if let (Ok(hn), Ok(hv)) = (HeaderName::from_str(k), HeaderValue::from_str(v)) {
                    hdr_map.insert(hn, hv);
                }
            }
            if !hdr_map.is_empty() {
                ws_req = ws_req.headers(hdr_map);
            }
            if let Some(ref p) = proxy {
                let px = Proxy::all(p.as_str()).map_err(|e| {
                    CoreError::value(format!("Invalid proxy '{p}': {}", error_chain(&e)))
                })?;
                ws_req = ws_req.proxy(px);
            }
            Ok(ws_req)
        })?;
        let eff_timeout = self.timeout;
        future_into_py_compat(py, async move {
            let fut = async move {
                let ws_resp = ws_req.send().await.map_err(net_py_err)?;
                let status_code = ws_resp.status().as_u16();
                let headers = collect_headers(ws_resp.headers());
                let ws = ws_resp.into_websocket().await.map_err(net_py_err)?;
                let protocol = ws
                    .protocol()
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                Ok::<_, PyErr>(NativeWebSocket::from_ws(status_code, headers, protocol, ws))
            };
            tokio::time::timeout(eff_timeout, fut)
                .await
                .map_err(|_| pyo3::exceptions::PyRuntimeError::new_err("[timeout] WebSocket connect timed out"))?
        })
    }

    pub fn cookies_for(&self, url: &str) -> PyResult<HashMap<String, String>> {
        Ok(self.cookies_for_core(url))
    }

    pub fn all_cookies(&self) -> Vec<CookieTuple> {
        self.all_cookies_core()
    }

    pub fn add_raw_cookie(&self, cookie_header: &str, url: &str) {
        self.add_raw_cookie_core(cookie_header, url);
    }

    #[pyo3(signature = (name, value, domain = None, path = None, secure = false, http_only = false))]
    pub fn set_cookie(
        &self,
        name: &str,
        value: &str,
        domain: Option<&str>,
        path: Option<&str>,
        secure: bool,
        http_only: bool,
    ) {
        self.set_cookie_core(name, value, domain, path, secure, http_only);
    }

    #[pyo3(signature = (name, domain = None, path = None))]
    pub fn delete_cookie(&self, name: &str, domain: Option<&str>, path: Option<&str>) {
        self.delete_cookie_core(name, domain, path);
    }

    pub fn set_impersonate(&self, py: Python<'_>, preset: &str) {
        py.allow_threads(|| self.set_impersonate_core(preset));
    }

    #[pyo3(signature = (specs, concurrency = 50))]
    pub fn gather(
        &self,
        py: Python<'_>,
        specs: &Bound<'_, PyList>,
        concurrency: usize,
    ) -> PyResult<Vec<NativeResponse>> {
        let mut inputs = Vec::with_capacity(specs.len());
        for item in specs.iter() {
            let d = item.downcast::<PyDict>()?;
            let method: String = d
                .get_item("method")?
                .filter(|v| !v.is_none())
                .map(|v| v.extract())
                .transpose()?
                .unwrap_or_else(|| "GET".to_string());
            let url: String = d
                .get_item("url")?
                .ok_or_else(|| PyValueError::new_err("gather spec missing 'url'"))?
                .extract()?;
            let params_any = d.get_item("params")?.filter(|v| !v.is_none());
            let params = match params_any.as_ref() {
                Some(v) => Some(v.downcast::<PyDict>()?),
                None => None,
            };
            let headers_any = d.get_item("headers")?.filter(|v| !v.is_none());
            let headers = match headers_any.as_ref() {
                Some(v) => Some(v.downcast::<PyDict>()?),
                None => None,
            };
            let cookies_any = d.get_item("cookies")?.filter(|v| !v.is_none());
            let cookies = match cookies_any.as_ref() {
                Some(v) => Some(v.downcast::<PyDict>()?),
                None => None,
            };
            let data: Option<Vec<u8>> = d
                .get_item("data")?
                .filter(|v| !v.is_none())
                .map(|v| v.extract())
                .transpose()?;
            let json_str: Option<String> = d
                .get_item("json")?
                .filter(|v| !v.is_none())
                .map(|v| v.extract())
                .transpose()?;
            let files_any = d.get_item("files")?.filter(|v| !v.is_none());
            let files = match files_any.as_ref() {
                Some(v) => Some(v.downcast::<PyList>()?),
                None => None,
            };
            let timeout: Option<f64> = d
                .get_item("timeout")?
                .filter(|v| !v.is_none())
                .map(|v| v.extract())
                .transpose()?;
            let proxy: Option<String> = d
                .get_item("proxy")?
                .filter(|v| !v.is_none())
                .map(|v| v.extract())
                .transpose()?;
            let allow_redirects: Option<bool> = d
                .get_item("allow_redirects")?
                .filter(|v| !v.is_none())
                .map(|v| v.extract())
                .transpose()?;
            let verify: Option<bool> = d
                .get_item("verify")?
                .filter(|v| !v.is_none())
                .map(|v| v.extract())
                .transpose()?;
            let ca_bundle: Option<Vec<u8>> = d
                .get_item("ca_bundle")?
                .filter(|v| !v.is_none())
                .map(|v| v.extract())
                .transpose()?;
            let header_order: Option<Vec<String>> = d
                .get_item("header_order")?
                .filter(|v| !v.is_none())
                .map(|v| v.extract())
                .transpose()?;
            let impersonate: Option<String> = d
                .get_item("impersonate")?
                .filter(|v| !v.is_none())
                .map(|v| v.extract())
                .transpose()?;
            let local_address: Option<String> = d
                .get_item("local_address")?
                .filter(|v| !v.is_none())
                .map(|v| v.extract())
                .transpose()?;
            let http3: Option<bool> = d
                .get_item("http3")?
                .filter(|v| !v.is_none())
                .map(|v| v.extract())
                .transpose()?;
            let alt_svc_port: Option<u16> = d
                .get_item("alt_svc_port")?
                .filter(|v| !v.is_none())
                .map(|v| v.extract())
                .transpose()?;
            let ech: Option<bool> = d
                .get_item("ech")?
                .filter(|v| !v.is_none())
                .map(|v| v.extract())
                .transpose()?;
            let ech_config_list: Option<Vec<u8>> = d
                .get_item("ech_config_list")?
                .filter(|v| !v.is_none())
                .map(|v| v.extract())
                .transpose()?;
            let fetch_mode: Option<String> = d
                .get_item("fetch_mode")?
                .filter(|v| !v.is_none())
                .map(|v| v.extract())
                .transpose()?;

            inputs.push(build_py_request_input(
                &method,
                &url,
                params,
                headers,
                cookies,
                data,
                json_str.as_deref(),
                files,
                timeout,
                proxy,
                allow_redirects,
                verify,
                ca_bundle,
                header_order,
                impersonate,
                local_address,
                http3,
                alt_svc_port,
                ech,
                ech_config_list,
                fetch_mode,
            )?);
        }

        let results = py.allow_threads(|| self.gather_sync_core(&inputs, concurrency))?;
        let mut out = Vec::with_capacity(results.len());
        for r in results {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn clear_cookies(&self) {
        self.clear_cookies_core();
    }

    pub fn close(&self, py: Python<'_>) {
        py.allow_threads(|| self.close_core());
    }

    pub fn clear_h3_pool(&self, py: Python<'_>) {
        py.allow_threads(|| clear_h3_pool_sync(&self.pools().h3_pool));
    }

    pub fn h3_ticket_cache_len(&self) -> usize {
        self.pools()
            .ticket_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    pub fn client_cache_len(&self) -> usize {
        self.pools()
            .clients
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    pub fn h3_pool_len(&self) -> usize {
        self.pools().h3_pool.len()
    }

    #[getter]
    pub fn impersonate(&self) -> String {
        self.emu_state_lock()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .impersonate
            .clone()
    }
}

#[cfg(feature = "python")]
#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<NativeResponse>()?;
    m.add_class::<NativeStream>()?;
    m.add_class::<NativeWebSocket>()?;
    m.add_class::<NativeSession>()?;
    m.add_class::<extract::NativeDocument>()?;
    m.add_class::<extract::NativeElement>()?;
    m.add_class::<extract::NativeJsonDoc>()?;
    m.add_function(wrap_pyfunction!(supported_presets, m)?)?;
    m.add_function(wrap_pyfunction!(is_verified_preset, m)?)?;
    m.add_function(wrap_pyfunction!(extract::parse_html, m)?)?;
    m.add_function(wrap_pyfunction!(extract::parse_json, m)?)?;
    m.add_function(wrap_pyfunction!(extract::extract_re, m)?)?;
    m.add_function(wrap_pyfunction!(extract::extract_re_first, m)?)?;
    m.add_function(wrap_pyfunction!(extract::extract_between, m)?)?;
    m.add_function(wrap_pyfunction!(extract::extract_between_all, m)?)?;
    m.add_function(wrap_pyfunction!(extract::extract_json_path, m)?)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct DummyErr(&'static str, Option<Box<DummyErr>>);

    impl std::fmt::Display for DummyErr {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }

    impl std::error::Error for DummyErr {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.1.as_deref().map(|e| e as &(dyn std::error::Error + 'static))
        }
    }

    #[test]
    fn test_error_chain_deduplicates_noisy_wrappers() {
        let err = DummyErr(
            "client error (Connect)",
            Some(Box::new(DummyErr(
                "client error (Connect)",
                Some(Box::new(DummyErr(
                    "dns error",
                    Some(Box::new(DummyErr(
                        "dns resolution error",
                        Some(Box::new(DummyErr("no records found", None))),
                    ))),
                ))),
            ))),
        );
        let formatted = error_chain(&err);
        assert_eq!(
            formatted,
            "client error (Connect): dns error: dns resolution error: no records found"
        );
    }

    #[test]
    fn test_socks5_percent_decode() {
        assert_eq!(
            socks5_udp::percent_decode("user%40name%3Apass"),
            "user@name:pass"
        );
        assert_eq!(socks5_udp::percent_decode("plain123"), "plain123");
    }

    #[test]
    fn test_safe_duration_clamps_extreme_floats() {
        assert_eq!(safe_duration(1e30, 0.05, 86_400.0), Duration::from_secs(86_400));
        assert_eq!(safe_duration(f64::INFINITY, 0.05, 86_400.0), Duration::from_secs(86_400));
        assert_eq!(safe_duration(f64::NEG_INFINITY, 0.05, 86_400.0), Duration::from_millis(50));
        assert_eq!(safe_duration(f64::NAN, 0.05, 86_400.0), Duration::from_secs(86_400));
        assert_eq!(safe_duration(-5.0, 0.05, 86_400.0), Duration::from_millis(50));
        assert_eq!(safe_duration(2.5, 0.05, 86_400.0), Duration::from_millis(2500));
    }

    #[test]
    fn test_sanitize_redirect_headers_cross_origin_and_body_strip() {
        let a = url::Url::parse("https://a.example.com/login").unwrap();
        let a2 = url::Url::parse("https://a.example.com/dashboard").unwrap();
        let b = url::Url::parse("https://b.other.com/landing").unwrap();

        // Same-origin POST->GET strips body headers, preserves Authorization
        let mut h_same = vec![
            ("Authorization".to_string(), "Bearer tok".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Content-Length".to_string(), "42".to_string()),
            ("X-Trace".to_string(), "1".to_string()),
        ];
        sanitize_redirect_headers(&mut h_same, &a, &a2, true);
        let keys_same: Vec<&str> = h_same.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys_same, vec!["Authorization", "X-Trace"]);

        // Cross-origin 307 preserves body headers, strips Authorization & manual Cookie
        let mut h_cross = vec![
            ("Authorization".to_string(), "Bearer secret".to_string()),
            ("Proxy-Authorization".to_string(), "Basic abc".to_string()),
            ("Cookie".to_string(), "sid=secret".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-Trace".to_string(), "1".to_string()),
        ];
        sanitize_redirect_headers(&mut h_cross, &a, &b, false);
        let keys_cross: Vec<&str> = h_cross.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys_cross, vec!["Content-Type", "X-Trace"]);
    }

    #[test]
    fn test_native_session_multithreaded_impersonate_and_pool_cleanup() {
        let cfg = SessionConfig {
            impersonate: "chrome_149".to_string(),
            timeout: 10.0,
            follow_redirects: true,
            max_redirects: 10,
            verify_ssl: true,
            proxy: None,
            headers: Vec::new(),
            removed_headers: Vec::new(),
            ca_bundle: None,
            client_cert: None,
            client_key: None,
            header_order: None,
            tls_options: None,
            http2_options: None,
            http2_raw: None,
            quic_options: None,
            http1_only: false,
            http2_only: false,
            http3: false,
            http3_only: false,
            ech: false,
            ech_doh_url: None,
            doh_url: None,
            resolve_entries: Vec::new(),
            local_address: None,
            interface: None,
            tls_info: false,
            connect_timeout: None,
            read_timeout: None,
            pool_max_idle_per_host: None,
            pool_idle_timeout: None,
            keylog_file: None,
            system_dns: false,
            tcp_nodelay: None,
            tcp_keepalive: None,
        };
        let sess = Arc::new(NativeSession::from_config(cfg).expect("session init"));
        let mut threads = Vec::new();
        let presets = ["chrome_149", "firefox_151", "safari_26_4", "edge_148"];
        for tid in 0..8usize {
            let s = Arc::clone(&sess);
            threads.push(std::thread::spawn(move || {
                for i in 0..15usize {
                    let preset = presets[(tid + i) % presets.len()];
                    s.set_impersonate_core(preset);
                    let snap = s.snapshot_emulation();
                    let _ = s.client_for(true, None, &snap);
                    if i % 5 == 0 {
                        // Also exercises non-Tokio thread pool clear + Arc::strong_count > 1 safety.
                        h3_transport::clear_h3_pool_sync(&s.pools().h3_pool);
                    }
                    if i % 7 == 0 {
                        s.close_core();
                    }
                    let _ = s.snapshot_emulation().impersonate;
                }
            }));
        }
        for t in threads {
            t.join().expect("worker thread panicked");
        }
        sess.close_core();
    }

    #[test]
    fn test_stream_read_unblocks_immediately_on_cross_thread_cancel() {
        let pending_stream: BodyStream = Box::pin(futures_util::stream::pending::<CoreResult<Bytes>>());
        let inner = Arc::new(tokio::sync::Mutex::new(Some(pending_stream)));
        let cancel = Arc::new(tokio::sync::Notify::new());
        let cancelled = Arc::new(AtomicBool::new(false));

        let inner_r = Arc::clone(&inner);
        let cancel_r = Arc::clone(&cancel);
        let cancelled_r = Arc::clone(&cancelled);
        let reader = std::thread::spawn(move || {
            runtime().block_on(read_next_stream_chunk(inner_r, cancel_r, cancelled_r))
        });

        std::thread::sleep(Duration::from_millis(60));
        let t0 = Instant::now();
        cancelled.store(true, Ordering::Release);
        cancel.notify_waiters();
        let res = reader.join().expect("reader thread panicked");
        assert!(res.expect("read returned error").is_none());
        assert!(t0.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn test_fetch_mode_header_adaptation_removal_and_accept_encoding() {
        let res = resolve_emulation("chrome_149");
        let base = header_map_to_ordered_pairs(&res.emulation.into_emulation().headers);

        // 1. Default navigate mode retains W3C navigate headers + Chrome Accept-Encoding with spaces
        let (nav, _) = resolve_effective_headers(&base, None, None, &[], &[], &[], &[], None);
        let get = |hdrs: &[(String, String)], name: &str| -> Option<String> {
            hdrs.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        };
        assert_eq!(get(&nav, "upgrade-insecure-requests").as_deref(), Some("1"));
        assert_eq!(get(&nav, "sec-fetch-user").as_deref(), Some("?1"));
        assert_eq!(get(&nav, "sec-fetch-mode").as_deref(), Some("navigate"));
        assert_eq!(get(&nav, "sec-fetch-dest").as_deref(), Some("document"));
        assert_eq!(get(&nav, "priority").as_deref(), Some("u=0, i"));
        assert!(get(&nav, "accept").unwrap_or_default().starts_with("text/html"));
        assert_eq!(
            get(&nav, "accept-encoding").as_deref(),
            Some("gzip, deflate, br, zstd")
        );

        // 2. XHR/CORS fetch_mode strips navigate-only headers and switches accept & priority
        let (xhr, _) =
            resolve_effective_headers(&base, None, None, &[], &[], &[], &[], Some("xhr"));
        assert!(get(&xhr, "upgrade-insecure-requests").is_none());
        assert!(get(&xhr, "sec-fetch-user").is_none());
        assert_eq!(get(&xhr, "sec-fetch-mode").as_deref(), Some("cors"));
        assert_eq!(get(&xhr, "sec-fetch-dest").as_deref(), Some("empty"));
        assert_eq!(get(&xhr, "accept").as_deref(), Some("*/*"));
        assert_eq!(get(&xhr, "priority").as_deref(), Some("u=1, i"));
        assert_eq!(
            get(&xhr, "accept-encoding").as_deref(),
            Some("gzip, deflate, br, zstd")
        );

        // 3. Manual sec-fetch-mode: cors / sec-fetch-dest: empty triggers same cleanup
        let manual_req = vec![
            ("sec-fetch-mode".to_string(), "cors".to_string()),
            ("sec-fetch-dest".to_string(), "empty".to_string()),
        ];
        let (cors, _) =
            resolve_effective_headers(&base, None, None, &[], &[], &manual_req, &[], None);
        assert!(get(&cors, "upgrade-insecure-requests").is_none());
        assert!(get(&cors, "sec-fetch-user").is_none());
        assert_eq!(get(&cors, "accept").as_deref(), Some("*/*"));
        assert_eq!(get(&cors, "priority").as_deref(), Some("u=1, i"));

        // 4. Explicit None/null deletion removes preset headers while preserving relative order
        let removed = vec![
            "upgrade-insecure-requests".to_string(),
            "sec-fetch-user".to_string(),
        ];
        let (del, eff_rem) =
            resolve_effective_headers(&base, None, None, &[], &[], &[], &removed, None);
        assert!(get(&del, "upgrade-insecure-requests").is_none());
        assert!(get(&del, "sec-fetch-user").is_none());
        assert!(eff_rem.iter().any(|x| x == "upgrade-insecure-requests"));
        let names: Vec<String> = del.iter().map(|(k, _)| k.to_ascii_lowercase()).collect();
        let ua_idx = names.iter().position(|k| k == "user-agent").unwrap();
        let acc_idx = names.iter().position(|k| k == "accept").unwrap();
        let pri_idx = names.iter().position(|k| k == "priority").unwrap();
        assert!(ua_idx < acc_idx && acc_idx < pri_idx);

        // 5. Extended Client Hints stay grouped in the `sec-ch-*` cluster before `sec-fetch-*` & `priority`
        let ch_req = vec![
            (
                "sec-ch-ua-full-version-list".to_string(),
                "\"Google Chrome\";v=\"159.0.8154.113\"".to_string(),
            ),
            ("sec-ch-ua-platform-version".to_string(), "\"15.0.0\"".to_string()),
            ("sec-ch-ua-model".to_string(), "\"\"".to_string()),
            ("sec-ch-prefers-color-scheme".to_string(), "dark".to_string()),
            ("x-custom".to_string(), "1".to_string()),
        ];
        let (grouped, _) =
            resolve_effective_headers(&base, None, None, &[], &[], &ch_req, &[], Some("xhr"));
        let gnames: Vec<String> = grouped.iter().map(|(k, _)| k.to_ascii_lowercase()).collect();
        let idx = |n: &str| gnames.iter().position(|k| k == n).unwrap();
        assert!(idx("sec-ch-ua-platform") < idx("sec-ch-ua-full-version-list"));
        assert!(idx("sec-ch-ua-full-version-list") < idx("sec-ch-ua-platform-version"));
        assert!(idx("sec-ch-ua-platform-version") < idx("sec-ch-ua-model"));
        assert!(idx("sec-ch-ua-model") < idx("sec-ch-prefers-color-scheme"));
        assert!(idx("sec-ch-prefers-color-scheme") < idx("user-agent"));
        assert!(idx("user-agent") < idx("sec-fetch-mode"));
        assert!(idx("accept-encoding") < idx("accept-language"));
        assert!(idx("accept-language") < idx("priority"));
        assert!(idx("priority") < idx("x-custom"));
    }
}
