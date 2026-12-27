# Built-in CLI Debugger (`http-tls` / `python -m http_tls`)

`http_tls` includes a zero-dependency CLI entry point (`http-tls` or `python -m http_tls`) for auditing TLS/JA4/HTTP2/HTTP3 fingerprints, testing Real ECH and DoH, and prototyping Rust CSS3 / XPath 1.0 / JSON Path / DFA Regex selectors straight from the terminal.

---

## Command-Line Options

| Flag | Default | Description |
| :--- | :--- | :--- |
| `url` | *(required unless `--presets`)* | Target URL (`https://...`) |
| `-X`, `--method` | `GET` | HTTP method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`) |
| `-i`, `--impersonate` | `chrome_149` | Browser preset (e.g. `chrome_159`, `safari_27_3`, `firefox_162`, `random`) |
| `--http3` | `False` | Enable Pure BoringSSL UDP QUIC HTTP/3 (with TCP fallback) |
| `--http3-only` | `False` | Force HTTP/3 strictly with no TCP fallback |
| `--ech` | `False` | Enable Real ECH (`sni=encrypted`) |
| `--doh` | `False` | Enable Session-wide DNS-over-HTTPS |
| `--doh-url URL` | Cloudflare DoH | Custom DoH resolver endpoint (implies `--doh`) |
| `-x`, `--proxy URL` | `None` | Proxy URL (`http://`, `https://`, `socks5://`, `socks5h://`) |
| `-H`, `--header 'K: V'` | `[]` | Custom request header (repeatable) |
| `-d`, `--data STR` | `None` | Raw request body string *(mutually exclusive with `--json`)* |
| `--json JSON` | `None` | JSON request body string *(auto-sets `Content-Type: application/json`)* |
| `-t`, `--timeout SEC` | `30.0` | Request timeout in seconds |
| `-k`, `--insecure` | `False` | Disable TLS certificate verification |
| `--info` | `False` | Print status, HTTP version, `ech_accepted`, `tls_resumed`, latency, remote IP, final URL |
| `--find EXPR` | `None` | First match via unified Rust auto-router (`$.json` / XPath / CSS3) |
| `--find-all EXPR` | `None` | All matches via unified Rust auto-router |
| `--css SELECTOR` | `None` | Extract all matches via Rust HTML5 CSS3 |
| `--xpath EXPR` | `None` | Extract all matches via native Rust W3C XPath 1.0 |
| `--json-path EXPR` | `None` | Extract value via Rust `serde_json` JSON Path |
| `--re PATTERN` | `None` | Extract matches via Rust ReDoS-safe DFA regex |
| `--presets` | `False` | Print all verified native presets and exit |
| `--version` | — | Print installed `http-tls` version and exit |

---

## Practical Recipes

```bash
# 1. Inspect Chrome 159 JA4 & Akamai H2 fingerprint
http-tls https://tls.peet.ws/api/all -i chrome_159 --find "$.tls.ja4"
http-tls https://tls.peet.ws/api/all -i chrome_159 --find "$.http2.akamai_fingerprint"

# 2. Verify Pure BoringSSL HTTP/3 + Real ECH + DoH metadata
http-tls https://cloudflare-ech.com/cdn-cgi/trace -i chrome_159 --http3 --ech --doh --info

# 3. POST JSON through a SOCKS5 proxy with custom headers
http-tls https://httpbin.org/post -X POST -i chrome_159 \
  -x socks5h://user:pass@127.0.0.1:1080 \
  -H "X-Client: probe" \
  --json '{"hello": "world"}' \
  --json-path "$.json"

# 4. Prototype HTML5 CSS3, XPath 1.0 & Regex selectors directly on live pages
http-tls https://example.com --find "title::text"
http-tls https://example.com --xpath "//p/text()"
http-tls https://example.com --re 'https://[^\s"<>]+'

# 5. Filter JSON arrays with Rust JSON Path predicates
http-tls https://api.example/items --json-path "items[?(@.price > 20 && @.in_stock == true)].name"

# 6. List all 143+ verified native browser presets
python -m http_tls --presets
```

---

## Exit Codes

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Request and optional extraction succeeded |
| `1` | Runtime / network / TLS / extraction error (printed to `stderr`) |
| `2` | Invalid CLI arguments, header syntax, or malformed `--json` payload |
