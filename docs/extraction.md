# Pure Rust Extraction Engine (CSS3, XPath 1.0, JSON Path & DFA Regex)

Every `Response` ships with a **100% Pure Rust** extraction layer (`src/extract.rs` + `src/extract/{css,xpath,jsonpath}.rs`) requiring **zero external Python packages** (`beautifulsoup4`, `lxml`, `parsel`, `selectolax`, `jsonpath-ng`). HTML and JSON documents are lazily parsed once per `Response`, cached in Rust memory, and queried with the Python GIL released.

---

## 1. Unified `find()` & `find_all()` Auto-Routing

`resp.find(expr, default=None)` and `resp.find_all(expr)` inspect the expression and route automatically to the right Rust engine:

| Expression Pattern | Routed Engine | Examples |
| :--- | :--- | :--- |
| Starts with `$.` or `$[` or `$..` | **Rust JSON Path** (`serde_json`) | `$.tls.ja4`, `$..price`, `$.items[?(@.price > 20)].name` |
| Starts with `/`, `./`, `../`, `(//`, or top-level XPath scalar function (`count(`, `sum(`, `string(`, `number(`, `boolean(`, `normalize-space(`, `concat(`, `substring(`, `translate(`, `contains(`, `starts-with(`, `string-length(`, `not(`, `id(`) | **Native Rust W3C XPath 1.0** | `//h1/text()`, `count(//div[@class='card'])`, `normalize-space(id('title'))` |
| Everything else | **Rust WHATWG HTML5 CSS3** (`html5ever`) | `title::text`, `div.card:not(.sold-out) a::attr(href)` |

```python
import http_tls

r = http_tls.get("https://shop.example/catalog")

# Auto-routes to CSS3, XPath 1.0, or JSON Path seamlessly
title = r.find("title::text", default="")
total = r.find("count(//div[@class='card'])")
ja4   = http_tls.get("https://tls.peet.ws/api/all").find("$.tls.ja4")
```

---

## 2. HTML5 CSS3 Selectors (`css`, `css_first`, `select`, `select_one`)

Built on WHATWG-compliant `html5ever` (`dom_query`) with Scrapy/Parsel pseudo-elements and BeautifulSoup-style aliases:

- **Standard CSS3 + Selectors Level 4:** `:not(...)`, `:has(...)`, `:is(...)`, `:where(...)`, `:first-child`, `:nth-child(...)`, attribute operators (`=`, `~=`, `|=`, `^=`, `$=`, `*=`).
- **Text content pseudo-classes:**
  - `:contains(text)` / `:has-text(text)` — auto-quotes unquoted UTF-8 arguments (e.g. `p:contains(Giá)::text`).
  - `:contains-own(text)` — matches only direct text nodes of the element (excluding nested child tags).
- **Scrapy/Parsel pseudo-elements:**
  - `::text` — full descendant text of matched elements.
  - `::direct-text` / `::own-text` — direct text nodes only (ignoring child elements).
  - `::attr(name)` — value of attribute `name`.

```python
import http_tls

r = http_tls.get("https://shop.example/catalog")

# List of strings via pseudo-elements
hrefs = r.css("div.card:not(.sold-out) a.buy::attr(href)")
prices = r.css("span.price::text")
viet = r.css("p:contains(Giá)::text")
direct_only = r.css("div.box:contains-own(Direct)::direct-text")

# First match with default fallback (BeautifulSoup-compatible aliases: select / select_one)
title = r.css_first("h1.title::text", default="Untitled")
first_card = r.select_one("div.card.featured")
```

### `Element` & `HtmlDocument` DOM Navigation

Matched elements are lightweight Rust-backed `Element` objects with zero-copy traversal and `urljoin()`:

```python
from http_tls import HtmlDocument

# Standalone parsing (without making an HTTP request)
doc = HtmlDocument('<div class="card" data-id="42"><h2>Rust</h2><a href="/buy">Buy</a></div>')
card = doc.select_one("div.card")

if card is not None:
    print(card.tag)                 # "div"
    print(card.text)                # "RustBuy"
    print(card.own_text)            # "" (direct text nodes only)
    print(card.get_text(" | "))     # "Rust | Buy"
    print(card.html)                # Full outer HTML
    print(card.inner_html)          # Inner HTML
    print(card.attrib)              # {"class": "card", "data-id": "42"}
    print(card["data-id"])          # "42" (or card.attr("data-id", default=""))
    print(card.classes)             # ["card"]
    print(card.css("a::attr(href)"))
    print(card.xpath(".//h2/text()"))
    print(card.parent, card.children, card.next_sibling, card.prev_sibling, card.ancestors)

# Resolve relative URLs against the response's final URL
abs_href = r.urljoin(r.css_first("a.buy::attr(href)", default=""))
```

---

## 3. Native Rust W3C XPath 1.0 (`xpath`, `xpath_first`)

Verified 40/40 parity against `lxml`/`libxml2` on live HTML documents — supporting axes, predicates, arithmetic, boolean logic, and standard XPath 1.0 functions:

- **Axes:** `child::`, `descendant::`, `descendant-or-self::`, `parent::`, `ancestor::`, `ancestor-or-self::`, `following::`, `following-sibling::`, `preceding::`, `preceding-sibling::`, `self::`, `attribute::` (`@`).
- **Node tests & predicates:** `text()`, `node()`, `*`, `[1]`, `[last()]`, `[position() mod 2 = 0]`, `[@class='card']`, `[contains(@class, 'card') and not(contains(@class, 'sold-out'))]`, union `|`.
- **Scalar / String / Math / Boolean functions:** `count()`, `sum()`, `number()`, `floor()`, `ceiling()`, `round()`, `string()`, `concat()`, `starts-with()`, `contains()`, `substring()`, `substring-before()`, `substring-after()`, `string-length()`, `normalize-space()`, `translate()`, `boolean()`, `not()`, `true()`, `false()`, `id()`, `local-name()`, `name()`.

```python
ids = r.xpath("//div[contains(@class, 'card') and not(contains(@class, 'sold-out'))]/@data-id")
next_h2 = r.xpath_first("//h2[normalize-space(.)='Alpha']/following::h2[1]/text()")
last_id = r.xpath_first("(//div[contains(@class, 'card')])[last()]/@data-id")
even_titles = r.xpath("//ol/li[position() mod 2 = 0]//h3/a/@title")

# Top-level scalar results (auto-routed by find() or returned by xpath_first())
total_cards = r.find("count(//div[@class='card'])")
avg_price = r.find("sum(//span[@class='price']/@data-n) div count(//span[@class='price'])")
clean_num = r.find("translate(//p[@class='price'][1], '£,', '')")
has_sale = r.find("contains(//title, 'Sale')")
```

---

## 4. Cached Rust JSON Path (`json_path`, `JsonDocument`)

`Response.json_doc` parses JSON once into a cached Rust `serde_json::Value` and evaluates queries directly in Rust — avoiding repeated Python `json.loads()` allocations:

- **Dot & bracket notation:** `$.user.name`, `items[0].id`, `items[-1].id` (negative indexing), `['special.key']`
- **Wildcards & slices:** `items[*].name`, `items[0:5].id`, `items[::2].name`
- **Recursive descent:** `$..price`, `$..id`
- **Filter predicates:** `[?(@.price > 15 && @.in_stock == true)]`, `[?(@.tag == 'sale' || @.rating >= 4.5)]`, `[?(@.name != null)]`, regex/membership checks

```python
import http_tls
from http_tls import JsonDocument

api = http_tls.get("https://api.example/v1/items")

names = api.json_path("items[*].name")
top2 = api.json_path("items[0:2].name")
filtered = api.json_path("items[?(@.price > 15 && @.in_stock == true)].name")
all_prices = api.json_path("$..price")
last_id = api.find("$.items[-1].id", default=0)

# Standalone JSON document
jdoc = JsonDocument('{"items": [{"id": 1, "price": 25}, {"id": 2, "price": 10}]}')
print(jdoc.json_path("items[?(@.price > 15)].id"))  # [1]
```

---

## 5. ReDoS-Safe DFA Regex (`re`, `re_first`) & Delimiter Slicing (`between`, `between_all`)

`r.re()` and `r.re_first()` compile patterns into Rust's `regex` crate (linear-time $O(n)$ finite-automaton engine, immune to catastrophic backtracking / ReDoS) with a bounded compiled-pattern cache.

```python
# Linear-time Rust DFA regex (returns first capture group if present, else full match)
csrf = r.re_first(r'name="csrf_token"\s+value="([^"]+)"', default="")
all_emails = r.re(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")

# Fast UTF-8 delimiter slicing (zero regex engine overhead)
first_href = r.between('href="', '"', default="")
all_hrefs = r.between_all('href="', '"')
```

---

## 6. Verified Benchmarks

### Synthetic HTML & JSON (`python benchmarks/bench_extraction.py` — 105.7 KB HTML / 500 cards, 33.5 KB JSON)

| Workload | `http_tls` (Pure Rust) | Baseline | Speedup |
| :--- | ---: | ---: | :--- |
| Full HTML5 parse + CSS3 (`500 hrefs`) | **2.87 – 3.02 ms** | `lxml.html`: 16.65 ms · `bs4 (html.parser)`: 57.57–60.23 ms | **5.5x** vs `lxml` · **19x–21x** vs `bs4` |
| Cached DOM CSS3 (`:not(.sold-out) a::attr(href)`) | **0.093 – 0.097 ms** | `BeautifulSoup .select()`: 6.95–7.05 ms | **71.7x – 75.6x** |
| Cached JSON Path `items[*].price` | **0.017 – 0.018 ms** | `json.loads()` + listcomp: 0.283 ms | **15.9x – 16.6x** |
| Cached Recursive JSON Path `$..price` | **0.028 – 0.029 ms** | `json.loads()` + listcomp: 0.283 ms | **9.9x – 10.1x** |
| `between_all()` (`500 hrefs`) | **0.059 – 0.064 ms** | Python `re.compile().findall()`: 0.079 ms | **1.23x – 1.34x** |

### Real-World Heavy HTML (`en.wikipedia.org/wiki/Rust_(programming_language)` — 1.08 MB)

| Workload (1,083,450 bytes) | `http_tls` (Rust) | `lxml.html` (C) | `BeautifulSoup` |
| :--- | ---: | ---: | :--- |
| Full HTML5 parse | **16.18 ms** | 31.93 ms (**1.97x**) | 152.71 ms (`lxml`) / 197.85 ms (`html.parser`) |
| Cached CSS3 (`h2::text`) | **0.160 ms** | — | 10.345 ms (**65x**) |
| Cached CSS3 (`::direct-text`) | **0.151 ms** | — | — |
| Cached XPath (`infobox License`) | **0.889 ms** | 0.644 ms | — |
