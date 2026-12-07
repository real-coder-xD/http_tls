# Pure Rust Extraction Engine (HTML5 CSS3, XPath 1.0, JSON Path & DFA Regex)

Every `Response` ships with a **100% Pure Rust** extraction layer (`src/extract.rs` + `src/extract/{css,xpath,jsonpath}.rs`) requiring zero external Python packages (`beautifulsoup4`, `lxml`, `parsel`, `selectolax`, `jsonpath-ng`).

## CSS3, XPath 1.0, DOM Navigation & Unified `find()`

```python
import http_tls

r = http_tls.get("https://shop.example/catalog")

# 1. CSS3 selectors (+ :has(), :not(), auto-quoted UTF-8 :contains() / :has-text(),
#    native :contains-own(), Scrapy ::text / ::direct-text / ::own-text / ::attr(), BS4 aliases)
title = r.select_one("title::text", default="")
links = r.css("div.card:not(.sold-out) a.buy::attr(href)")
viet_hits = r.css("p:contains(Giá)::text")                    # auto-quotes UTF-8 unquoted args
direct_only = r.css("div.box:contains-own(Direct)::direct-text")  # excludes nested child tags

card = r.select_one("div.card.featured")
if card is not None:
    print(card.own_text.strip(), card.get_text(" | "))
    print(card.attrib, card.parent.tag, card.next_sibling["data-id"])
    print(r.urljoin(card.find(".//a/@href")))

# 2. Native Rust W3C XPath 1.0 (40/40 verified parity with lxml/libxml2 on live sites)
ids = r.xpath("//div[contains(@class, 'card') and not(contains(@class, 'sold-out'))]/@data-id")
next_h2 = r.xpath_first("//h2[normalize-space(.)='Alpha']/following::h2[1]/text()")
last_id = r.xpath_first("(//div[contains(@class, 'card')])[last()]/@data-id")
even_items = r.xpath("//ol/li[position() mod 2 = 0]//h3/a/@title")

# Top-level scalar, math, string, boolean & id() XPath functions (auto-routed by find())
total_cards = r.find("count(//div[@class='card'])")                   # int
avg_price = r.find("sum(//span[@class='price']/@data-n) div count(//span[@class='price'])")
clean_h1 = r.find("normalize-space(id('firstHeading'))")              # str
abs_url = r.find("concat('https://shop.example', //a[1]/@href)")      # str
clean_num = r.find("translate(//p[@class='price'][1], '£,', '')")     # str
has_sale = r.find("contains(//title, 'Sale')")                        # bool

# 3. Cached DFA Regex (ReDoS-safe O(n)) & Delimiter Slicing
token = r.re_first(r'__TOKEN__\s*=\s*"([^"]+)"', default="")
all_hrefs = r.between_all('href="', '"')
```

## Cached JSON Path (`serde_json` + Filter Predicates)

```python
api = http_tls.get("https://api.example/v1/items")

# Lazily parsed once into Rust JsonDocument (`r.json_doc`) -> 0.018 ms repeated queries
names = api.json_path("items[*].name")
top2 = api.json_path("items[0:2].name")
in_stock_expensive = api.json_path("items[?(@.price > 15 && @.in_stock == true)].name")
all_prices = api.json_path("$..price")
last_id = api.find("$.items[-1].id", default=0)
```

## Verified Benchmarks (`v1.4.4`, Python 3.14)

### Synthetic Benchmark (`python benchmarks/bench_extraction.py` — 105.7 KB HTML / 500 cards)

| Workload | `http_tls v1.4.4` (Rust) | Baseline | Speedup |
| :--- | ---: | ---: | :--- |
| Full HTML5 parse + CSS3 (`500 hrefs`) | **3.02 ms** | `lxml.html`: 16.65 ms · `bs4 (html.parser)`: 57.57 ms | **5.5x** vs `lxml` · **19.1x** vs `bs4` |
| Cached DOM CSS3 (`:not(.sold-out)`) | **0.097 ms** | `BeautifulSoup .select()`: 6.95 ms | **71.7x** |
| Cached JSON Path `items[*].price` | **0.018 ms** | `json.loads()` + listcomp: 0.287 ms | **15.9x** |
| Cached Recursive JSON Path `$..price` | **0.029 ms** | `json.loads()` + listcomp: 0.287 ms | **9.9x** |
| `between_all()` (`500 hrefs`) | **0.059 ms** | Python `re.compile().findall()`: 0.079 ms | **1.34x** |

### Real-World Heavy HTML (`en.wikipedia.org/wiki/Rust_(programming_language)` — 1.08 MB)

| Workload (1,083,450 bytes) | `http_tls v1.4.4` | `lxml.html` (C) | `BeautifulSoup` |
| :--- | ---: | ---: | ---: |
| Full HTML5 parse | **16.18 ms** | 31.93 ms (**1.97x**) | 152.71 ms (`lxml`) / 197.85 ms (`html.parser`) |
| Cached CSS3 (`h2::text`) | **0.160 ms** | — | 10.345 ms (**65x**) |
| Cached CSS3 (`::direct-text`) | **0.151 ms** | — | — |
| Cached XPath (`infobox License`) | **0.889 ms** | 0.644 ms | — |
