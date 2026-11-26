//! Parsing and fingerprinting of fetched documents and stylesheets.
//!
//! Everything here is pure: text in, facts out. No I/O, no panics on
//! malformed input — a document that does not parse simply yields few facts.

use std::collections::BTreeMap;

use scraper::{Html, Selector};
use serde_json::{Value, json};
use url::Url;

use crate::fetch::{header, same_origin};

pub const MAX_HEADINGS: usize = 40;
pub const MAX_SCRIPT_SRCS: usize = 30;
pub const MAX_STYLESHEET_HREFS: usize = 20;
pub const MAX_IMAGES: usize = 30;
/// Media references captured from the document before the driver caps fetches.
pub const MAX_MEDIA_REFS: usize = 24;
pub const MAX_PALETTE: usize = 12;
pub const MAX_FONTS: usize = 8;
/// Class tokens that look like Tailwind utilities before we call it Tailwind.
pub const TAILWIND_TOKEN_THRESHOLD: usize = 30;

/// One media reference found in the document, in document order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaRef {
    pub tag: String,
    pub src: String,
}

/// Facts observed from one HTML document.
#[derive(Debug, Default)]
pub struct HtmlFacts {
    pub title: Option<String>,
    pub lang: Option<String>,
    pub description: Option<String>,
    pub generator: Option<String>,
    pub og_image: Option<String>,
    pub headings: Vec<Value>,
    pub internal_links: usize,
    pub external_links: usize,
    pub anchor_links: usize,
    pub script_count: usize,
    pub script_srcs: Vec<String>,
    pub stylesheet_count: usize,
    pub stylesheet_hrefs: Vec<String>,
    pub image_count: usize,
    pub images: Vec<Value>,
    /// `<video>`, `<source>`, `<audio>`, `<embed>` and `<img>` sources, in
    /// document order and deduped by raw `src`.
    pub media_refs: Vec<MediaRef>,
    pub form_count: usize,
    pub data_attribute_count: usize,
    /// Number of class tokens that look like utility classes.
    pub utility_class_tokens: usize,
}

/// Facts observed from `/robots.txt`.
#[derive(Debug, Default)]
pub struct RobotsFacts {
    pub sitemaps: Vec<String>,
    pub disallow_count: usize,
}

fn selector(spec: &str) -> Selector {
    Selector::parse(spec).unwrap_or_else(|_| {
        // Every spec here is a literal; the fallback keeps a typo from panicking.
        Selector::parse("*").expect("universal selector parses")
    })
}

fn norm(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn element_text(element: &scraper::ElementRef<'_>) -> String {
    norm(&element.text().collect::<Vec<_>>().join(" "))
}

fn non_empty(value: Option<&str>) -> Option<String> {
    value.map(norm).filter(|text| !text.is_empty())
}

/// Record one media `src` in document order, deduped and capped.
fn push_media_ref(facts: &mut HtmlFacts, tag: &str, src: Option<&str>) {
    let src = src.unwrap_or("").trim();
    if src.is_empty() || facts.media_refs.len() >= MAX_MEDIA_REFS {
        return;
    }
    if facts.media_refs.iter().any(|known| known.src == src) {
        return;
    }
    facts.media_refs.push(MediaRef {
        tag: tag.to_string(),
        src: src.to_string(),
    });
}

pub fn parse_html(body: &str, base: &Url) -> HtmlFacts {
    let document = Html::parse_document(body);
    let mut facts = HtmlFacts {
        title: document
            .select(&selector("title"))
            .next()
            .map(|element| element_text(&element))
            .filter(|text| !text.is_empty()),
        lang: document
            .select(&selector("html"))
            .next()
            .and_then(|element| non_empty(element.value().attr("lang"))),
        description: document
            .select(&selector("meta[name=\"description\"]"))
            .next()
            .and_then(|element| non_empty(element.value().attr("content"))),
        generator: document
            .select(&selector("meta[name=\"generator\"]"))
            .next()
            .and_then(|element| non_empty(element.value().attr("content"))),
        og_image: document
            .select(&selector("meta[property=\"og:image\"]"))
            .next()
            .and_then(|element| non_empty(element.value().attr("content"))),
        ..HtmlFacts::default()
    };

    for element in document.select(&selector("h1, h2, h3, h4, h5, h6")) {
        let name = element.value().name();
        let level = name
            .strip_prefix('h')
            .and_then(|digit| digit.parse::<u8>().ok())
            .unwrap_or(0);
        let text = element_text(&element);
        if text.is_empty() {
            continue;
        }
        facts.headings.push(json!({"level": level, "text": text}));
        if facts.headings.len() >= MAX_HEADINGS {
            break;
        }
    }

    for element in document.select(&selector("a[href]")) {
        let href = element.value().attr("href").unwrap_or("").trim();
        if href.is_empty() {
            continue;
        }
        if href.starts_with('#') {
            facts.anchor_links += 1;
        } else if base
            .join(href)
            .is_ok_and(|target| same_origin(base, &target))
        {
            facts.internal_links += 1;
        } else {
            facts.external_links += 1;
        }
    }

    for element in document.select(&selector("script")) {
        facts.script_count += 1;
        if let Some(src) = non_empty(element.value().attr("src")) {
            if facts.script_srcs.len() < MAX_SCRIPT_SRCS {
                facts.script_srcs.push(src);
            }
        }
    }

    for element in document.select(&selector("link")) {
        let rel = element.value().attr("rel").unwrap_or("");
        let is_stylesheet = rel
            .split_ascii_whitespace()
            .any(|token| token.eq_ignore_ascii_case("stylesheet"));
        if !is_stylesheet {
            continue;
        }
        facts.stylesheet_count += 1;
        if let Some(href) = non_empty(element.value().attr("href")) {
            if facts.stylesheet_hrefs.len() < MAX_STYLESHEET_HREFS {
                facts.stylesheet_hrefs.push(href);
            }
        }
    }

    for element in document.select(&selector("img")) {
        facts.image_count += 1;
        let src = element.value().attr("src").unwrap_or("").trim().to_string();
        if facts.images.len() < MAX_IMAGES {
            let alt = element.value().attr("alt").unwrap_or("").trim().to_string();
            facts.images.push(json!({"src": src, "alt": alt}));
        }
        push_media_ref(&mut facts, "img", Some(&src));
    }

    for element in document.select(&selector("video")) {
        push_media_ref(&mut facts, "video", element.value().attr("src"));
        push_media_ref(&mut facts, "video[poster]", element.value().attr("poster"));
    }
    for element in document.select(&selector("source")) {
        push_media_ref(&mut facts, "source", element.value().attr("src"));
    }
    for element in document.select(&selector("audio")) {
        push_media_ref(&mut facts, "audio", element.value().attr("src"));
    }
    for element in document.select(&selector("embed")) {
        push_media_ref(&mut facts, "embed", element.value().attr("src"));
    }

    facts.form_count = document.select(&selector("form")).count();

    for element in document.select(&selector("*")) {
        for (name, value) in element.value().attrs() {
            if name.starts_with("data-") {
                facts.data_attribute_count += 1;
            } else if name == "class" {
                facts.utility_class_tokens += value
                    .split_ascii_whitespace()
                    .filter(|token| looks_like_utility(token))
                    .count();
            }
        }
    }

    facts
}

pub fn robots(body: &str) -> RobotsFacts {
    let mut facts = RobotsFacts::default();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if key.eq_ignore_ascii_case("sitemap") {
            if !value.is_empty() && !facts.sitemaps.iter().any(|known| known == value) {
                facts.sitemaps.push(value.to_string());
            }
        } else if key.eq_ignore_ascii_case("disallow") {
            facts.disallow_count += 1;
        }
    }
    facts.sitemaps.sort();
    facts
}

/// Fingerprint the technology stack from document source, CSS and headers.
pub fn tech_stack(
    facts: &HtmlFacts,
    html: &str,
    css: &str,
    headers: &ureq::http::HeaderMap,
) -> Vec<String> {
    let html = html.to_ascii_lowercase();
    let css = css.to_ascii_lowercase();
    let mut stack: Vec<String> = Vec::new();

    if html.contains("data-reactroot") || html.contains("__react_devtools") {
        push(&mut stack, "react");
    }
    if html.contains("__next_data__") {
        push(&mut stack, "next.js");
    }
    if html.contains("data-v-") || html.contains("__vue__") {
        push(&mut stack, "vue");
    }
    if html.contains("__nuxt__") {
        push(&mut stack, "nuxt");
    }
    if html.contains("svelte-") {
        push(&mut stack, "svelte");
    }
    if html.contains("ng-version") {
        push(&mut stack, "angular");
    }
    if html.contains("wp-content") {
        push(&mut stack, "wordpress");
    }
    if html.contains("cdn.shopify") {
        push(&mut stack, "shopify");
    }
    if facts.utility_class_tokens >= TAILWIND_TOKEN_THRESHOLD {
        push(&mut stack, "tailwind");
    }
    if facts
        .stylesheet_hrefs
        .iter()
        .any(|href| href.to_ascii_lowercase().contains("bootstrap"))
        || css.contains("bootstrap")
    {
        push(&mut stack, "bootstrap");
    }
    if html.contains("hx-get") {
        push(&mut stack, "htmx");
    }
    if html.contains("x-data") {
        push(&mut stack, "alpine");
    }
    if facts
        .script_srcs
        .iter()
        .any(|src| src.to_ascii_lowercase().contains("jquery"))
    {
        push(&mut stack, "jquery");
    }
    if header(headers, "cf-ray").is_some() {
        push(&mut stack, "cloudflare");
    }
    if header(headers, "alt-svc").is_some() {
        push(&mut stack, "http3");
    }
    if header(headers, "strict-transport-security").is_some() {
        push(&mut stack, "hsts");
    }

    stack.sort();
    stack
}

fn push(stack: &mut Vec<String>, name: &str) {
    if !stack.iter().any(|known| known == name) {
        stack.push(name.to_string());
    }
}

/// Heuristic: does this class token look like a utility class?
fn looks_like_utility(token: &str) -> bool {
    let base = token.rsplit(':').next().unwrap_or(token);
    const PREFIXES: &[&str] = &[
        "p-",
        "px-",
        "py-",
        "pt-",
        "pb-",
        "pl-",
        "pr-",
        "m-",
        "mx-",
        "my-",
        "mt-",
        "mb-",
        "ml-",
        "mr-",
        "w-",
        "h-",
        "min-w-",
        "min-h-",
        "max-w-",
        "max-h-",
        "text-",
        "bg-",
        "border",
        "rounded",
        "shadow",
        "flex",
        "grid",
        "gap-",
        "space-x-",
        "space-y-",
        "items-",
        "justify-",
        "font-",
        "leading-",
        "tracking-",
        "opacity-",
        "z-",
        "top-",
        "left-",
        "right-",
        "bottom-",
        "inset-",
        "overflow-",
        "object-",
        "col-",
        "row-",
        "translate-",
        "scale-",
        "rotate-",
        "transition",
        "duration-",
        "ease-",
        "cursor-",
        "select-",
        "fill-",
        "stroke-",
        "list-",
        "whitespace-",
        "break-",
        "align-",
        "place-",
        "content-",
        "aspect-",
        "order-",
        "basis-",
        "divide-",
        "sr-only",
        "not-sr-only",
        "inline",
        "block",
        "hidden",
        "relative",
        "absolute",
        "fixed",
        "sticky",
        "container",
        "underline",
        "uppercase",
        "lowercase",
        "capitalize",
        "truncate",
        "antialiased",
        "grow",
        "shrink",
    ];
    PREFIXES
        .iter()
        .any(|prefix| base == prefix.trim_end_matches('-') || base.starts_with(prefix))
}

/// Hex colors ordered by frequency, ties broken by color value.
pub fn palette(css: &str) -> Vec<(String, usize)> {
    let bytes = css.as_bytes();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'#' {
            index += 1;
            continue;
        }
        let start = index + 1;
        let mut end = start;
        while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
            end += 1;
        }
        let digits = end - start;
        let boundary_before = index == 0 || !bytes[index - 1].is_ascii_alphanumeric();
        let boundary_after = end >= bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if boundary_before && boundary_after && (digits == 3 || digits == 6) {
            let raw = &css[start..end];
            let color = if digits == 3 {
                let mut expanded = String::with_capacity(7);
                expanded.push('#');
                for ch in raw.chars() {
                    expanded.push(ch);
                    expanded.push(ch);
                }
                expanded
            } else {
                format!("#{raw}")
            };
            *counts.entry(color.to_ascii_lowercase()).or_insert(0) += 1;
        }
        index = end.max(index + 1);
    }
    let mut ranked: Vec<(String, usize)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked.truncate(MAX_PALETTE);
    ranked
}

/// First family of each `font-family` declaration, ordered by frequency.
pub fn font_families(css: &str) -> Vec<(String, usize)> {
    let lower = css.to_ascii_lowercase();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut cursor = 0;
    while let Some(offset) = lower[cursor..].find("font-family") {
        let at = cursor + offset;
        cursor = at + "font-family".len();
        let value_start = match lower[cursor..].find(':') {
            Some(colon) => cursor + colon + 1,
            None => break,
        };
        if lower[cursor..value_start].contains(['{', '}']) {
            continue;
        }
        let rest = &lower[value_start..];
        let end = rest.find([';', '}', '{']).unwrap_or(rest.len());
        let first = rest[..end]
            .split(',')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches(['"', '\''])
            .trim();
        if first.is_empty() || first.starts_with("var(") || first == "inherit" || first == "initial"
        {
            continue;
        }
        *counts.entry(first.to_string()).or_insert(0) += 1;
    }
    let mut ranked: Vec<(String, usize)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked.truncate(MAX_FONTS);
    ranked
}

/// Approximate rule count: one `{` opens one rule.
pub fn rule_count(css: &str) -> usize {
    css.bytes().filter(|byte| *byte == b'{').count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palette_counts_and_expands_short_hex() {
        let css = "a{color:#FF0000}b{color:#ff0000}c{color:#abc;border:1px solid #aabbcc}";
        let ranked = palette(css);
        assert!(ranked.contains(&("#ff0000".to_string(), 2)));
        assert!(ranked.contains(&("#aabbcc".to_string(), 2)));
        assert!(ranked.len() <= MAX_PALETTE);
    }

    #[test]
    fn font_families_take_first_family() {
        let css = "@font-face{font-family:\"Inter\";src:url(x)}body{font-family: Inter, Arial, sans-serif}";
        let ranked = font_families(css);
        assert_eq!(ranked[0], ("inter".to_string(), 2));
        assert_eq!(rule_count(css), 2);
    }

    #[test]
    fn tech_detects_known_fingerprints() {
        let html = r#"<html data-reactroot=""><script>window.__NEXT_DATA__ = {}</script>
            <script src="/jquery.min.js"></script><div x-data="{}" hx-get="/x"></div></html>"#;
        let base = Url::parse("https://example.com/").expect("url");
        let facts = parse_html(html, &base);
        let stack = tech_stack(&facts, html, "", &ureq::http::HeaderMap::new());
        for expected in ["react", "next.js", "htmx", "alpine", "jquery"] {
            assert!(
                stack.iter().any(|name| name == expected),
                "missing {expected}: {stack:?}"
            );
        }
        assert!(!stack.iter().any(|name| name == "cloudflare"));
    }

    #[test]
    fn robots_parses_directives() {
        let facts = robots("User-agent: *\nDisallow: /a\nDisallow:\nSitemap: https://x/s.xml\n");
        assert_eq!(facts.disallow_count, 2);
        assert_eq!(facts.sitemaps, vec!["https://x/s.xml".to_string()]);
    }

    #[test]
    fn html_facts_cover_links_and_assets() {
        let base = Url::parse("https://example.com/dir/page").expect("url");
        let html = r##"<html lang="en"><head><title>T</title>
            <link rel="stylesheet" href="/a.css">
            <meta name="description" content="desc">
            </head><body>
            <h2>One</h2><h3>Two</h3>
            <a href="/in">in</a><a href="https://other.test/x">out</a><a href="#top">top</a>
            <img src="/i.png" alt="pic"><form></form><div data-x="1" class="p-4 flex"></div>
            </body></html>"##;
        let facts = parse_html(html, &base);
        assert_eq!(facts.title.as_deref(), Some("T"));
        assert_eq!(facts.headings.len(), 2);
        assert_eq!(
            (
                facts.internal_links,
                facts.external_links,
                facts.anchor_links
            ),
            (1, 1, 1)
        );
        assert_eq!(facts.image_count, 1);
        assert_eq!(facts.form_count, 1);
        assert_eq!(facts.data_attribute_count, 1);
        assert_eq!(facts.stylesheet_hrefs, vec!["/a.css".to_string()]);
    }
}
