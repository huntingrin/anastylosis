//! rc-driver-web: a real L2 driver for http(s) targets.
//!
//! The driver fetches one document, its stylesheets and `/robots.txt`, then
//! emits graded claims about structure, assets and the technology stack.
//! Observed facts are `O`, derivations are `D`, inferences are `I`. The driver
//! never writes files, never mutates a ledger, and never panics on bad input:
//! the worst case is one `probe.error` claim.

mod fetch;
mod scan;

use std::time::Duration;

use rc_core::{Artifact, Claim, Domain, Grade, Hash, Method};
use rc_models::{ModelClient, ModelConfig, ModelError};
use rc_probe::Driver;
use serde_json::{Value, json};
use url::Url;

pub const DRIVER_ID: &str = "rc-driver-web";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Whole-probe wall clock. Every stage draws from this pot.
const PROBE_BUDGET: Duration = Duration::from_secs(15);
const DOCUMENT_BUDGET: Duration = Duration::from_secs(8);
const ROBOTS_BUDGET: Duration = Duration::from_secs(3);
const STYLESHEET_BUDGET: Duration = Duration::from_secs(2);

const MAX_DOCUMENT_BYTES: u64 = 2 * 1024 * 1024;
const MAX_ROBOTS_BYTES: u64 = 64 * 1024;
const MAX_STYLESHEET_BYTES: u64 = 512 * 1024;
const MAX_STYLESHEETS: usize = 3;

#[derive(Debug, Default, Clone, Copy)]
pub struct WebDriver;

impl Driver for WebDriver {
    fn id(&self) -> &'static str {
        DRIVER_ID
    }

    fn accepts(&self, artifact: &Artifact) -> bool {
        artifact.uri.starts_with("http://") || artifact.uri.starts_with("https://")
    }

    fn probe(&self, artifact: &Artifact) -> Vec<Claim> {
        let deadline = fetch::Deadline::new(PROBE_BUDGET);
        match run(artifact, &deadline) {
            Ok(claims) => claims,
            Err(error) => vec![claim(
                artifact,
                "probe.error",
                json!(error),
                Grade::I,
                Vec::new(),
                json!({"url": artifact.uri}),
            )],
        }
    }
}

pub fn driver() -> Box<dyn Driver> {
    Box::new(WebDriver)
}

fn run(artifact: &Artifact, deadline: &fetch::Deadline) -> Result<Vec<Claim>, String> {
    let base = Url::parse(&artifact.uri)
        .map_err(|error| format!("invalid url {}: {error}", artifact.uri))?;

    let document = fetch::get(
        deadline,
        artifact.uri.as_str(),
        MAX_DOCUMENT_BYTES,
        DOCUMENT_BUDGET,
        "document",
    )?;

    let document_hash = Hash::of_bytes(&document.body);
    let document_params = json!({"url": artifact.uri, "stage": "document"});
    let mut claims = vec![
        claim(
            artifact,
            "http.status",
            json!(document.status),
            Grade::O,
            vec![document_hash.clone()],
            document_params.clone(),
        ),
        claim(
            artifact,
            "http.content_type",
            json!(document.content_type),
            Grade::O,
            vec![document_hash.clone()],
            document_params.clone(),
        ),
        claim(
            artifact,
            "http.final_url",
            json!(document.final_url),
            Grade::O,
            vec![document_hash.clone()],
            document_params.clone(),
        ),
        claim(
            artifact,
            "http.bytes",
            json!({"bytes": document.body.len(), "truncated": document.truncated}),
            Grade::O,
            vec![document_hash.clone()],
            document_params,
        ),
    ];

    let text = String::from_utf8_lossy(&document.body).into_owned();
    let is_html =
        document.content_type.to_ascii_lowercase().contains("html") || looks_like_html(&text);

    let mut facts = scan::HtmlFacts::default();
    if is_html {
        facts = scan::parse_html(&text, &base);
        emit_html_claims(artifact, &facts, &document_hash, &mut claims);
    }

    emit_robots_claim(artifact, &base, deadline, &mut claims);

    let (css, _css_hashes) = fetch_stylesheets(artifact, &base, deadline, &facts, &mut claims);

    if is_html {
        if let Some(generator) = &facts.generator {
            claims.push(claim(
                artifact,
                "tech.generator",
                json!(generator),
                Grade::D,
                vec![document_hash.clone()],
                json!({"url": artifact.uri, "source": "meta[name=generator]"}),
            ));
        }
        let stack = scan::tech_stack(&facts, &text, &css, &document.headers);
        claims.push(claim(
            artifact,
            "tech.stack",
            json!(stack),
            Grade::D,
            vec![document_hash.clone()],
            json!({"url": artifact.uri, "source": "fingerprints"}),
        ));
    }

    emit_purpose(artifact, &base, &facts, deadline, &mut claims);

    claims.push(claim(
        artifact,
        "browser.runtime",
        json!({
            "available": false,
            "reason": "no Playwright sidecar configured for this lane"
        }),
        Grade::I,
        Vec::new(),
        json!({"url": artifact.uri}),
    ));

    Ok(claims)
}

fn looks_like_html(text: &str) -> bool {
    let head = text.trim_start().to_ascii_lowercase();
    head.starts_with("<!doctype html") || head.starts_with("<html")
}

fn emit_html_claims(
    artifact: &Artifact,
    facts: &scan::HtmlFacts,
    document_hash: &Hash,
    claims: &mut Vec<Claim>,
) {
    let evidence = vec![document_hash.clone()];
    let params = json!({"url": artifact.uri, "stage": "document"});
    let mut push = |predicate: &str, value: Value| {
        claims.push(claim(
            artifact,
            predicate,
            value,
            Grade::O,
            evidence.clone(),
            params.clone(),
        ));
    };

    if let Some(title) = &facts.title {
        push("html.title", json!(title));
    }
    if let Some(lang) = &facts.lang {
        push("html.lang", json!(lang));
    }
    if let Some(description) = &facts.description {
        push("html.meta.description", json!(description));
    }
    push("html.headings", json!(facts.headings));
    push(
        "html.links",
        json!({
            "internal": facts.internal_links,
            "external": facts.external_links,
            "anchors": facts.anchor_links,
        }),
    );
    push(
        "html.scripts",
        json!({"count": facts.script_count, "srcs": facts.script_srcs}),
    );
    push(
        "html.stylesheets",
        json!({"count": facts.stylesheet_count, "hrefs": facts.stylesheet_hrefs}),
    );
    push(
        "html.images",
        json!({"count": facts.image_count, "items": facts.images}),
    );
    push("html.forms", json!(facts.form_count));
    push("html.data_attributes", json!(facts.data_attribute_count));
}

fn emit_robots_claim(
    artifact: &Artifact,
    base: &Url,
    deadline: &fetch::Deadline,
    claims: &mut Vec<Claim>,
) {
    let Ok(robots_url) = base.join("/robots.txt") else {
        return;
    };
    let Ok(robots) = fetch::get(
        deadline,
        robots_url.as_str(),
        MAX_ROBOTS_BYTES,
        ROBOTS_BUDGET,
        "robots",
    ) else {
        return;
    };
    let facts = scan::robots(&String::from_utf8_lossy(&robots.body));
    claims.push(claim(
        artifact,
        "site.robots",
        json!({
            "exists": robots.status == 200 && !robots.body.is_empty(),
            "sitemaps": facts.sitemaps,
            "disallow_count": facts.disallow_count,
        }),
        Grade::O,
        vec![Hash::of_bytes(&robots.body)],
        json!({"url": robots_url.as_str()}),
    ));
}

/// Fetch up to three same-origin stylesheets and emit `css.*` claims.
fn fetch_stylesheets(
    artifact: &Artifact,
    base: &Url,
    deadline: &fetch::Deadline,
    facts: &scan::HtmlFacts,
    claims: &mut Vec<Claim>,
) -> (String, Vec<Hash>) {
    let mut css = String::new();
    let mut hashes: Vec<Hash> = Vec::new();
    let mut bytes = 0usize;

    for href in facts.stylesheet_hrefs.iter().take(MAX_STYLESHEETS) {
        let Ok(url) = base.join(href) else {
            continue;
        };
        if !fetch::same_origin(base, &url) {
            continue;
        }
        let Ok(sheet) = fetch::get(
            deadline,
            url.as_str(),
            MAX_STYLESHEET_BYTES,
            STYLESHEET_BUDGET,
            "stylesheet",
        ) else {
            continue;
        };
        if sheet.status != 200 {
            continue;
        }
        bytes += sheet.body.len();
        hashes.push(Hash::of_bytes(&sheet.body));
        css.push_str(&String::from_utf8_lossy(&sheet.body));
        css.push('\n');
    }

    if hashes.is_empty() {
        return (css, hashes);
    }

    let params = json!({"url": artifact.uri, "sheets": hashes.len()});
    claims.push(claim(
        artifact,
        "css.size",
        json!({"sheets": hashes.len(), "bytes": bytes}),
        Grade::O,
        hashes.clone(),
        params.clone(),
    ));
    let palette: Vec<Value> = scan::palette(&css)
        .into_iter()
        .map(|(color, count)| json!({"color": color, "count": count}))
        .collect();
    claims.push(claim(
        artifact,
        "css.palette",
        json!(palette),
        Grade::D,
        hashes.clone(),
        params.clone(),
    ));
    let fonts: Vec<Value> = scan::font_families(&css)
        .into_iter()
        .map(|(family, count)| json!({"family": family, "count": count}))
        .collect();
    claims.push(claim(
        artifact,
        "css.font_families",
        json!(fonts),
        Grade::D,
        hashes.clone(),
        params.clone(),
    ));
    claims.push(claim(
        artifact,
        "css.rule_count",
        json!(scan::rule_count(&css)),
        Grade::D,
        hashes.clone(),
        params,
    ));

    (css, hashes)
}

/// `page.purpose` needs a vision model plus a resolvable `og:image`. This lane
/// does not link `rc-models`, so the honest outcome is an `unavailable` claim.
const PURPOSE_PROMPT: &str = "Describe the product purpose of this page in one sentence.";
const PURPOSE_IMAGE_CAP: u64 = 2 * 1024 * 1024;
const PURPOSE_IMAGE_BUDGET: Duration = Duration::from_secs(5);

/// Optional VLM enrichment. Only runs when a model key is configured, and it
/// never fails the probe: budget and transport problems become `I` claims.
fn emit_purpose(
    artifact: &Artifact,
    base: &Url,
    facts: &scan::HtmlFacts,
    deadline: &fetch::Deadline,
    claims: &mut Vec<Claim>,
) {
    let config = ModelConfig::from_env();
    if !config.is_configured() {
        return;
    }
    let Some(og_image) = facts.og_image.as_ref().and_then(|src| base.join(src).ok()) else {
        return;
    };
    if og_image.origin() != base.origin() && og_image.scheme() != "https" {
        return;
    }

    let params = json!({
        "url": artifact.uri,
        "og_image": og_image.as_str(),
        "model": config.cheap_model,
    });
    let image = match fetch::get(
        deadline,
        og_image.as_str(),
        PURPOSE_IMAGE_CAP,
        PURPOSE_IMAGE_BUDGET,
        "og:image",
    ) {
        Ok(fetched) if fetched.status < 400 => fetched.body,
        Ok(fetched) => {
            claims.push(claim(
                artifact,
                "page.purpose.unavailable",
                json!({"reason": format!("http {}", fetched.status), "og_image": og_image.as_str()}),
                Grade::I,
                Vec::new(),
                params,
            ));
            return;
        }
        Err(reason) => {
            claims.push(claim(
                artifact,
                "page.purpose.unavailable",
                json!({"reason": reason, "og_image": og_image.as_str()}),
                Grade::I,
                Vec::new(),
                params,
            ));
            return;
        }
    };
    if image.is_empty() {
        claims.push(claim(
            artifact,
            "page.purpose.unavailable",
            json!({"reason": "empty image", "og_image": og_image.as_str()}),
            Grade::I,
            Vec::new(),
            params,
        ));
        return;
    }

    let image_hash = Hash::of_bytes(&image);
    let model = config.cheap_model.clone();
    let mut client = ModelClient::new(config);
    let images = vec![image];
    match client.complete(&model, PURPOSE_PROMPT, &images) {
        Ok((text, usage)) => claims.push(claim(
            artifact,
            "page.purpose",
            json!({"text": text, "model": usage.model, "prompt_hash": usage.prompt_hash}),
            Grade::I,
            vec![image_hash],
            params,
        )),
        Err(error) => {
            if matches!(
                error.downcast_ref::<ModelError>(),
                Some(ModelError::BudgetExceeded { .. })
            ) {
                claims.push(claim(
                    artifact,
                    "page.purpose.skipped",
                    json!({"reason": "budget", "og_image": og_image.as_str()}),
                    Grade::I,
                    Vec::new(),
                    params,
                ));
            } else {
                claims.push(claim(
                    artifact,
                    "page.purpose.unavailable",
                    json!({"reason": error.to_string(), "og_image": og_image.as_str()}),
                    Grade::I,
                    Vec::new(),
                    params,
                ));
            }
        }
    }
}

fn claim(
    artifact: &Artifact,
    predicate: &str,
    value: Value,
    grade: Grade,
    evidence: Vec<Hash>,
    params: Value,
) -> Claim {
    Claim::new(
        Domain::Web,
        artifact.hash.to_string(),
        predicate,
        value,
        grade,
        evidence,
        Method::new(DRIVER_ID, VERSION).with_params(params),
        artifact.hash.clone(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::Format;

    #[test]
    fn accepts_only_http_urls() {
        let web = Artifact::new(
            Hash::of_bytes(b"a"),
            "https://example.com",
            0,
            Format::Unknown,
        );
        let plain = Artifact::new(Hash::of_bytes(b"b"), "example.com", 0, Format::Unknown);
        let local = Artifact::new(Hash::of_bytes(b"c"), "/tmp/a", 1, Format::Text);
        let driver = WebDriver;
        assert_eq!(driver.id(), "rc-driver-web");
        assert!(driver.accepts(&web));
        assert!(!driver.accepts(&plain));
        assert!(!driver.accepts(&local));
    }
}
