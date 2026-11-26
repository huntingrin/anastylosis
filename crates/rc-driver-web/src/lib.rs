//! rc-driver-web: a real L2 driver for http(s) targets.
//!
//! The driver fetches one document, its stylesheets and `/robots.txt`, then
//! emits graded claims about structure, assets and the technology stack.
//! Observed facts are `O`, derivations are `D`, inferences are `I`. Fetched
//! bodies are copied into the content-addressed artifact store when an output
//! directory is configured, so a later gate can resolve their hashes; a store
//! failure becomes an `I` claim instead of failing the probe. The driver never
//! mutates a ledger and never panics on bad input: the worst case is one
//! `probe.error` claim.

mod fetch;
mod scan;

use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

use rc_core::{Artifact, ArtifactStore, Claim, Domain, Grade, Hash, Method};
use rc_models::{ModelClient, ModelConfig, ModelError};
use rc_probe::{Driver, DriverConfig, ProbeReport, SubResource};
use serde_json::{Value, json};
use url::Url;

pub const DRIVER_ID: &str = "rc-driver-web";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Whole-probe wall clock. Every stage draws from this pot, and the pot is
/// larger than the sum of the stage caps so a slow document can never starve
/// the media fetch that follows it: document 8 s + robots 3 s + 3 sheets × 2 s
/// still leaves more than [`MEDIA_BUDGET`]. The per-request timeout is
/// therefore the binding limit for the first asset, not the pot.
const PROBE_BUDGET: Duration = Duration::from_secs(60);
const DOCUMENT_BUDGET: Duration = Duration::from_secs(8);
const ROBOTS_BUDGET: Duration = Duration::from_secs(3);
const STYLESHEET_BUDGET: Duration = Duration::from_secs(2);
/// A page video is tens of megabytes: a real 22 MB clip on a ~1.6 MB/s direct
/// link needs ~14 s, so the budget is set well above the transfer and only the
/// [`MAX_MEDIA_ASSET_BYTES`] cap can end it early.
const MEDIA_BUDGET: Duration = Duration::from_secs(30);

const MAX_DOCUMENT_BYTES: u64 = 2 * 1024 * 1024;
const MAX_ROBOTS_BYTES: u64 = 64 * 1024;
const MAX_STYLESHEET_BYTES: u64 = 512 * 1024;
const MAX_STYLESHEETS: usize = 3;
/// Referenced media is handed to the engine as a child artifact, so both the
/// count and the per-asset bytes are capped: one page is not a crawler.
const MAX_MEDIA_ASSETS: usize = 8;
const MAX_MEDIA_ASSET_BYTES: u64 = 32 * 1024 * 1024;
/// Extensions the media driver can parse from magic bytes. Anything else is
/// left as a plain reference rather than downloaded blindly.
const MEDIA_EXTENSIONS: &[&str] = &["mp4", "m4v", "mov", "png", "jpg", "jpeg"];

#[derive(Debug, Default, Clone)]
pub struct WebDriver {
    out_dir: Option<PathBuf>,
}

impl WebDriver {
    pub fn new(out_dir: Option<PathBuf>) -> Self {
        Self { out_dir }
    }
}

impl Driver for WebDriver {
    fn id(&self) -> &'static str {
        DRIVER_ID
    }

    fn accepts(&self, artifact: &Artifact) -> bool {
        artifact.uri.starts_with("http://") || artifact.uri.starts_with("https://")
    }

    fn probe(&self, artifact: &Artifact) -> Vec<Claim> {
        self.probe_report(artifact).claims
    }

    fn probe_report(&self, artifact: &Artifact) -> ProbeReport {
        let deadline = fetch::Deadline::new(PROBE_BUDGET);
        match run(artifact, &deadline, self.out_dir.as_deref()) {
            Ok(report) => report,
            Err(error) => ProbeReport {
                claims: vec![claim(
                    artifact,
                    "probe.error",
                    json!(error),
                    Grade::I,
                    Vec::new(),
                    json!({"url": artifact.uri}),
                )],
                sub_resources: Vec::new(),
            },
        }
    }
}

pub fn driver(config: &DriverConfig) -> Box<dyn Driver> {
    Box::new(WebDriver::new(config.out_dir.clone()))
}

fn run(
    artifact: &Artifact,
    deadline: &fetch::Deadline,
    out_dir: Option<&Path>,
) -> Result<ProbeReport, String> {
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
    // The URL is a locator; the fetched bytes are the artifact. Re-key every
    // page claim to the document's content address so the subject it names is
    // the file the store holds.
    let page = Artifact::new(
        document_hash.clone(),
        artifact.uri.clone(),
        document.body.len() as u64,
        artifact.format,
    );
    let store = out_dir.map(ArtifactStore::new);
    let document_params = json!({"url": artifact.uri, "stage": "document"});
    let mut claims = vec![
        claim(
            &page,
            "http.status",
            json!(document.status),
            Grade::O,
            vec![document_hash.clone()],
            document_params.clone(),
        ),
        claim(
            &page,
            "http.content_type",
            json!(document.content_type),
            Grade::O,
            vec![document_hash.clone()],
            document_params.clone(),
        ),
        claim(
            &page,
            "http.final_url",
            json!(document.final_url),
            Grade::O,
            vec![document_hash.clone()],
            document_params.clone(),
        ),
        claim(
            &page,
            "http.bytes",
            json!({"bytes": document.body.len(), "truncated": document.truncated}),
            Grade::O,
            vec![document_hash.clone()],
            document_params,
        ),
    ];
    store_body(
        store.as_ref(),
        &page,
        "document",
        &document_hash,
        &document.body,
        &mut claims,
    );

    let text = String::from_utf8_lossy(&document.body).into_owned();
    let is_html =
        document.content_type.to_ascii_lowercase().contains("html") || looks_like_html(&text);

    let mut facts = scan::HtmlFacts::default();
    if is_html {
        facts = scan::parse_html(&text, &base);
        emit_html_claims(&page, &facts, &document_hash, &mut claims);
    }

    emit_robots_claim(&page, &base, deadline, store.as_ref(), &mut claims);

    let (css, _css_hashes) =
        fetch_stylesheets(&page, &base, deadline, &facts, store.as_ref(), &mut claims);

    let sub_resources = if is_html {
        fetch_media_refs(&page, &base, deadline, &facts, &mut claims)
    } else {
        Vec::new()
    };

    if is_html {
        if let Some(generator) = &facts.generator {
            claims.push(claim(
                &page,
                "tech.generator",
                json!(generator),
                Grade::D,
                vec![document_hash.clone()],
                json!({"url": artifact.uri, "source": "meta[name=generator]"}),
            ));
        }
        let stack = scan::tech_stack(&facts, &text, &css, &document.headers);
        claims.push(claim(
            &page,
            "tech.stack",
            json!(stack),
            Grade::D,
            vec![document_hash.clone()],
            json!({"url": artifact.uri, "source": "fingerprints"}),
        ));
    }

    emit_purpose(&page, &base, &facts, deadline, out_dir, &mut claims);

    claims.push(claim(
        &page,
        "browser.runtime",
        json!({
            "available": false,
            "reason": "no Playwright sidecar configured for this lane"
        }),
        Grade::I,
        Vec::new(),
        json!({"url": artifact.uri}),
    ));

    Ok(ProbeReport {
        claims,
        sub_resources,
    })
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
    push(
        "html.media",
        json!({
            "count": facts.media_refs.len(),
            "items": facts
                .media_refs
                .iter()
                .map(|media| json!({"tag": media.tag, "src": media.src}))
                .collect::<Vec<_>>(),
        }),
    );
    push("html.forms", json!(facts.form_count));
    push("html.data_attributes", json!(facts.data_attribute_count));
}

fn emit_robots_claim(
    artifact: &Artifact,
    base: &Url,
    deadline: &fetch::Deadline,
    store: Option<&ArtifactStore>,
    claims: &mut Vec<Claim>,
) {
    let robots_url = match base.join("/robots.txt") {
        Ok(url) => url,
        Err(error) => {
            claims.push(robots_error(
                artifact,
                base.as_str(),
                &format!("invalid robots url: {error}"),
            ));
            return;
        }
    };
    let robots = match fetch::get(
        deadline,
        robots_url.as_str(),
        MAX_ROBOTS_BYTES,
        ROBOTS_BUDGET,
        "robots",
    ) {
        Ok(robots) => robots,
        Err(reason) => {
            claims.push(robots_error(artifact, robots_url.as_str(), &reason));
            return;
        }
    };

    let hash = Hash::of_bytes(&robots.body);
    store_body(store, artifact, "robots", &hash, &robots.body, claims);
    // A 404 is a fact about the site; any other non-200 status is a failed
    // fetch and must not masquerade as "robots.txt absent".
    if robots.status != 200 && robots.status != 404 {
        let reason = format!("http {}", robots.status);
        claims.push(robots_error(artifact, robots_url.as_str(), &reason));
        return;
    }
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
        vec![hash],
        json!({"url": robots_url.as_str()}),
    ));
}

/// One claim for every robots outcome, so the claim count does not reveal
/// whether the fetch succeeded.
fn robots_error(artifact: &Artifact, url: &str, reason: &str) -> Claim {
    claim(
        artifact,
        "site.robots",
        json!({"exists": null, "error": reason}),
        Grade::I,
        Vec::new(),
        json!({"url": url}),
    )
}

/// Persist a fetched body under its own sha256. Content addressing makes a
/// repeat write a no-op; a store error is recorded as `I` so one unwritable
/// artifact never fails the probe.
fn store_body(
    store: Option<&ArtifactStore>,
    artifact: &Artifact,
    stage: &str,
    hash: &Hash,
    body: &[u8],
    claims: &mut Vec<Claim>,
) {
    let Some(store) = store else {
        return;
    };
    let reason = match store.put_bytes(body) {
        Ok(stored) if &stored == hash => return,
        Ok(stored) => format!("store named {stored} instead of {hash}"),
        Err(error) => error.to_string(),
    };
    claims.push(claim(
        artifact,
        "artifact.store.skipped",
        json!({"stage": stage, "sha256": hash.to_string(), "reason": reason}),
        Grade::I,
        Vec::new(),
        json!({"url": artifact.uri, "stage": stage}),
    ));
}

/// Fetch the first `MAX_STYLESHEETS` (3) same-origin stylesheets and emit
/// `css.*` claims.
///
/// Only those three are processed. `html.stylesheets` may list up to
/// `MAX_STYLESHEET_HREFS` (20) declared hrefs, but each of the three yields
/// exactly one claim — `style.ref` when the body arrived, `style.ref.skipped`
/// when it did not — so a page's claim count does not depend on which fetches
/// the network allowed. The `css.*` claims
/// below are emitted whenever the page declared a stylesheet at all, and
/// describe only the sheets that were actually parsed; with none parsed they
/// are `I` inferences, never evidence-less observations.
fn fetch_stylesheets(
    artifact: &Artifact,
    base: &Url,
    deadline: &fetch::Deadline,
    facts: &scan::HtmlFacts,
    store: Option<&ArtifactStore>,
    claims: &mut Vec<Claim>,
) -> (String, Vec<Hash>) {
    let mut css = String::new();
    let mut hashes: Vec<Hash> = Vec::new();
    let mut bytes = 0usize;
    let mut declared = 0usize;

    for href in facts.stylesheet_hrefs.iter().take(MAX_STYLESHEETS) {
        declared += 1;
        let Ok(url) = base.join(href) else {
            claims.push(style_skipped(
                artifact,
                href,
                format!("parse: not a valid URL reference: {href}"),
            ));
            continue;
        };
        if !matches!(url.scheme(), "http" | "https") {
            claims.push(style_skipped(
                artifact,
                url.as_str(),
                format!("parse: unsupported scheme {}", url.scheme()),
            ));
            continue;
        }
        let url_text = url.to_string();
        if !fetch::same_origin(base, &url) {
            claims.push(style_skipped(
                artifact,
                &url_text,
                "cross-origin: not fetched".to_string(),
            ));
            continue;
        }
        let sheet = match fetch::get(
            deadline,
            &url_text,
            MAX_STYLESHEET_BYTES,
            STYLESHEET_BUDGET,
            "stylesheet",
        ) {
            Ok(sheet) if sheet.status == 200 => sheet,
            Ok(sheet) => {
                claims.push(style_skipped(
                    artifact,
                    &url_text,
                    format!("http {}", sheet.status),
                ));
                continue;
            }
            Err(reason) => {
                claims.push(style_skipped(
                    artifact,
                    &url_text,
                    format!("transport: {reason}"),
                ));
                continue;
            }
        };
        bytes += sheet.body.len();
        let hash = Hash::of_bytes(&sheet.body);
        store_body(store, artifact, "stylesheet", &hash, &sheet.body, claims);
        claims.push(claim(
            artifact,
            "style.ref",
            json!({
                "url": url_text,
                "sha256": hash.to_string(),
                "bytes": sheet.body.len(),
                "status": sheet.status,
            }),
            Grade::O,
            vec![hash.clone()],
            json!({"url": artifact.uri, "stage": "stylesheet"}),
        ));
        hashes.push(hash);
        css.push_str(&String::from_utf8_lossy(&sheet.body));
        css.push('\n');
    }

    if declared == 0 {
        return (css, hashes);
    }

    // A page that declared sheets but delivered none cannot honestly report
    // what those sheets contain. G0 forbids an `O` or `D` claim without
    // evidence, so the four facts below degrade to inferences (`I`) carrying
    // the skip reason instead of being fabricated from an empty corpus or
    // dropped (which would make the claim count depend on the network).
    let unavailable = hashes.is_empty();
    let params = if unavailable {
        json!({
            "url": artifact.uri,
            "sheets": 0,
            "reason": "no stylesheet body was fetched",
        })
    } else {
        json!({"url": artifact.uri, "sheets": hashes.len()})
    };
    let (size_grade, derived_grade) = if unavailable {
        (Grade::I, Grade::I)
    } else {
        (Grade::O, Grade::D)
    };
    claims.push(claim(
        artifact,
        "css.size",
        json!({"sheets": hashes.len(), "bytes": bytes}),
        size_grade,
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
        derived_grade,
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
        derived_grade,
        hashes.clone(),
        params.clone(),
    ));
    claims.push(claim(
        artifact,
        "css.rule_count",
        json!(scan::rule_count(&css)),
        derived_grade,
        hashes.clone(),
        params,
    ));

    (css, hashes)
}

/// Fetch up to [`MAX_MEDIA_ASSETS`] parseable media bodies and hand them to the
/// engine as child artifacts. Failures are `I` claims on the page, never a
/// probe error: one unreadable asset does not invalidate the document.
fn fetch_media_refs(
    artifact: &Artifact,
    base: &Url,
    deadline: &fetch::Deadline,
    facts: &scan::HtmlFacts,
    claims: &mut Vec<Claim>,
) -> Vec<SubResource> {
    let mut sub_resources = Vec::new();
    let mut seen: Vec<String> = Vec::new();

    for media in &facts.media_refs {
        if sub_resources.len() >= MAX_MEDIA_ASSETS {
            break;
        }
        let Ok(url) = base.join(&media.src) else {
            continue;
        };
        if !matches!(url.scheme(), "http" | "https") || !is_media_url(&url) {
            continue;
        }
        let url_text = url.to_string();
        if seen.iter().any(|known| known == &url_text) {
            continue;
        }
        seen.push(url_text.clone());

        match fetch::get(
            deadline,
            &url_text,
            MAX_MEDIA_ASSET_BYTES,
            MEDIA_BUDGET,
            "media",
        ) {
            Ok(fetched)
                if fetched.status == 200 && !fetched.truncated && !fetched.body.is_empty() =>
            {
                sub_resources.push(SubResource {
                    relation: "references".to_string(),
                    url: url_text,
                    bytes: fetched.body,
                });
            }
            Ok(fetched) => {
                let reason = if fetched.truncated {
                    format!("body exceeds {MAX_MEDIA_ASSET_BYTES} byte cap")
                } else if fetched.body.is_empty() {
                    "empty body".to_string()
                } else {
                    format!("http {}", fetched.status)
                };
                claims.push(media_skipped(artifact, &url_text, &media.tag, reason));
            }
            Err(reason) => claims.push(media_skipped(artifact, &url_text, &media.tag, reason)),
        }
    }

    sub_resources
}

fn media_skipped(artifact: &Artifact, url: &str, tag: &str, reason: String) -> Claim {
    claim(
        artifact,
        "media.ref.skipped",
        json!({"url": url, "tag": tag, "reason": reason}),
        Grade::I,
        Vec::new(),
        json!({"url": artifact.uri, "stage": "media"}),
    )
}

/// One claim for a stylesheet the driver could not parse, naming both the
/// resource and which step failed (`parse`, `http <status>`, `transport`, or a
/// deliberate `cross-origin` skip).
fn style_skipped(artifact: &Artifact, url: &str, reason: String) -> Claim {
    claim(
        artifact,
        "style.ref.skipped",
        json!({"url": url, "reason": reason}),
        Grade::I,
        Vec::new(),
        json!({"url": artifact.uri, "stage": "stylesheet"}),
    )
}

fn is_media_url(url: &Url) -> bool {
    let extension = url.path().rsplit('.').next().unwrap_or_default();
    MEDIA_EXTENSIONS
        .iter()
        .any(|known| extension.eq_ignore_ascii_case(known))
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
    out_dir: Option<&Path>,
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
    if let Some(dir) = out_dir {
        client = client.with_recorder(dir.join("calls.jsonl"));
    }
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
        let driver = WebDriver::default();
        assert_eq!(driver.id(), "rc-driver-web");
        assert!(driver.accepts(&web));
        assert!(!driver.accepts(&plain));
        assert!(!driver.accepts(&local));
    }
}
