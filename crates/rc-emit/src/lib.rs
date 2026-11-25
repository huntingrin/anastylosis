//! rc-emit: the Ring 2 surface.
//!
//! Turns a completed run directory into a *new* artifact set. Nothing is
//! copied from the original: every emitted fact is either backed by a claim
//! (and carries `data-claim="c-…"` or a `// claim: c-…` annotation) or is an
//! explicit, visible unknown. Two emits over the same run directory produce
//! byte-identical output.
//!
//! The emitted `rebuilt/trace.json` maps each content file to the claim ids
//! that justify it; gate G5 consumes it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use rc_core::{Claim, Grade, Ledger};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stack {
    Web,
    Rust,
}

impl Stack {
    fn as_str(self) -> &'static str {
        match self {
            Stack::Web => "web",
            Stack::Rust => "rust",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmitReport {
    pub files: Vec<String>,
    pub claims_used: usize,
}

/// Predicates the web emitter reads. A run dir with none of them cannot be
/// rebuilt into a web scaffold and is reported as an error instead of being
/// filled with invented content.
const WEB_PREDICATES: [&str; 8] = [
    "html.title",
    "html.lang",
    "html.headings",
    "html.links",
    "html.images",
    "css.palette",
    "css.font_families",
    "tech.stack",
];

/// Predicates the Rust emitter reads.
const NATIVE_PREDICATES: [&str; 5] = [
    "binary.imports",
    "binary.exports",
    "binary.libs",
    "binary.lang",
    "binary.arch",
];

struct EmittedFile {
    path: String,
    content: String,
    claims: Vec<String>,
}

/// Emit a new artifact set from the evidence in `run_dir`.
pub fn emit(run_dir: &Path, stack: Stack) -> Result<EmitReport> {
    if !run_dir.is_dir() {
        bail!("run dir {} does not exist", run_dir.display());
    }
    let evidence = run_dir.join("evidence.jsonl");
    let ledger = Ledger::load(&evidence)
        .with_context(|| format!("cannot load claims from {}", evidence.display()))?;

    let mut files = match stack {
        Stack::Web => build_web(&ledger, run_dir)?,
        Stack::Rust => build_rust(&ledger, run_dir)?,
    };

    let (trace, claims_used) = render_trace(stack.as_str(), &files, &ledger);
    files.push(EmittedFile {
        path: "trace.json".to_string(),
        content: trace,
        claims: Vec::new(),
    });

    write_rebuilt(run_dir, &files)?;

    let mut names: Vec<String> = files.iter().map(|file| file.path.clone()).collect();
    names.sort();
    Ok(EmitReport {
        files: names,
        claims_used,
    })
}

// ---------------------------------------------------------------------------
// Ledger helpers
// ---------------------------------------------------------------------------

fn sorted_claims<'a>(ledger: &'a Ledger, predicate: &str) -> Vec<&'a Claim> {
    let mut claims: Vec<&Claim> = ledger
        .claims()
        .iter()
        .filter(|claim| claim.predicate == predicate)
        .collect();
    claims.sort_by(|a, b| a.subject.cmp(&b.subject).then_with(|| a.id.cmp(&b.id)));
    claims
}

fn first_claim<'a>(ledger: &'a Ledger, predicate: &str) -> Option<&'a Claim> {
    sorted_claims(ledger, predicate).into_iter().next()
}

fn first_string_claim<'a>(ledger: &'a Ledger, predicate: &str) -> Option<(&'a Claim, &'a str)> {
    sorted_claims(ledger, predicate)
        .into_iter()
        .find_map(|claim| claim.value.as_str().map(|value| (claim, value)))
}

fn has_predicate(ledger: &Ledger, predicate: &str) -> bool {
    ledger
        .claims()
        .iter()
        .any(|claim| claim.predicate == predicate)
}

fn claim_ids(claims: &[&Claim]) -> Vec<String> {
    claims
        .iter()
        .map(|claim| claim.id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn sorted_set(ids: &BTreeSet<String>) -> Vec<String> {
    ids.iter().cloned().collect()
}

// ---------------------------------------------------------------------------
// Trace
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct Trace {
    version: u8,
    stack: &'static str,
    files: BTreeMap<String, Vec<String>>,
    unmapped_claims: Vec<String>,
}

/// Build `trace.json` plus the number of distinct claim ids it references.
fn render_trace(stack: &'static str, files: &[EmittedFile], ledger: &Ledger) -> (String, usize) {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut used: BTreeSet<String> = BTreeSet::new();

    for file in files {
        if file.claims.is_empty() {
            continue;
        }
        let ids: Vec<String> = file
            .claims
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        used.extend(ids.iter().cloned());
        map.insert(file.path.clone(), ids);
    }

    let unmapped: Vec<String> = ledger
        .claims()
        .iter()
        .map(|claim| claim.id.clone())
        .filter(|id| !used.contains(id))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let trace = Trace {
        version: 1,
        stack,
        files: map,
        unmapped_claims: unmapped,
    };
    let mut text = serde_json::to_string_pretty(&trace).expect("trace is serializable");
    text.push('\n');
    (text, used.len())
}

// ---------------------------------------------------------------------------
// Atomic-ish write
// ---------------------------------------------------------------------------

fn write_rebuilt(run_dir: &Path, files: &[EmittedFile]) -> Result<()> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let staging = run_dir.join(format!(
        ".rc-emit-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let final_dir = run_dir.join("rebuilt");

    if staging.exists() {
        let _ = fs::remove_dir_all(&staging);
    }

    let staged = (|| -> Result<()> {
        fs::create_dir_all(&staging)?;
        for file in files {
            let path = staging.join(&file.path);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&path, file.content.as_bytes())?;
        }
        Ok(())
    })();
    if let Err(error) = staged {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }

    let committed = (|| -> std::io::Result<()> {
        if final_dir.is_dir() {
            fs::remove_dir_all(&final_dir)?;
        } else if final_dir.exists() {
            fs::remove_file(&final_dir)?;
        }
        fs::rename(&staging, &final_dir)
    })();
    if let Err(error) = committed {
        let _ = fs::remove_dir_all(&staging);
        return Err(error.into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Web
// ---------------------------------------------------------------------------

fn build_web(ledger: &Ledger, run_dir: &Path) -> Result<Vec<EmittedFile>> {
    let present = WEB_PREDICATES
        .iter()
        .any(|predicate| has_predicate(ledger, predicate));
    if !present {
        bail!("no web claims in run dir");
    }

    let mut index_used: BTreeSet<String> = BTreeSet::new();
    let index = render_index(ledger, &mut index_used);

    let mut style_used: BTreeSet<String> = BTreeSet::new();
    let styles = render_styles(ledger, &mut style_used);

    let readme_used: BTreeSet<String> = index_used.union(&style_used).cloned().collect();
    let readme = render_web_readme(ledger, &readme_used, run_dir);

    Ok(vec![
        EmittedFile {
            path: "index.html".to_string(),
            content: index,
            claims: sorted_set(&index_used),
        },
        EmittedFile {
            path: "styles.css".to_string(),
            content: styles,
            claims: sorted_set(&style_used),
        },
        EmittedFile {
            path: "README.md".to_string(),
            content: readme,
            claims: sorted_set(&readme_used),
        },
    ])
}

fn render_index(ledger: &Ledger, used: &mut BTreeSet<String>) -> String {
    let title = first_string_claim(ledger, "html.title");
    let lang = first_string_claim(ledger, "html.lang");

    let mut out = String::from("<!DOCTYPE html>\n");
    match lang {
        Some((claim, value)) => {
            used.insert(claim.id.clone());
            let id = claim.id.as_str();
            let value = escape_html(value);
            let _ = writeln!(out, "<html lang=\"{value}\" data-claim=\"{id}\">");
        }
        None => {
            out.push_str("<html>\n<!-- rc: unknown: no readable html.lang claim -->\n");
        }
    }
    out.push_str("<head>\n<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str("<meta name=\"generator\" content=\"rc-emit\">\n");
    if title.is_none() {
        out.push_str("<!-- rc: unknown: no readable html.title claim -->\n");
    }
    let title_text = title
        .map(|(_, value)| escape_html(value))
        .unwrap_or_else(|| "rebuilt scaffold".to_string());
    let _ = writeln!(out, "<title>{title_text}</title>");
    out.push_str("<link rel=\"stylesheet\" href=\"styles.css\">\n</head>\n<body>\n");

    out.push_str("<header class=\"rc-header\">\n");
    match title {
        Some((claim, value)) => {
            used.insert(claim.id.clone());
            let id = claim.id.as_str();
            let value = escape_html(value);
            let _ = writeln!(out, "<h1 data-claim=\"{id}\">{value}</h1>");
        }
        None => {
            out.push_str(
                "<p class=\"rc-unknown\">unknown: no readable <code>html.title</code> claim in evidence</p>\n",
            );
        }
    }
    out.push_str(
        "<p class=\"rc-note\">Rebuilt from graded claims. Facts that no claim supports are shown as explicit unknowns.</p>\n</header>\n<main>\n",
    );

    push_headings(&mut out, ledger, used);
    push_links(&mut out, ledger, used);
    push_images(&mut out, ledger, used);
    push_palette(&mut out, ledger, used);
    push_fonts(&mut out, ledger, used);
    push_stack(&mut out, ledger, used);

    out.push_str(
        "</main>\n<footer>\n<p class=\"rc-note\">Generated by rc-emit. No original markup, CSS, images or URLs were copied.</p>\n</footer>\n</body>\n</html>\n",
    );
    out
}

fn push_headings(out: &mut String, ledger: &Ledger, used: &mut BTreeSet<String>) {
    let claims = sorted_claims(ledger, "html.headings");
    out.push_str("<section class=\"rc-section\">\n<h2 class=\"rc-label\">Document headings</h2>\n");
    if claims.is_empty() {
        out.push_str(
            "<p class=\"rc-unknown\">unknown: no <code>html.headings</code> claim in evidence</p>\n</section>\n",
        );
        return;
    }

    let first = claims[0];
    used.insert(first.id.clone());
    let first_id = first.id.as_str();
    let _ = writeln!(
        out,
        "<div class=\"rc-claim-block\" data-claim=\"{first_id}\">"
    );

    let mut seen: BTreeSet<(u64, String)> = BTreeSet::new();
    let mut rendered = 0usize;
    for claim in &claims {
        let Some(items) = claim.value.as_array() else {
            continue;
        };
        for item in items {
            let level = item
                .get("level")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let Some(text) = item.get("text").and_then(serde_json::Value::as_str) else {
                continue;
            };
            if !seen.insert((level, text.to_string())) {
                continue;
            }
            used.insert(claim.id.clone());
            rendered += 1;
            let id = claim.id.as_str();
            let text = escape_html(text);
            if (1..=6).contains(&level) {
                let _ = writeln!(out, "<h{level} data-claim=\"{id}\">{text}</h{level}>");
            } else {
                let _ = writeln!(
                    out,
                    "<p class=\"rc-heading\" data-claim=\"{id}\">{text}</p>"
                );
            }
        }
    }
    if rendered == 0 {
        out.push_str(
            "<p class=\"rc-unknown\">unknown: the heading claim has no readable entries</p>\n",
        );
    }
    out.push_str("</div>\n</section>\n");
}

fn push_links(out: &mut String, ledger: &Ledger, used: &mut BTreeSet<String>) {
    let claims = sorted_claims(ledger, "html.links");
    out.push_str(
        "<section class=\"rc-section\">\n<h2 class=\"rc-label\">Links (observed counts)</h2>\n",
    );
    let Some(first) = claims.first() else {
        out.push_str(
            "<p class=\"rc-unknown\">unknown: no <code>html.links</code> claim in evidence</p>\n</section>\n",
        );
        return;
    };
    used.insert(first.id.clone());
    let id = first.id.as_str();
    let _ = writeln!(out, "<ul data-claim=\"{id}\">");
    for (key, label) in [
        ("internal", "internal"),
        ("external", "external"),
        ("anchors", "anchor"),
    ] {
        match first.value.get(key).and_then(serde_json::Value::as_u64) {
            Some(count) => {
                let _ = writeln!(out, "<li data-claim=\"{id}\">{label}: {count}</li>");
            }
            None => {
                let _ = writeln!(out, "<li class=\"rc-unknown\">{label}: unknown</li>");
            }
        }
    }
    out.push_str("</ul>\n</section>\n");
}

fn push_images(out: &mut String, ledger: &Ledger, used: &mut BTreeSet<String>) {
    let claims = sorted_claims(ledger, "html.images");
    out.push_str(
        "<section class=\"rc-section\">\n<h2 class=\"rc-label\">Images (placeholders)</h2>\n",
    );
    let Some(first) = claims.first() else {
        out.push_str(
            "<p class=\"rc-unknown\">unknown: no <code>html.images</code> claim in evidence</p>\n</section>\n",
        );
        return;
    };
    used.insert(first.id.clone());
    let id = first.id.as_str();
    let count = first.value.get("count").and_then(serde_json::Value::as_u64);
    let items = first
        .value
        .get("items")
        .and_then(serde_json::Value::as_array);

    match items {
        Some(items) if !items.is_empty() => {
            let _ = writeln!(out, "<div data-claim=\"{id}\">");
            for item in items {
                // Deliberately never read `src`: the original URL is not copied
                // or referenced anywhere in the rebuilt output.
                let alt = item
                    .get("alt")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let alt_attr = if alt.is_empty() {
                    "no alt text observed".to_string()
                } else {
                    escape_html(alt)
                };
                let _ = writeln!(out, "<figure class=\"rc-image\" data-claim=\"{id}\">");
                let _ = writeln!(
                    out,
                    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 320 180\" role=\"img\" aria-label=\"{alt_attr}\" width=\"320\" height=\"180\">"
                );
                out.push_str("<rect width=\"320\" height=\"180\" fill=\"#e5e7eb\"/>\n");
                let _ = writeln!(
                    out,
                    "<text x=\"160\" y=\"82\" text-anchor=\"middle\" font-family=\"sans-serif\" font-size=\"14\" fill=\"#374151\">{alt_attr}</text>"
                );
                let _ = writeln!(
                    out,
                    "<text x=\"160\" y=\"108\" text-anchor=\"middle\" font-family=\"monospace\" font-size=\"10\" fill=\"#6b7280\">{id}</text>"
                );
                out.push_str("</svg>\n");
                let _ = writeln!(out, "<figcaption>{alt_attr}</figcaption>");
                out.push_str("</figure>\n");
            }
            out.push_str("</div>\n");
        }
        _ => {
            match count {
                Some(count) => {
                    let _ = writeln!(
                        out,
                        "<p data-claim=\"{id}\">{count} image(s) observed; the claim carries no item details.</p>"
                    );
                }
                None => {
                    out.push_str("<p class=\"rc-unknown\">unknown: the image claim has no readable count</p>\n");
                }
            }
        }
    }
    out.push_str("</section>\n");
}

fn push_palette(out: &mut String, ledger: &Ledger, used: &mut BTreeSet<String>) {
    let claims = sorted_claims(ledger, "css.palette");
    out.push_str("<section class=\"rc-section\">\n<h2 class=\"rc-label\">Palette</h2>\n");
    let Some(first) = claims.first() else {
        out.push_str(
            "<p class=\"rc-unknown\">unknown: no <code>css.palette</code> claim in evidence</p>\n</section>\n",
        );
        return;
    };
    used.insert(first.id.clone());
    let id = first.id.as_str();

    match first.value.as_array() {
        Some(items) if items.is_empty() => {
            let _ = writeln!(out, "<p data-claim=\"{id}\">0 palette colors observed.</p>");
        }
        Some(items) => {
            let _ = writeln!(out, "<ul class=\"rc-palette\" data-claim=\"{id}\">");
            for item in items {
                let color = item
                    .get("color")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let count = item.get("count").and_then(serde_json::Value::as_u64);
                match safe_color(color) {
                    Some(color) => {
                        let count = count
                            .map(|value| value.to_string())
                            .unwrap_or_else(|| "unknown".to_string());
                        let _ = writeln!(
                            out,
                            "<li data-claim=\"{id}\"><span class=\"rc-swatch\" style=\"background: {color}\"></span><code>{color}</code> <span class=\"rc-count\">{count}</span></li>"
                        );
                    }
                    None => {
                        let _ = writeln!(
                            out,
                            "<li class=\"rc-unknown\">unreadable color value in claim {id}</li>"
                        );
                    }
                }
            }
            out.push_str("</ul>\n");
        }
        None => {
            out.push_str("<p class=\"rc-unknown\">unknown: the palette claim is not a list</p>\n");
        }
    }
    out.push_str("</section>\n");
}

fn push_fonts(out: &mut String, ledger: &Ledger, used: &mut BTreeSet<String>) {
    let claims = sorted_claims(ledger, "css.font_families");
    out.push_str("<section class=\"rc-section\">\n<h2 class=\"rc-label\">Font families</h2>\n");
    let Some(first) = claims.first() else {
        out.push_str(
            "<p class=\"rc-unknown\">unknown: no <code>css.font_families</code> claim in evidence</p>\n</section>\n",
        );
        return;
    };
    used.insert(first.id.clone());
    let id = first.id.as_str();

    match first.value.as_array() {
        Some(items) if items.is_empty() => {
            let _ = writeln!(out, "<p data-claim=\"{id}\">0 font families observed.</p>");
        }
        Some(items) => {
            let _ = writeln!(out, "<ul data-claim=\"{id}\">");
            for item in items {
                let family = item
                    .get("family")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let count = item.get("count").and_then(serde_json::Value::as_u64);
                match safe_font(family) {
                    Some(family) => {
                        let count = count
                            .map(|value| value.to_string())
                            .unwrap_or_else(|| "unknown".to_string());
                        let family = escape_html(family);
                        let _ = writeln!(
                            out,
                            "<li data-claim=\"{id}\"><code>{family}</code> <span class=\"rc-count\">{count}</span></li>"
                        );
                    }
                    None => {
                        let _ = writeln!(
                            out,
                            "<li class=\"rc-unknown\">unreadable font family in claim {id}</li>"
                        );
                    }
                }
            }
            out.push_str("</ul>\n");
        }
        None => {
            out.push_str("<p class=\"rc-unknown\">unknown: the font claim is not a list</p>\n");
        }
    }
    out.push_str("</section>\n");
}

fn push_stack(out: &mut String, ledger: &Ledger, used: &mut BTreeSet<String>) {
    let claims = sorted_claims(ledger, "tech.stack");
    out.push_str(
        "<section class=\"rc-section\">\n<h2 class=\"rc-label\">Technology fingerprints</h2>\n",
    );
    let Some(first) = claims.first() else {
        out.push_str(
            "<p class=\"rc-unknown\">unknown: no <code>tech.stack</code> claim in evidence</p>\n</section>\n",
        );
        return;
    };
    used.insert(first.id.clone());
    let id = first.id.as_str();

    match first.value.as_array() {
        Some(items) if items.is_empty() => {
            let _ = writeln!(
                out,
                "<p data-claim=\"{id}\">0 technology fingerprints matched.</p>"
            );
        }
        Some(items) => {
            let _ = writeln!(out, "<ul data-claim=\"{id}\">");
            for item in items {
                if let Some(name) = item.as_str() {
                    let name = escape_html(name);
                    let _ = writeln!(out, "<li data-claim=\"{id}\">{name}</li>");
                }
            }
            out.push_str("</ul>\n");
        }
        None => {
            out.push_str("<p class=\"rc-unknown\">unknown: the stack claim is not a list</p>\n");
        }
    }
    out.push_str("</section>\n");
}

fn render_styles(ledger: &Ledger, used: &mut BTreeSet<String>) -> String {
    let mut out = String::from(
        "/* Generated by rc-emit. Neutral scaffold layout; no original CSS was copied. */\n",
    );
    let mut props = String::new();

    if let Some(claim) = first_claim(ledger, "css.palette") {
        let colors = palette_colors(claim);
        if !colors.is_empty() {
            used.insert(claim.id.clone());
            let _ = writeln!(out, "/* claim: {} */", claim.id);
            for (index, color) in colors.iter().enumerate() {
                let _ = writeln!(props, "  --rc-color-{}: {color};", index + 1);
            }
        }
    }

    if let Some(claim) = first_claim(ledger, "css.font_families") {
        let fonts = font_families(claim);
        if !fonts.is_empty() {
            used.insert(claim.id.clone());
            let _ = writeln!(out, "/* claim: {} */", claim.id);
            for (index, font) in fonts.iter().enumerate() {
                let _ = writeln!(props, "  --rc-font-{}: {};", index + 1, css_font(font));
            }
        }
    }

    out.push_str(
        ":root {\n  color-scheme: light dark;\n  --rc-space: 1rem;\n  --rc-measure: 68ch;\n",
    );
    out.push_str(&props);
    out.push_str(
        "}\n\n* { box-sizing: border-box; }\n\nbody {\n  margin: 0;\n  background: Canvas;\n  color: CanvasText;\n  font-family: var(--rc-font-1, system-ui, sans-serif);\n  line-height: 1.55;\n}\n\n.rc-header,\nmain,\nfooter {\n  max-width: var(--rc-measure);\n  margin: 0 auto;\n  padding: 0 var(--rc-space);\n}\n\n.rc-header { padding-top: 2rem; }\nmain { padding-bottom: 2rem; }\n\n.rc-label {\n  font-size: 0.75rem;\n  letter-spacing: 0.08em;\n  text-transform: uppercase;\n  opacity: 0.7;\n}\n\n.rc-section {\n  margin: 2rem 0;\n  padding-top: 1rem;\n  border-top: 1px solid currentColor;\n}\n\n.rc-unknown {\n  border: 1px dashed currentColor;\n  padding: 0.5rem 0.75rem;\n  opacity: 0.8;\n}\n\n.rc-image svg {\n  display: block;\n  max-width: 100%;\n  height: auto;\n}\n\n.rc-palette {\n  display: flex;\n  flex-wrap: wrap;\n  gap: 0.75rem;\n  list-style: none;\n  padding: 0;\n}\n\n.rc-swatch {\n  display: inline-block;\n  width: 1rem;\n  height: 1rem;\n  border: 1px solid currentColor;\n  vertical-align: middle;\n}\n\n.rc-count {\n  opacity: 0.65;\n  font-size: 0.85em;\n}\n\nfooter {\n  padding-bottom: 2rem;\n  font-size: 0.85em;\n  opacity: 0.75;\n}\n",
    );
    out
}

fn palette_colors(claim: &Claim) -> Vec<&str> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut colors = Vec::new();
    if let Some(items) = claim.value.as_array() {
        for item in items {
            let Some(raw) = item.get("color").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(color) = safe_color(raw) else {
                continue;
            };
            if seen.insert(color) {
                colors.push(color);
            }
        }
    }
    colors
}

fn font_families(claim: &Claim) -> Vec<&str> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut fonts = Vec::new();
    if let Some(items) = claim.value.as_array() {
        for item in items {
            let Some(raw) = item.get("family").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(font) = safe_font(raw) else {
                continue;
            };
            if seen.insert(font) {
                fonts.push(font);
            }
        }
    }
    fonts
}

fn render_web_readme(ledger: &Ledger, used: &BTreeSet<String>, run_dir: &Path) -> String {
    let mut out = String::from("# Rebuilt web scaffold\n\n");
    out.push_str(
        "Emitted by `rc-emit` from the graded claims in `evidence.jsonl`. This is a neutral rebuild: no original HTML, CSS, images or URLs were copied.\n\n",
    );
    out.push_str("## Known\n\n");
    let _ = writeln!(
        out,
        "- Ledger: {} claim(s) — O (observed): {}, D (derived): {}, I (inferred): {}, S (speculative): {}.",
        ledger.len(),
        ledger.count(Grade::O),
        ledger.count(Grade::D),
        ledger.count(Grade::I),
        ledger.count(Grade::S)
    );
    let _ = writeln!(out, "- Claims used by this rebuild: {}.", used.len());
    let _ = writeln!(
        out,
        "- Ledger claims not used: {} (listed in `rebuilt/trace.json` as `unmapped_claims`).",
        ledger.len().saturating_sub(used.len())
    );
    out.push_str("\n### Claims used\n\n| Claim | Predicate | Grade |\n| --- | --- | --- |\n");
    for id in used {
        if let Some(claim) = ledger.claims().iter().find(|claim| &claim.id == id) {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | {} ({}) |",
                claim.id,
                md_inline(&claim.predicate),
                claim.grade.as_str(),
                claim.grade.label()
            );
        }
    }

    out.push_str("\n## Unknown\n\n");
    let missing: Vec<&str> = WEB_PREDICATES
        .iter()
        .copied()
        .filter(|predicate| !has_predicate(ledger, predicate))
        .collect();
    if missing.is_empty() {
        out.push_str("- Every web fact this emitter reads has at least one claim.\n");
    } else {
        for predicate in missing {
            let _ = writeln!(
                out,
                "- `{predicate}`: no claim in the ledger; the page shows an explicit unknown placeholder."
            );
        }
    }
    out.push_str("- Image URLs are intentionally not reproduced; image placeholders carry only observed alt text and claim ids.\n");
    out.push_str(
        "- Layout and styling are a neutral scaffold, not a copy of the original design.\n",
    );
    out.push_str("- When several claims share a predicate, this emitter uses the first by subject then claim id; the rest remain in `unmapped_claims`.\n");

    out.push_str("\n## Verify\n\n```sh\n");
    let _ = writeln!(out, "rc gate --level L3 {}", shell_quote(run_dir));
    out.push_str("```\n");
    out
}

// ---------------------------------------------------------------------------
// Rust
// ---------------------------------------------------------------------------

struct Stub {
    original: String,
    ident: String,
    claims: Vec<String>,
}

struct RustFacts {
    lang: String,
    arch: Option<String>,
    imports: Vec<String>,
    libs: Vec<String>,
    stubs: Vec<Stub>,
    lang_ids: Vec<String>,
    arch_ids: Vec<String>,
    import_ids: Vec<String>,
    lib_ids: Vec<String>,
    export_ids: Vec<String>,
}

impl RustFacts {
    fn cargo_ids(&self) -> Vec<String> {
        self.lang_ids
            .iter()
            .chain(&self.arch_ids)
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn evidence_ids(&self) -> Vec<String> {
        self.lang_ids
            .iter()
            .chain(&self.arch_ids)
            .chain(&self.import_ids)
            .chain(&self.lib_ids)
            .chain(&self.export_ids)
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

fn build_rust(ledger: &Ledger, run_dir: &Path) -> Result<Vec<EmittedFile>> {
    let present = NATIVE_PREDICATES
        .iter()
        .any(|predicate| has_predicate(ledger, predicate));
    if !present {
        bail!("no native claims in run dir");
    }

    let lang_claims = sorted_claims(ledger, "binary.lang");
    let arch_claims = sorted_claims(ledger, "binary.arch");
    let import_claims = sorted_claims(ledger, "binary.imports");
    let export_claims = sorted_claims(ledger, "binary.exports");
    let lib_claims = sorted_claims(ledger, "binary.libs");

    let lang = lang_claims
        .iter()
        .find_map(|claim| {
            claim
                .value
                .get("primary")
                .and_then(serde_json::Value::as_str)
        })
        .unwrap_or("unknown")
        .to_string();
    let arch = arch_claims
        .iter()
        .find_map(|claim| claim.value.get("arch").and_then(serde_json::Value::as_str))
        .map(str::to_string);

    let imports = names_union(&import_claims);
    let libs = names_union(&lib_claims);

    let mut exports_by_name: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for claim in &export_claims {
        if let Some(names) = claim
            .value
            .get("names")
            .and_then(serde_json::Value::as_array)
        {
            for name in names {
                if let Some(name) = name.as_str() {
                    exports_by_name
                        .entry(name.to_string())
                        .or_default()
                        .insert(claim.id.clone());
                }
            }
        }
    }
    let stubs = make_stubs(&exports_by_name);

    let facts = RustFacts {
        lang,
        arch,
        imports,
        libs,
        stubs,
        lang_ids: claim_ids(&lang_claims),
        arch_ids: claim_ids(&arch_claims),
        import_ids: claim_ids(&import_claims),
        lib_ids: claim_ids(&lib_claims),
        export_ids: claim_ids(&export_claims),
    };

    Ok(vec![
        EmittedFile {
            path: "Cargo.toml".to_string(),
            content: render_cargo(&facts),
            claims: facts.cargo_ids(),
        },
        EmittedFile {
            path: "src/main.rs".to_string(),
            content: render_main(&facts),
            claims: facts.evidence_ids(),
        },
        EmittedFile {
            path: "NOTES.md".to_string(),
            content: render_notes(&facts, ledger, run_dir),
            claims: facts.evidence_ids(),
        },
    ])
}

fn names_union(claims: &[&Claim]) -> Vec<String> {
    let mut names: BTreeSet<String> = BTreeSet::new();
    for claim in claims {
        if let Some(items) = claim
            .value
            .get("names")
            .and_then(serde_json::Value::as_array)
        {
            for item in items {
                if let Some(name) = item.as_str() {
                    names.insert(name.to_string());
                }
            }
        }
    }
    names.into_iter().collect()
}

fn make_stubs(exports: &BTreeMap<String, BTreeSet<String>>) -> Vec<Stub> {
    let mut used: BTreeSet<String> = BTreeSet::new();
    let mut stubs = Vec::new();
    for (name, ids) in exports {
        let mut base = sanitize_ident(name);
        if base.is_empty() {
            base.push_str("unknown");
        }
        let mut ident = format!("stub_{base}");
        let mut suffix = 2usize;
        while !used.insert(ident.clone()) {
            ident = format!("stub_{base}_{suffix}");
            suffix += 1;
        }
        stubs.push(Stub {
            original: name.clone(),
            ident,
            claims: ids.iter().cloned().collect(),
        });
    }
    stubs
}

fn sanitize_ident(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '_' {
            out.push('_');
        }
    }
    out
}

fn render_cargo(facts: &RustFacts) -> String {
    let mut out = String::from(
        "# Generated by rc-emit: a neutral scaffold, not a copy of the original project.\n",
    );
    for id in facts.cargo_ids() {
        let _ = writeln!(out, "# claim: {id}");
    }
    out.push_str(
        "\n[package]\nname = \"rebuilt\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n",
    );
    out
}

fn render_main(facts: &RustFacts) -> String {
    let mut out = String::from(
        "//! Rebuilt Rust scaffold emitted by `rc-emit`.\n//!\n//! Only the symbol names and counts below are backed by claims. Every\n//! function body is unknown and panics with `unimplemented!`.\n\n// Evidence for this scaffold:\n",
    );
    for id in facts.evidence_ids() {
        let _ = writeln!(out, "// claim: {id}");
    }
    out.push('\n');

    let lang = escape_rust_string(&facts.lang);
    let arch = escape_rust_string(facts.arch.as_deref().unwrap_or("unknown"));
    let _ = writeln!(
        out,
        "fn main() {{\n    println!(\"rebuilt scaffold ({lang}, {arch}): {} stub(s), {} import(s), {} library name(s) recorded\");",
        facts.stubs.len(),
        facts.imports.len(),
        facts.libs.len()
    );
    for stub in &facts.stubs {
        let _ = writeln!(out, "    {}();", stub.ident);
    }
    out.push_str("}\n");

    out.push('\n');
    for stub in &facts.stubs {
        for id in &stub.claims {
            let _ = writeln!(out, "// claim: {id}");
        }
        let original = escape_rust_string(&stub.original);
        let _ = writeln!(
            out,
            "fn {}() {{\n    unimplemented!(\"behavior unknown: {original}\");\n}}\n",
            stub.ident
        );
    }
    out
}

fn render_notes(facts: &RustFacts, ledger: &Ledger, run_dir: &Path) -> String {
    let mut out = String::from("# Rebuilt Rust scaffold: notes\n\n");
    out.push_str(
        "This is a neutral scaffold. It records what the ledger claims and leaves every behavior unimplemented; it is not a decompilation and no original code was copied.\n\n",
    );

    out.push_str("## Stubs\n\n");
    if facts.stubs.is_empty() {
        out.push_str(
            "No exports were claimed, so no stubs were generated. Export behavior is unknown.\n\n",
        );
    } else {
        out.push_str("| Function | Original export | Unknown behavior | Claims |\n| --- | --- | --- | --- |\n");
        for stub in &facts.stubs {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | panics via `unimplemented!` | {} |",
                stub.ident,
                md_inline(&stub.original),
                ids_list(&stub.claims)
            );
        }
        out.push_str("\nEach stub carries `// claim: c-…` annotations in `src/main.rs`.\n\n");
    }

    out.push_str("## Original libraries\n\n");
    if facts.libs.is_empty() {
        out.push_str("- None claimed: `binary.libs` carries no names.\n\n");
    } else {
        for lib in &facts.libs {
            let _ = writeln!(out, "- `{}`", md_inline(lib));
        }
        let _ = writeln!(out, "\nClaims: {}.\n", ids_list(&facts.lib_ids));
    }

    out.push_str("## Original imports\n\n");
    if facts.imports.is_empty() {
        out.push_str("- None claimed: `binary.imports` carries no names.\n\n");
    } else {
        for import in &facts.imports {
            let _ = writeln!(out, "- `{}`", md_inline(import));
        }
        let _ = writeln!(out, "\nClaims: {}.\n", ids_list(&facts.import_ids));
    }

    out.push_str("## Claim summary\n\n");
    let _ = writeln!(
        out,
        "- Ledger: {} claim(s) — O (observed): {}, D (derived): {}, I (inferred): {}, S (speculative): {}.",
        ledger.len(),
        ledger.count(Grade::O),
        ledger.count(Grade::D),
        ledger.count(Grade::I),
        ledger.count(Grade::S)
    );
    let used = facts.evidence_ids();
    let _ = writeln!(out, "- Claims used by this scaffold: {}.", used.len());
    let _ = writeln!(
        out,
        "- Ledger claims not used: {} (listed in `rebuilt/trace.json` as `unmapped_claims`).",
        ledger.len().saturating_sub(used.len())
    );

    out.push_str("\n## Unknown\n\n");
    out.push_str("- The behavior of every stub above.\n");
    out.push_str("- How the original implementation used its imported symbols.\n");
    out.push_str("- If the ledger covers several binaries, their export, import and library names are merged into this single scaffold.\n");
    for predicate in NATIVE_PREDICATES {
        if !has_predicate(ledger, predicate) {
            let _ = writeln!(out, "- `{predicate}`: no claim in the ledger.\n");
        }
    }
    out.push_str(
        "- Symbol names are sanitized into Rust identifiers; collisions get numeric suffixes. The original name is preserved in the table above.\n",
    );

    out.push_str("\n## Verify\n\n```sh\n");
    let _ = writeln!(out, "rc gate --level L3 {}", shell_quote(run_dir));
    out.push_str("```\n");
    out
}

// ---------------------------------------------------------------------------
// Escaping / validation helpers
// ---------------------------------------------------------------------------

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Accept only characters that can appear in a CSS color token. This keeps
/// arbitrary claim text from becoming executable CSS.
fn safe_color(raw: &str) -> Option<&str> {
    let value = raw.trim();
    if value.is_empty() || value.len() > 64 {
        return None;
    }
    let allowed = value.chars().all(|ch| {
        ch.is_ascii_alphanumeric()
            || matches!(ch, '#' | '(' | ')' | ',' | '.' | '%' | ' ' | '+' | '-')
    });
    allowed.then_some(value)
}

fn safe_font(raw: &str) -> Option<&str> {
    let value = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if value.is_empty() || value.len() > 80 {
        return None;
    }
    let allowed = value
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '-' | '_' | '.'));
    allowed.then_some(value)
}

fn css_font(name: &str) -> String {
    if name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
    {
        name.to_string()
    } else {
        format!("\"{name}\"")
    }
}

fn escape_rust_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", ch as u32);
            }
            ch => out.push(ch),
        }
    }
    out
}

fn md_inline(raw: &str) -> String {
    raw.replace('`', "'")
        .replace('|', "\\|")
        .replace(['\n', '\r'], " ")
}

fn ids_list(ids: &[String]) -> String {
    if ids.is_empty() {
        return "none".to_string();
    }
    ids.iter()
        .map(|id| format!("`{id}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn shell_quote(path: &Path) -> String {
    let raw = path.display().to_string();
    if raw
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '.' | '_' | '-'))
    {
        raw
    } else {
        format!("'{}'", raw.replace('\'', "'\\''"))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::{Domain, Hash, Method};
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    fn test_claim(domain: Domain, predicate: &str, value: Value) -> Claim {
        let seed = format!("{predicate}|{value}");
        let hash = Hash::of_bytes(seed.as_bytes());
        Claim::new(
            domain,
            "artifact-1",
            predicate,
            value,
            Grade::O,
            vec![hash.clone()],
            Method::new("test", "0"),
            hash,
        )
    }

    fn web_claims() -> Vec<Claim> {
        vec![
            test_claim(Domain::Web, "html.title", json!("Anastylosis")),
            test_claim(Domain::Web, "html.lang", json!("en")),
            test_claim(
                Domain::Web,
                "html.headings",
                json!([
                    {"level": 1, "text": "Rebuilt <page>"},
                    {"level": 2, "text": "Evidence"}
                ]),
            ),
            test_claim(
                Domain::Web,
                "html.links",
                json!({"internal": 2, "external": 1, "anchors": 3}),
            ),
            test_claim(
                Domain::Web,
                "html.images",
                json!({
                    "count": 1,
                    "items": [{"src": "https://origin.test/secret.png", "alt": "A diagram"}]
                }),
            ),
            test_claim(
                Domain::Web,
                "css.palette",
                json!([{"color": "#123456", "count": 4}]),
            ),
            test_claim(
                Domain::Web,
                "css.font_families",
                json!([{"family": "Inter", "count": 7}]),
            ),
            test_claim(Domain::Web, "tech.stack", json!(["react", "tailwind"])),
        ]
    }

    fn native_claims() -> Vec<Claim> {
        vec![
            test_claim(
                Domain::Native,
                "binary.lang",
                json!({"primary": "rust", "matches": {"rust": ["libstd"]}}),
            ),
            test_claim(Domain::Native, "binary.arch", json!({"arch": "x86_64"})),
            test_claim(
                Domain::Native,
                "binary.exports",
                json!({"count": 2, "names": ["alpha", "beta"]}),
            ),
            test_claim(
                Domain::Native,
                "binary.imports",
                json!({"count": 1, "names": ["libc_start_main"]}),
            ),
            test_claim(
                Domain::Native,
                "binary.libs",
                json!({"count": 1, "names": ["libc.so.6"]}),
            ),
        ]
    }

    fn fixture(claims: Vec<Claim>) -> (TempDir, Ledger) {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut ledger = Ledger::new();
        ledger.extend(claims);
        ledger
            .write_jsonl(dir.path().join("evidence.jsonl"))
            .expect("write evidence");
        (dir, ledger)
    }

    fn ledger_ids(ledger: &Ledger) -> BTreeSet<String> {
        ledger
            .claims()
            .iter()
            .map(|claim| claim.id.clone())
            .collect()
    }

    fn read_trace(run_dir: &Path) -> Value {
        let raw = fs::read_to_string(run_dir.join("rebuilt/trace.json")).expect("trace.json");
        serde_json::from_str(&raw).expect("valid trace json")
    }

    fn trace_files(trace: &Value) -> &serde_json::Map<String, Value> {
        trace["files"].as_object().expect("files object")
    }

    fn assert_trace_traceable(trace: &Value, run_dir: &Path, ledger: &Ledger) {
        let ids = ledger_ids(ledger);
        let files = trace_files(trace);
        assert!(!files.is_empty());
        for (path, claims) in files {
            assert!(
                run_dir.join("rebuilt").join(path).is_file(),
                "trace names missing file {path}"
            );
            let claims = claims.as_array().expect("claim list");
            assert!(!claims.is_empty(), "{path} maps to no claims");
            for id in claims {
                let id = id.as_str().expect("claim id string");
                assert!(ids.contains(id), "{path} cites unknown claim {id}");
            }
        }
        let unmapped = trace["unmapped_claims"].as_array().expect("unmapped list");
        for id in unmapped {
            let id = id.as_str().expect("claim id string");
            assert!(ids.contains(id), "unmapped cites unknown claim {id}");
            assert!(
                !files.values().any(|claims| {
                    claims
                        .as_array()
                        .is_some_and(|list| list.iter().any(|value| value.as_str() == Some(id)))
                }),
                "unmapped claim {id} is also mapped"
            );
        }
    }

    #[test]
    fn web_emit_writes_four_files_and_valid_trace() {
        let (dir, ledger) = fixture(web_claims());
        let report = emit(dir.path(), Stack::Web).expect("web emit");

        assert_eq!(report.files.len(), 4);
        assert_eq!(
            report.files,
            vec![
                "README.md".to_string(),
                "index.html".to_string(),
                "styles.css".to_string(),
                "trace.json".to_string(),
            ]
        );
        for name in &report.files {
            assert!(
                dir.path().join("rebuilt").join(name).is_file(),
                "missing {name}"
            );
        }

        let trace = read_trace(dir.path());
        assert_eq!(trace["version"], 1);
        assert_eq!(trace["stack"], "web");
        assert_trace_traceable(&trace, dir.path(), &ledger);

        let distinct: BTreeSet<&str> = trace_files(&trace)
            .values()
            .flat_map(|claims| claims.as_array().expect("list"))
            .map(|id| id.as_str().expect("id"))
            .collect();
        assert_eq!(report.claims_used, distinct.len());
        assert!(report.claims_used >= 1);

        let index = fs::read_to_string(dir.path().join("rebuilt/index.html")).expect("index");
        assert!(index.contains("data-claim=\""));
        assert!(index.contains("<svg"));
        assert!(index.contains("A diagram"));
        assert!(!index.contains("origin.test"), "original image URL leaked");

        let trace_text =
            fs::read_to_string(dir.path().join("rebuilt/trace.json")).expect("trace text");
        let keys = [
            "\"version\"",
            "\"stack\"",
            "\"files\"",
            "\"unmapped_claims\"",
        ];
        let positions: Vec<usize> = keys
            .iter()
            .map(|key| trace_text.find(key).expect("trace key"))
            .collect();
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn web_emit_is_byte_identical_on_second_run() {
        let (dir, _) = fixture(web_claims());
        emit(dir.path(), Stack::Web).expect("first emit");
        let first = snapshot(dir.path());
        emit(dir.path(), Stack::Web).expect("second emit");
        let second = snapshot(dir.path());
        assert_eq!(first, second);
        assert_eq!(first.len(), 4);

        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .expect("read run dir")
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(".rc-emit-"))
            .collect();
        assert!(leftovers.is_empty(), "staging directory left behind");
    }

    fn snapshot(run_dir: &Path) -> BTreeMap<String, Vec<u8>> {
        ["README.md", "index.html", "styles.css", "trace.json"]
            .iter()
            .map(|name| {
                let bytes =
                    fs::read(run_dir.join("rebuilt").join(name)).expect("read emitted file");
                ((*name).to_string(), bytes)
            })
            .collect()
    }

    #[test]
    fn web_emit_refuses_native_only_ledger() {
        let (dir, _) = fixture(native_claims());
        let error = emit(dir.path(), Stack::Web).expect_err("must refuse");
        assert!(
            error.to_string().contains("no web claims in run dir"),
            "unexpected error: {error}"
        );
        assert!(!dir.path().join("rebuilt").exists());
    }

    #[test]
    fn web_emit_marks_missing_facts_and_never_copies_image_urls() {
        let claims = vec![test_claim(Domain::Web, "html.title", json!("Only a title"))];
        let (dir, ledger) = fixture(claims);
        let report = emit(dir.path(), Stack::Web).expect("web emit");
        assert_eq!(report.files.len(), 4);

        let index = fs::read_to_string(dir.path().join("rebuilt/index.html")).expect("index");
        assert!(index.contains("rc-unknown"));
        assert!(index.contains("html.images"));
        let trace = read_trace(dir.path());
        assert_trace_traceable(&trace, dir.path(), &ledger);
        // No style claim, so styles.css has nothing claim-backed to cite.
        assert!(!trace_files(&trace).contains_key("styles.css"));
    }

    #[test]
    fn rust_emit_writes_scaffold_and_valid_trace() {
        let (dir, ledger) = fixture(native_claims());
        let report = emit(dir.path(), Stack::Rust).expect("rust emit");

        assert_eq!(report.files.len(), 4);
        for name in &report.files {
            assert!(
                dir.path().join("rebuilt").join(name).is_file(),
                "missing {name}"
            );
        }

        let trace = read_trace(dir.path());
        assert_eq!(trace["stack"], "rust");
        assert_trace_traceable(&trace, dir.path(), &ledger);

        let cargo = fs::read_to_string(dir.path().join("rebuilt/Cargo.toml")).expect("cargo");
        assert!(cargo.contains("name = \"rebuilt\""));
        assert!(cargo.contains("edition = \"2021\""));
        assert!(cargo.contains("[dependencies]"));

        let main = fs::read_to_string(dir.path().join("rebuilt/src/main.rs")).expect("main");
        assert!(main.contains("fn main()"));
        for export in ["alpha", "beta"] {
            assert!(
                main.contains(&format!("unimplemented!(\"behavior unknown: {export}\");")),
                "missing stub for {export}"
            );
            assert!(
                main.contains(&format!("stub_{export}();")),
                "main does not call stub_{export}"
            );
        }
        assert!(main.matches("// claim: c-").count() >= 2);

        let notes = fs::read_to_string(dir.path().join("rebuilt/NOTES.md")).expect("notes");
        for expected in [
            "alpha",
            "beta",
            "libc.so.6",
            "libc_start_main",
            "unimplemented",
        ] {
            assert!(notes.contains(expected), "notes missing {expected}");
        }
    }

    #[test]
    fn rust_emit_refuses_web_only_ledger() {
        let (dir, _) = fixture(web_claims());
        let error = emit(dir.path(), Stack::Rust).expect_err("must refuse");
        assert!(
            error.to_string().contains("no native claims in run dir"),
            "unexpected error: {error}"
        );
        assert!(!dir.path().join("rebuilt").exists());
    }

    #[test]
    fn rust_main_compiles_with_rustc() {
        let (dir, _) = fixture(native_claims());
        emit(dir.path(), Stack::Rust).expect("rust emit");
        let main = dir.path().join("rebuilt/src/main.rs");

        let scratch = tempfile::tempdir().expect("scratch");
        let out = scratch.path().join("main.rmeta");
        let output = std::process::Command::new("rustc")
            .args([
                "--edition",
                "2021",
                "--crate-name",
                "rebuilt",
                "--emit=metadata",
                "-o",
            ])
            .arg(&out)
            .arg(&main)
            .output()
            .expect("run rustc");
        assert!(
            output.status.success(),
            "rustc failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(out.is_file(), "rustc produced no metadata");
    }

    #[test]
    fn trace_reports_unmapped_claims() {
        let mut claims = web_claims();
        claims.push(test_claim(
            Domain::Unknown,
            "strings.stats",
            json!({"total": 3}),
        ));
        let (dir, ledger) = fixture(claims);
        emit(dir.path(), Stack::Web).expect("web emit");

        let trace = read_trace(dir.path());
        let unmapped: Vec<&str> = trace["unmapped_claims"]
            .as_array()
            .expect("unmapped")
            .iter()
            .map(|id| id.as_str().expect("id"))
            .collect();
        let extra = ledger
            .claims()
            .iter()
            .find(|claim| claim.predicate == "strings.stats")
            .expect("extra claim");
        assert!(unmapped.contains(&extra.id.as_str()));
        assert_trace_traceable(&trace, dir.path(), &ledger);
    }
}
