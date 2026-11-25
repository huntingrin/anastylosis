//! Regenerates the committed offline Ring 2 fixture.
//!
//! Run once (and after changing claim shapes):
//!
//! ```text
//! cargo test -p rc-cli --test gen_web_fixture -- --ignored
//! ```
//!
//! The fixture is hand-authored evidence, not a captured run: every claim is
//! built with `Claim::new`, so ids are honest and `rc emit`/`rc gate` can be
//! exercised without any network access.

use rc_core::{Claim, Domain, Grade, Hash, Ledger, Method};
use serde_json::{Value, json};
use std::path::PathBuf;

fn method() -> Method {
    Method::new("rc-driver-web", env!("CARGO_PKG_VERSION"))
        .with_params(json!({"fixture": "run-web", "offline": true}))
}

fn claim(subject: &Hash, predicate: &str, value: Value, grade: Grade) -> Claim {
    let evidence = if grade.requires_evidence() {
        vec![subject.clone()]
    } else {
        Vec::new()
    };
    Claim::new(
        Domain::Web,
        subject.to_string(),
        predicate,
        value,
        grade,
        evidence,
        method(),
        subject.clone(),
    )
}

#[test]
#[ignore = "writes a committed fixture; run manually"]
fn regenerate_run_web() {
    let subject = Hash::of_bytes(b"anastylosis-run-web-fixture");
    let claims = vec![
        claim(
            &subject,
            "html.title",
            json!("Anastylosis — evidence-first reverse engineering"),
            Grade::O,
        ),
        claim(&subject, "html.lang", json!("en"), Grade::O),
        claim(
            &subject,
            "html.headings",
            json!([
                {"level": 1, "text": "Anastylosis"},
                {"level": 2, "text": "What it does"},
                {"level": 2, "text": "How it works"},
            ]),
            Grade::O,
        ),
        claim(
            &subject,
            "html.links",
            json!({"internal": 4, "external": 3, "anchors": 2}),
            Grade::O,
        ),
        claim(
            &subject,
            "html.images",
            json!({
                "count": 2,
                "items": [
                    {"alt": "Evidence ledger"},
                    {"alt": "Two-ring diagram"},
                ],
            }),
            Grade::O,
        ),
        claim(
            &subject,
            "html.scripts",
            json!({"count": 1, "external": 0}),
            Grade::O,
        ),
        claim(
            &subject,
            "css.palette",
            json!([
                {"color": "#0f172a", "count": 6},
                {"color": "#f8fafc", "count": 11},
            ]),
            Grade::D,
        ),
        claim(
            &subject,
            "css.font_families",
            json!([
                {"family": "Inter", "count": 9},
                {"family": "Georgia", "count": 2},
            ]),
            Grade::D,
        ),
        claim(
            &subject,
            "tech.stack",
            json!(["rust", "static-html", "no-js"]),
            Grade::D,
        ),
        claim(&subject, "http.status", json!(200), Grade::O),
        claim(
            &subject,
            "http.content_type",
            json!("text/html; charset=utf-8"),
            Grade::O,
        ),
        claim(
            &subject,
            "page.intent",
            json!("A documentation landing page for an evidence-first reverse-engineering tool."),
            Grade::I,
        ),
    ];

    let mut ledger = Ledger::new();
    ledger.extend(claims);

    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/run-web");
    std::fs::create_dir_all(&dir).expect("fixture dir");
    ledger
        .write_jsonl(dir.join("evidence.jsonl"))
        .expect("write fixture");
    assert_eq!(ledger.len(), 12);
}
