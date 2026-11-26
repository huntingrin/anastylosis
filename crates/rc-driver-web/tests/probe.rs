//! End-to-end probe tests against a std-only loopback server.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

use rc_core::{Artifact, Claim, Format, Hash};
use rc_driver_web::{WebDriver, driver};
use rc_probe::{Driver, DriverConfig};
use serde_json::Value;

const HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Anastylosis Test Page</title>
<meta name="description" content="A canned page served by the rc-driver-web tests.">
<meta name="generator" content="TestGen 1.0">
<link rel="stylesheet" href="/style.css">
<script src="/jquery.min.js"></script>
<script>window.__NEXT_DATA__ = {"page":"/"};</script>
</head>
<body data-reactroot="" x-data="{open:false}">
<h1 class="text-3xl font-bold p-4 m-2">Hello Web</h1>
<h2 class="flex items-center gap-4 text-lg bg-white rounded-lg shadow-md p-6">Section</h2>
<a href="/about">About</a>
<a href="https://example.org/x">Outside</a>
<a href="#top">Top</a>
<img src="/pic.png" alt="A picture">
<button hx-get="/api" data-testid="go" class="px-4 py-2 text-sm font-medium bg-blue-500 hover:bg-blue-600 rounded">Go</button>
<div class="grid grid-cols-3 gap-2 w-full max-w-3xl mx-auto mt-8 mb-8 text-center text-gray-700 leading-relaxed tracking-tight border border-gray-200 rounded-md shadow-sm"></div>
<form action="/search"><input name="q"></form>
</body>
</html>
"##;

const CSS: &str = r#":root { --brand: #ff0000; }
body { font-family: "Inter", sans-serif; color: #ff0000; background-color: #ffffff; }
h1, h2 { font-family: Inter, Arial, sans-serif; margin: 0; color: #FF0000; }
.button { color: #00ff00; border: 1px solid #0f0; }
"#;

const ROBOTS: &str = "User-agent: *\nDisallow: /private\nDisallow: /tmp\nSitemap: /sitemap.xml\n";

fn canned(path: &str) -> (u16, &'static str, Vec<u8>) {
    match path {
        "/" | "/index.html" => (200, "text/html; charset=utf-8", HTML.as_bytes().to_vec()),
        "/style.css" => (200, "text/css", CSS.as_bytes().to_vec()),
        "/robots.txt" => (200, "text/plain", ROBOTS.as_bytes().to_vec()),
        _ => (404, "text/plain", b"not found".to_vec()),
    }
}

fn big(path: &str) -> (u16, &'static str, Vec<u8>) {
    if path != "/" {
        return (404, "text/plain", b"not found".to_vec());
    }
    let mut body = Vec::with_capacity(3 * 1024 * 1024 + 128);
    body.extend_from_slice(b"<!doctype html><html><head><title>Big Page</title></head><body>");
    body.extend(std::iter::repeat_n(b'x', 3 * 1024 * 1024));
    body.extend_from_slice(b"</body></html>");
    (200, "text/html", body)
}

fn spawn<F>(handler: F) -> u16
where
    F: Fn(&str) -> (u16, &'static str, Vec<u8>) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("local addr").port();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let _ = serve(stream, &handler);
        }
    });
    port
}

fn serve(
    mut stream: TcpStream,
    handler: &impl Fn(&str) -> (u16, &'static str, Vec<u8>),
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 || header == "\r\n" || header == "\n" {
            break;
        }
    }
    let (status, content_type, body) = handler(&path);
    if status == 0 {
        // Fault injection: drop the connection before a response is written.
        return Ok(());
    }
    let reason = if status == 200 { "OK" } else { "Not Found" };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()
}

fn artifact(url: String) -> Artifact {
    Artifact::new(Hash::of_bytes(url.as_bytes()), url, 0, Format::Unknown)
}

fn find<'a>(claims: &'a [Claim], predicate: &str) -> Option<&'a Claim> {
    claims.iter().find(|claim| claim.predicate == predicate)
}

#[test]
fn probes_structure_assets_and_stack() {
    let port = spawn(canned);
    let url = format!("http://127.0.0.1:{port}/");
    let target = artifact(url.clone());
    let claims = driver(&DriverConfig::default()).probe(&target);
    assert!(!claims.is_empty(), "probe must not be silently empty");

    let status = find(&claims, "http.status").expect("http.status");
    assert_eq!(status.value, serde_json::json!(200));
    assert_eq!(status.grade, rc_core::Grade::O);

    let title = find(&claims, "html.title").expect("html.title");
    assert_eq!(title.value, serde_json::json!("Anastylosis Test Page"));

    let stack = find(&claims, "tech.stack").expect("tech.stack");
    let stack = stack.value.as_array().expect("stack array");
    assert!(
        stack.len() >= 2,
        "expected at least two technologies, saw {stack:?}"
    );

    let palette = find(&claims, "css.palette").expect("css.palette");
    assert!(
        !palette.value.as_array().expect("palette array").is_empty(),
        "palette should not be empty"
    );

    let robots = find(&claims, "site.robots").expect("site.robots");
    assert_eq!(robots.value["exists"], Value::Bool(true));
    assert_eq!(robots.value["disallow_count"], serde_json::json!(2));

    assert_eq!(
        find(&claims, "html.links").expect("links").value["anchors"],
        1
    );
    assert_eq!(find(&claims, "html.forms").expect("forms").value, 1);

    // Same input, same claims: ids are content derived, so both runs agree.
    let first: Vec<String> = claims.iter().map(|claim| claim.id.clone()).collect();
    let second: Vec<String> = driver(&DriverConfig::default())
        .probe(&target)
        .iter()
        .map(|claim| claim.id.clone())
        .collect();
    assert_eq!(first, second, "claim ids must be deterministic");

    // Every claim points at its own subject as the probed artifact.
    for claim in &claims {
        assert_eq!(claim.inputs_hash.to_string(), claim.subject);
        assert_eq!(claim.method.tool, "rc-driver-web");
        assert_eq!(claim.method.version, env!("CARGO_PKG_VERSION"));
    }
}

#[test]
fn connection_closed_immediately_reports_probe_error() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("local addr").port();
    thread::spawn(move || {
        for stream in listener.incoming() {
            drop(stream);
        }
    });

    let target = artifact(format!("http://127.0.0.1:{port}/"));
    let claims = WebDriver::default().probe(&target);
    assert_eq!(claims.len(), 1, "expected a single error claim");
    assert_eq!(claims[0].predicate, "probe.error");
    assert_eq!(claims[0].grade, rc_core::Grade::I);
    assert!(
        claims[0]
            .value
            .as_str()
            .is_some_and(|text| !text.is_empty()),
        "error claim should carry the error text"
    );
}

#[test]
fn oversized_body_is_capped() {
    let port = spawn(big);
    let target = artifact(format!("http://127.0.0.1:{port}/"));
    let claims = WebDriver::default().probe(&target);

    let bytes = find(&claims, "http.bytes").expect("http.bytes");
    assert_eq!(bytes.value["bytes"], serde_json::json!(2 * 1024 * 1024));
    assert_eq!(bytes.value["truncated"], Value::Bool(true));
    assert_eq!(
        find(&claims, "http.status").expect("http.status").value,
        serde_json::json!(200)
    );
    assert_eq!(
        find(&claims, "html.title")
            .expect("title from capped body")
            .value,
        serde_json::json!("Big Page")
    );
}

#[test]
fn fetched_bodies_are_stored_content_addressed() {
    let port = spawn(canned);
    let out = tempfile::tempdir().expect("tempdir");
    let target = artifact(format!("http://127.0.0.1:{port}/"));
    let driver = driver(&DriverConfig {
        allow_exec: false,
        out_dir: Some(out.path().to_path_buf()),
    });
    let claims = driver.probe(&target);

    for (predicate, body) in [
        ("http.status", HTML.as_bytes()),
        ("css.size", CSS.as_bytes()),
        ("site.robots", ROBOTS.as_bytes()),
    ] {
        let hash = Hash::of_bytes(body);
        let path = out.path().join("artifacts").join(hash.hex());
        assert!(
            path.is_file(),
            "{predicate}: missing artifact {}",
            path.display()
        );
        assert_eq!(fs::read(&path).expect("read artifact"), body);
        let claim = find(&claims, predicate).expect(predicate);
        assert!(
            claim.evidence.iter().any(|evidence| evidence == &hash),
            "{predicate}: claim does not cite {hash}"
        );
    }

    // Page claims name the stored document as their subject.
    let page_hash = Hash::of_bytes(HTML.as_bytes());
    let status = find(&claims, "http.status").expect("http.status");
    assert_eq!(status.subject, page_hash.to_string());
    assert_eq!(status.inputs_hash, page_hash);
}

fn robots_status_claims(status: u16) -> Vec<Claim> {
    let port = spawn(move |path: &str| match path {
        "/" => (200, "text/html; charset=utf-8", HTML.as_bytes().to_vec()),
        "/style.css" => (200, "text/css", CSS.as_bytes().to_vec()),
        "/robots.txt" => (status, "text/plain", b"no robots here".to_vec()),
        _ => (404, "text/plain", b"not found".to_vec()),
    });
    driver(&DriverConfig::default()).probe(&artifact(format!("http://127.0.0.1:{port}/")))
}

#[test]
fn robots_404_is_observed_absent() {
    let claims = robots_status_claims(404);
    let robots = find(&claims, "site.robots").expect("site.robots");
    assert_eq!(robots.grade, rc_core::Grade::O);
    assert_eq!(robots.value["exists"], Value::Bool(false));
}

#[test]
fn robots_5xx_is_inferred_with_null_existence() {
    let claims = robots_status_claims(500);
    let robots = find(&claims, "site.robots").expect("site.robots");
    assert_eq!(robots.grade, rc_core::Grade::I);
    assert_eq!(robots.value["exists"], Value::Null);
    assert!(
        robots.value["error"]
            .as_str()
            .is_some_and(|text| text.contains("500")),
        "error must carry the status: {}",
        robots.value
    );

    // Outcome changes the grade, not how many robots claims exist.
    assert_eq!(
        claims
            .iter()
            .filter(|claim| claim.predicate == "site.robots")
            .count(),
        1
    );
    assert_eq!(
        claims.len(),
        robots_status_claims(404).len(),
        "claim count must not depend on the robots fetch outcome"
    );
}

const HTML_TWO_SHEETS: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Two sheets</title>
<link rel="stylesheet" href="/style.css">
<link rel="stylesheet" href="/sheet-b.css">
</head>
<body><h1>Two sheets</h1></body>
</html>
"##;

const CSS_SECOND: &str = ".a { color: #0000ff; }\n";

/// Probe the same two-stylesheet page against a server that either serves the
/// second sheet or answers 404 / drops the connection for it.
fn two_sheet_claims(second: &'static str) -> (String, Vec<Claim>) {
    let port = spawn(move |path: &str| match path {
        "/" | "/index.html" => (
            200,
            "text/html; charset=utf-8",
            HTML_TWO_SHEETS.as_bytes().to_vec(),
        ),
        "/style.css" => (200, "text/css", CSS.as_bytes().to_vec()),
        "/sheet-b.css" => match second {
            "ok" => (200, "text/css", CSS_SECOND.as_bytes().to_vec()),
            "drop" => (0, "text/plain", Vec::new()),
            _ => (404, "text/plain", b"not found".to_vec()),
        },
        "/robots.txt" => (404, "text/plain", b"no robots".to_vec()),
        _ => (404, "text/plain", b"not found".to_vec()),
    });
    let base = format!("http://127.0.0.1:{port}/");
    let claims = driver(&DriverConfig::default()).probe(&artifact(base.clone()));
    (base, claims)
}

fn skips(claims: &[Claim]) -> Vec<&Claim> {
    claims
        .iter()
        .filter(|claim| claim.predicate == "style.ref.skipped")
        .collect()
}

#[test]
fn missing_stylesheet_is_one_inferred_claim_not_a_silent_drop() {
    let (base, claims) = two_sheet_claims("404");
    let skipped = skips(&claims);
    assert_eq!(skipped.len(), 1, "one claim per failed sheet: {skipped:?}");
    assert_eq!(skipped[0].grade, rc_core::Grade::I);
    assert_eq!(skipped[0].value["url"], format!("{base}sheet-b.css"));
    assert!(
        skipped[0].value["reason"]
            .as_str()
            .is_some_and(|reason| reason == "http 404"),
        "a 404 is an http reason, not a transport one: {}",
        skipped[0].value
    );
    // The sheet that did arrive still has its own observation.
    assert_eq!(
        claims
            .iter()
            .filter(|claim| claim.predicate == "style.ref")
            .count(),
        1
    );
    assert!(find(&claims, "css.size").is_some(), "aggregate claims stay");
}

#[test]
fn stylesheet_outcome_does_not_change_the_claim_count() {
    let (_, served) = two_sheet_claims("ok");
    let (_, missing) = two_sheet_claims("404");
    let (_, dropped) = two_sheet_claims("drop");

    assert_eq!(
        served.len(),
        missing.len(),
        "a 404 must not remove claims: {} vs {}",
        served.len(),
        missing.len()
    );
    assert_eq!(
        served.len(),
        dropped.len(),
        "a transport failure must not remove claims: {} vs {}",
        served.len(),
        dropped.len()
    );
    assert_eq!(
        served
            .iter()
            .filter(|claim| claim.predicate == "style.ref")
            .count(),
        2,
        "both sheets are observed when both arrive"
    );
    assert!(skips(&served).is_empty());
}

#[test]
fn stylesheet_failures_are_distinguished_by_reason() {
    let (_, dropped) = two_sheet_claims("drop");
    let transport = skips(&dropped);
    assert_eq!(transport.len(), 1);
    assert!(
        transport[0].value["reason"]
            .as_str()
            .is_some_and(|reason| reason.starts_with("transport:")),
        "a dropped connection is a transport reason: {}",
        transport[0].value
    );

    let port = spawn(|path: &str| match path {
        "/" | "/index.html" => (
            200,
            "text/html; charset=utf-8",
            HTML_UNUSABLE_SHEET.as_bytes().to_vec(),
        ),
        "/robots.txt" => (404, "text/plain", b"no robots".to_vec()),
        _ => (404, "text/plain", b"not found".to_vec()),
    });
    let claims =
        driver(&DriverConfig::default()).probe(&artifact(format!("http://127.0.0.1:{port}/")));
    let parsed = skips(&claims);
    assert_eq!(parsed.len(), 1);
    assert!(
        parsed[0].value["reason"]
            .as_str()
            .is_some_and(|reason| reason.starts_with("parse:")),
        "an unusable href is a parse reason: {}",
        parsed[0].value
    );
    // Aggregates still exist: nothing was parsed, so they carry no facts and
    // degrade to inferences rather than claims G0 would reject.
    let size = find(&claims, "css.size").expect("css.size");
    assert_eq!(size.value["sheets"], 0);
    assert_eq!(size.grade, rc_core::Grade::I);
    assert_eq!(
        size.method.params["reason"],
        "no stylesheet body was fetched"
    );
    assert!(
        claims
            .iter()
            .all(|claim| claim.grade == rc_core::Grade::I || claim.has_evidence()),
        "every observed or derived claim must cite evidence: {:?}",
        claims
            .iter()
            .filter(|claim| claim.grade != rc_core::Grade::I && !claim.has_evidence())
            .collect::<Vec<_>>()
    );
}

const HTML_UNUSABLE_SHEET: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Unusable sheet</title>
<link rel="stylesheet" href="data:text/css,body%7Bcolor:red%7D">
</head>
<body><h1>Unusable sheet</h1></body>
</html>
"##;

#[test]
fn oversized_media_is_skipped_with_an_inferred_claim() {
    let big = MEDIA_CAP_BYTES + 1;
    let port = spawn(move |path: &str| match path {
        "/" | "/index.html" => (
            200,
            "text/html; charset=utf-8",
            HTML_ONE_VIDEO.as_bytes().to_vec(),
        ),
        "/big.mp4" => {
            let mut body = Vec::with_capacity(big as usize);
            body.extend_from_slice(b"\x00\x00\x00\x18ftypmp42");
            body.resize(big as usize, 0);
            (200, "video/mp4", body)
        }
        "/robots.txt" => (404, "text/plain", b"no robots".to_vec()),
        _ => (404, "text/plain", b"not found".to_vec()),
    });
    let claims =
        driver(&DriverConfig::default()).probe(&artifact(format!("http://127.0.0.1:{port}/")));
    let skipped = find(&claims, "media.ref.skipped").expect("media.ref.skipped");
    assert_eq!(skipped.grade, rc_core::Grade::I);
    assert!(
        skipped.value["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("33554432")),
        "the reason names the cap: {}",
        skipped.value
    );
}

const HTML_ONE_VIDEO: &str = r##"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>One video</title></head>
<body><video src="/big.mp4" controls></video></body>
</html>
"##;

/// Mirrors the driver's per-asset cap; a change must update both.
const MEDIA_CAP_BYTES: u64 = 32 * 1024 * 1024;
