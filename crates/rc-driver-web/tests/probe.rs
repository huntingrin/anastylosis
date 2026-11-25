//! End-to-end probe tests against a std-only loopback server.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

use rc_core::{Artifact, Claim, Format, Hash};
use rc_driver_web::{WebDriver, driver};
use rc_probe::Driver;
use serde_json::Value;

type Handler = fn(&str) -> (u16, &'static str, Vec<u8>);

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

fn spawn(handler: Handler) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("local addr").port();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let _ = serve(stream, handler);
        }
    });
    port
}

fn serve(mut stream: TcpStream, handler: Handler) -> std::io::Result<()> {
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
    let claims = driver().probe(&target);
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
    let second: Vec<String> = driver()
        .probe(&target)
        .iter()
        .map(|claim| claim.id.clone())
        .collect();
    assert_eq!(first, second, "claim ids must be deterministic");

    // Every claim points at the artifact as its input.
    for claim in &claims {
        assert_eq!(claim.inputs_hash, target.hash);
        assert_eq!(claim.method.tool, "rc-driver-web");
        assert_eq!(claim.method.version, "0.1.0");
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
    let claims = WebDriver.probe(&target);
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
    let claims = WebDriver.probe(&target);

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
