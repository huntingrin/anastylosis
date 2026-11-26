//! Offline end-to-end: a URL run must store the fetched page, stylesheet and
//! robots bodies under their own sha256, key the page claims by the document
//! hash, and let `gate --level L4` resolve G2 evidence from `artifacts/` while
//! still failing on the missing behavioral cases.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use rc_core::{Grade, Hash, Ledger, Level};
use rc_engine::{RunOptions, run};

const PAGE: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Stored page</title>
<link rel="stylesheet" href="/style.css">
</head>
<body><h1>Stored</h1><script>window.__NEXT_DATA__ = {};</script></body>
</html>
"#;

const CSS: &str = "body { color: #123456; font-family: Inter, sans-serif; }\n";
const ROBOTS: &str = "User-agent: *\nDisallow: /private\n";

fn temp_dir(tag: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("rc-engine-{tag}-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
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
    let reason = if status == 200 { "OK" } else { "Not Found" };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()
}

#[test]
fn url_run_stores_fetched_bodies_and_g2_resolves() {
    let port = spawn(|path: &str| match path {
        "/" | "/index.html" => (200, "text/html; charset=utf-8", PAGE.as_bytes().to_vec()),
        "/style.css" => (200, "text/css", CSS.as_bytes().to_vec()),
        "/robots.txt" => (200, "text/plain", ROBOTS.as_bytes().to_vec()),
        _ => (404, "text/plain", b"not found".to_vec()),
    });

    let out = temp_dir("web-artifacts");
    let outcome = run(&RunOptions {
        target: format!("http://127.0.0.1:{port}/"),
        level: Level::L2,
        out: out.clone(),
        allow_exec: false,
    })
    .expect("run");
    assert!(outcome.claims > 0, "no claims recorded");

    let page_hash = Hash::of_bytes(PAGE.as_bytes());
    for body in [PAGE.as_bytes(), CSS.as_bytes(), ROBOTS.as_bytes()] {
        let hash = Hash::of_bytes(body);
        let path = out.join("artifacts").join(hash.hex());
        assert!(path.is_file(), "missing artifact {}", path.display());
        assert_eq!(fs::read(&path).expect("read artifact"), body);
    }

    let ledger = Ledger::load(out.join("evidence.jsonl")).expect("ledger");
    let stack = ledger
        .claims()
        .iter()
        .find(|claim| claim.predicate == "tech.stack")
        .expect("tech.stack");
    assert_eq!(stack.grade, Grade::D);
    assert_eq!(stack.subject, page_hash.to_string());
    // Every cited evidence hash is the stored file's name and bytes.
    for evidence in &stack.evidence {
        let path = out.join("artifacts").join(evidence.hex());
        assert!(path.is_file(), "unresolved evidence {evidence}");
        assert_eq!(fs::read(&path).expect("read evidence"), PAGE.as_bytes());
    }

    let gate = rc_gate::run(Level::L4, &out, true).expect("gate");
    let check = |name: &str| {
        gate.checks
            .iter()
            .find(|(check, _, _)| check.as_str() == name)
            .unwrap_or_else(|| panic!("missing {name}: {:?}", gate.checks))
    };
    for name in [
        "G2.derived-evidence",
        "G2.non-model-method",
        "G2.evidence-resolves",
    ] {
        assert!(check(name).1, "{name} failed: {}", check(name).2);
    }
    assert!(!gate.passed, "L4 must still fail without behavior cases");
    let (_, g4_passed, detail) = check("G4.behavioral-cases");
    assert!(!g4_passed, "G4 should be the genuine failure");
    assert!(
        detail.contains("no behavioral cases"),
        "unexpected G4 detail: {detail}"
    );

    fs::remove_dir_all(&out).ok();
}
