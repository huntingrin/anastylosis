//! Offline end-to-end: one `run` over a page with a referenced video must
//! produce one ledger holding web claims for the page and media claims for the
//! child, tied by a `references` edge and the child's sha256.
//!
//! The HTTP server is a std `TcpListener` on loopback; nothing leaves the box.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use rc_core::{Domain, Grade, Hash, Ledger, Level};
use rc_engine::{RunOptions, run};

const PAGE: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Clip page</title></head>
<body>
<h1>Clip</h1>
<video src="/clip.mp4" controls></video>
</body>
</html>
"#;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../rc-cli/tests/fixtures")
}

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
fn page_and_referenced_media_share_one_ledger() {
    let clip = Arc::new(fs::read(fixtures().join("sample.mp4")).expect("sample.mp4 fixture"));
    let served = clip.clone();
    let port = spawn(move |path: &str| match path {
        "/" | "/index.html" => (200, "text/html; charset=utf-8", PAGE.as_bytes().to_vec()),
        "/clip.mp4" => (200, "video/mp4", served.as_ref().clone()),
        _ => (404, "text/plain", b"not found".to_vec()),
    });

    let out = temp_dir("web-media");
    let outcome = run(&RunOptions {
        target: format!("http://127.0.0.1:{port}/"),
        level: Level::L2,
        out: out.clone(),
        allow_exec: false,
    })
    .expect("run");

    let clip_hash = Hash::of_bytes(&clip);
    let page_hash = outcome.graph.root.clone();

    // (d) grade/gate discipline is unchanged.
    assert!(
        outcome.gate.passed,
        "gate failed: {:?}",
        outcome.gate.failing()
    );

    // (c) the graph has a page -> child edge labelled `references`.
    assert!(
        outcome.graph.node(&clip_hash).is_some(),
        "child node missing: {:?}",
        outcome.graph.nodes
    );
    assert!(
        outcome.graph.edges.iter().any(|edge| edge.from == page_hash
            && edge.to == clip_hash
            && edge.relation == "references"),
        "expected a references edge, saw {:?}",
        outcome.graph.edges
    );

    let ledger = Ledger::load(out.join("evidence.jsonl")).expect("ledger");
    let claims = ledger.claims();

    // (a) both claim families are in the same ledger. Page claims are keyed by
    // the fetched document's content address, not the URL locator.
    let document_hash = Hash::of_bytes(PAGE.as_bytes());
    assert!(
        claims.iter().any(|claim| claim.domain == Domain::Web
            && claim.subject == document_hash.to_string()
            && claim.predicate == "http.status"),
        "missing web claim for the page"
    );
    assert!(
        claims
            .iter()
            .any(|claim| claim.domain == Domain::Media && claim.subject == clip_hash.to_string()),
        "missing media claim for the child"
    );

    // (b) media claims are keyed by the sha256 of the bytes the server sent.
    let media: Vec<_> = claims
        .iter()
        .filter(|claim| claim.subject == clip_hash.to_string())
        .collect();
    assert!(
        media
            .iter()
            .any(|claim| claim.predicate == "media.container" && claim.domain == Domain::Media),
        "missing media.container: {media:?}"
    );
    assert!(
        media
            .iter()
            .all(|claim| claim.grade != Grade::O || claim.has_evidence()),
        "observed media claim without evidence"
    );

    // Downloaded bytes are never probed with exec permission.
    assert!(
        media
            .iter()
            .any(|claim| claim.predicate == "media.ffprobe.skipped"),
        "child driver should record allow_exec=false"
    );
    assert!(
        !media.iter().any(|claim| claim.predicate == "media.ffprobe"),
        "child driver must not run ffprobe on downloaded bytes"
    );

    // The edge is also recorded as evidence and the child is content addressed.
    let references = claims
        .iter()
        .find(|claim| claim.predicate == "artifact.references")
        .expect("artifact.references claim");
    assert_eq!(references.subject, page_hash.to_string());
    assert_eq!(references.value["relation"], "references");
    assert_eq!(references.value["assets"][0]["to"], clip_hash.to_string());
    assert!(out.join("artifacts").join(clip_hash.hex()).is_file());

    // The edge is visible in the rendered graph section.
    let report = fs::read_to_string(out.join("report.html")).expect("report");
    assert!(report.contains("references"), "report has no graph edge");
    assert!(report.contains(clip_hash.short(16)));

    fs::remove_dir_all(&out).ok();
}

/// `spec.md` and `report.html` must not disagree about how many nodes a URL run
/// produced. The spec counts ledger subjects (locator, fetched document, child);
/// the report counts target-graph nodes (locator + children). The spec line says
/// both, and both files name the same graph node count.
#[test]
fn spec_and_report_agree_on_node_counts() {
    let clip = Arc::new(fs::read(fixtures().join("sample.mp4")).expect("sample.mp4 fixture"));
    let served = clip.clone();
    let port = spawn(move |path: &str| match path {
        "/" | "/index.html" => (200, "text/html; charset=utf-8", PAGE.as_bytes().to_vec()),
        "/clip.mp4" => (200, "video/mp4", served.as_ref().clone()),
        _ => (404, "text/plain", b"not found".to_vec()),
    });

    let out = temp_dir("web-nodes");
    let outcome = run(&RunOptions {
        target: format!("http://127.0.0.1:{port}/"),
        level: Level::L2,
        out: out.clone(),
        allow_exec: false,
    })
    .expect("run");

    let spec = fs::read_to_string(out.join("spec.md")).expect("spec.md");
    let report = fs::read_to_string(out.join("report.html")).expect("report.html");
    let graph_nodes = outcome.graph.nodes.len();
    assert_eq!(graph_nodes, 2, "locator + media child");

    let ledger = Ledger::load(out.join("evidence.jsonl")).expect("ledger");
    let mut subjects: Vec<&str> = ledger
        .claims()
        .iter()
        .map(|claim| claim.subject.as_str())
        .collect();
    subjects.sort_unstable();
    subjects.dedup();

    let node_sentence = format!("{graph_nodes} node(s)");
    assert!(
        report.contains(&node_sentence),
        "report does not say {node_sentence}"
    );
    assert!(
        spec.contains(&node_sentence),
        "spec does not say {node_sentence}: {spec}"
    );
    assert_eq!(
        spec.matches("node(s)").count(),
        1,
        "the spec must count nodes exactly once: {spec}"
    );
    assert!(
        spec.contains(&format!("{} ledger subject(s) over", subjects.len())),
        "spec must label its own count: {spec}"
    );
    assert_ne!(
        subjects.len(),
        graph_nodes,
        "the two counts are different sets, so both must be stated"
    );

    fs::remove_dir_all(&out).ok();
}

const PAGE_BROKEN_SHEET: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Broken sheet</title>
<link rel="stylesheet" href="/ok.css">
<link rel="stylesheet" href="/missing.css">
</head>
<body><h1>Broken sheet</h1><video src="/clip.mp4" controls></video></body>
</html>
"#;

const OK_CSS: &str = "body { color: #ff0000; }\n";

/// A page that links one live and one missing stylesheet must still be a clean
/// run: G0 rejects `O`/`D` claims without evidence, and a 404 is not an error.
#[test]
fn missing_stylesheet_keeps_the_run_gate_clean() {
    let clip = fs::read(fixtures().join("sample.mp4")).expect("sample.mp4 fixture");
    let port = spawn(move |path: &str| match path {
        "/" | "/index.html" => (
            200,
            "text/html; charset=utf-8",
            PAGE_BROKEN_SHEET.as_bytes().to_vec(),
        ),
        "/ok.css" => (200, "text/css", OK_CSS.as_bytes().to_vec()),
        "/clip.mp4" => (200, "video/mp4", clip.clone()),
        _ => (404, "text/plain", b"not found".to_vec()),
    });

    let out = temp_dir("web-broken-css");
    let outcome = run(&RunOptions {
        target: format!("http://127.0.0.1:{port}/"),
        level: Level::L2,
        out: out.clone(),
        allow_exec: false,
    })
    .expect("run");
    assert!(
        outcome.gate.passed,
        "G0 must tolerate a missing sheet: {:?}",
        outcome.gate.failing()
    );

    let ledger = Ledger::load(out.join("evidence.jsonl")).expect("ledger");
    let claims = ledger.claims();
    assert!(
        claims
            .iter()
            .all(|claim| claim.grade == Grade::I || claim.has_evidence()),
        "evidence-less O/D claims: {:?}",
        claims
            .iter()
            .filter(|claim| claim.grade != Grade::I && !claim.has_evidence())
            .map(|claim| (&claim.predicate, claim.grade))
            .collect::<Vec<_>>()
    );
    let skipped = claims
        .iter()
        .filter(|claim| claim.predicate == "style.ref.skipped")
        .count();
    assert_eq!(skipped, 1, "one claim per missing sheet");

    // Four CSS aggregates exist whether or not a sheet arrived.
    for predicate in [
        "css.size",
        "css.palette",
        "css.font_families",
        "css.rule_count",
    ] {
        assert_eq!(
            claims
                .iter()
                .filter(|claim| claim.predicate == predicate)
                .count(),
            1,
            "missing {predicate}"
        );
    }

    fs::remove_dir_all(&out).ok();
}

/// Serve `body` for `/clip.mp4` in small chunks with sleeps, so the transfer
/// takes seconds rather than milliseconds: ~34 KB/s, above the old 2 s budget.
fn spawn_throttled(page: &'static str, body: Arc<Vec<u8>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("local addr").port();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let path = match request_path(&stream) {
                Ok(path) => path,
                Err(_) => continue,
            };
            let sent = if path == "/clip.mp4" {
                write_slow(&mut stream, &body)
            } else if path == "/" || path == "/index.html" {
                write_all(&mut stream, "text/html; charset=utf-8", page.as_bytes())
            } else {
                write_all(&mut stream, "text/plain", b"not found")
            };
            let _ = sent;
        }
    });
    port
}

fn request_path(stream: &TcpStream) -> std::io::Result<String> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    Ok(request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string())
}

fn write_all(stream: &mut TcpStream, content_type: &str, body: &[u8]) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

/// 4 KiB every 120 ms is ~34 KB/s: a 105 KB clip takes ~3.1 s to arrive.
fn write_slow(stream: &mut TcpStream, body: &[u8]) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.flush()?;
    for chunk in body.chunks(4096) {
        stream.write_all(chunk)?;
        stream.flush()?;
        thread::sleep(std::time::Duration::from_millis(120));
    }
    Ok(())
}

#[test]
fn throttled_media_child_completes_within_the_budget() {
    let sample = fs::read(fixtures().join("sample.mp4")).expect("sample.mp4 fixture");
    // ~105 KB of a parseable mp4: the fixture repeated keeps the container
    // boxes valid while giving the throttle something to stretch.
    let mut clip = Vec::with_capacity(sample.len() * 400);
    for _ in 0..400 {
        clip.extend_from_slice(&sample);
    }
    assert!(clip.len() < 32 * 1024 * 1024);
    let clip = Arc::new(clip);
    let port = spawn_throttled(PAGE, clip.clone());

    let out = temp_dir("web-throttled");
    let started = std::time::Instant::now();
    let outcome = run(&RunOptions {
        target: format!("http://127.0.0.1:{port}/"),
        level: Level::L2,
        out: out.clone(),
        allow_exec: false,
    })
    .expect("run");
    let elapsed = started.elapsed();

    assert!(
        outcome.gate.passed,
        "gate failed: {:?}",
        outcome.gate.failing()
    );
    assert_eq!(outcome.graph.nodes.len(), 2, "page + media child");
    assert_eq!(outcome.graph.edges.len(), 1, "one references edge");
    let clip_hash = Hash::of_bytes(&clip);
    assert!(
        outcome.graph.node(&clip_hash).is_some(),
        "slow child must still land in the graph"
    );
    // The transfer itself must have been slow enough to prove the budget binds
    // on the request, not on a fast loopback read.
    assert!(
        elapsed >= std::time::Duration::from_secs(2),
        "transfer finished in {elapsed:?}; the throttle did not take"
    );

    fs::remove_dir_all(&out).ok();
}
