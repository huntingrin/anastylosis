//! A real `.app` layout (`Contents/Info.plist` + `Contents/MacOS/<bin>`) must
//! classify as a desktop bundle and survive the store: the executable's bytes
//! land in `artifacts/`, plist facts are observed claims, and G0 passes.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rc_core::{Claim, Format, Grade, Level};
use rc_engine::{RunOptions, probe, run};

fn temp_dir(tag: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("rc-engine-{tag}-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn fixture_bundle(parent: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let bundle = parent.join("Fixture.app");
    let macos = bundle.join("Contents/MacOS");
    fs::create_dir_all(&macos).expect("Contents/MacOS");
    let executable = macos.join("Fixture");
    fs::copy(std::env::current_exe().expect("current exe"), &executable).expect("copy exe");
    let plist = bundle.join("Contents/Info.plist");
    fs::write(
        &plist,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>Fixture</string>
<key>CFBundleIdentifier</key><string>com.example.fixture</string>
<key>CFBundleName</key><string>Fixture</string>
<key>CFBundleShortVersionString</key><string>1.2.3</string>
</dict></plist>"#,
    )
    .expect("write plist");
    (bundle, executable, plist)
}

fn read_claims(path: &Path) -> Vec<Claim> {
    fs::read_to_string(path)
        .expect("evidence.jsonl")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("claim line"))
        .collect()
}

#[test]
fn app_bundle_probe_and_run_are_desktop() {
    let dir = temp_dir("bundle");
    let (bundle, executable, plist) = fixture_bundle(&dir);
    let target = bundle.display().to_string();

    let outcome = probe(&target).expect("probe bundle");
    assert!(
        outcome.drivers.contains(&"rc-driver-desktop".to_string()),
        "plan must include the desktop driver: {:?}",
        outcome.drivers
    );
    let root = &outcome.graph.nodes[0];
    assert_eq!(root.driver.as_deref(), Some("rc-driver-desktop"));
    assert_eq!(root.artifact.format, Format::MachO);
    assert!(root.artifact.uri.ends_with("Contents/MacOS/Fixture"));

    let out = dir.join("out");
    let report = run(&RunOptions {
        target,
        level: Level::L2,
        out: out.clone(),
        allow_exec: false,
    })
    .expect("run bundle");
    assert!(report.gate.passed, "gate checks: {:?}", report.gate.checks);

    let claims = read_claims(&out.join("evidence.jsonl"));
    let find = |predicate: &str| claims.iter().find(|claim| claim.predicate == predicate);

    let identifier = find("bundle.identifier").expect("bundle.identifier");
    assert_eq!(identifier.value, "com.example.fixture");
    assert_eq!(identifier.grade, Grade::O);
    let version = find("bundle.version").expect("bundle.version");
    assert_eq!(version.value, "1.2.3");
    assert_eq!(version.grade, Grade::O);
    assert!(
        find("bundle.plist.unavailable").is_none(),
        "a real bundle layout must not report an unavailable plist"
    );

    let artifacts = out.join("artifacts");
    assert!(
        artifacts.join(identifier.evidence[0].hex()).is_file(),
        "plist evidence must resolve under artifacts/"
    );
    let stored_exe = artifacts.join(root.artifact.hash.hex());
    assert!(stored_exe.is_file(), "executable bytes must be stored");
    assert_eq!(
        fs::read(&stored_exe).expect("stored exe"),
        fs::read(&executable).expect("source exe")
    );
    assert!(
        artifacts
            .join(rc_core::Hash::of_bytes(&fs::read(&plist).expect("plist")).hex())
            .is_file()
    );

    fs::remove_dir_all(&dir).ok();
}
