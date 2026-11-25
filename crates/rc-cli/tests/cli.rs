//! End-to-end tests for the `rc` binary. No `assert_cmd`: plain
//! `std::process::Command` against the binary cargo built for us.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn rc() -> Command {
    Command::new(env!("CARGO_BIN_EXE_rc"))
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("rc-cli-test-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

#[test]
fn probe_elf_exits_zero_and_reports_elf() {
    let output = rc()
        .arg("probe")
        .arg(fixture("sample.elf"))
        .output()
        .expect("run rc probe");

    assert!(
        output.status.success(),
        "probe failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ELF"), "stdout: {stdout}");
    assert!(stdout.contains("unity"), "stdout: {stdout}");
    assert!(stdout.contains("rc-driver-mock"), "stdout: {stdout}");
    assert!(stdout.contains("Plan"), "stdout: {stdout}");
}

#[test]
fn probe_every_fixture_succeeds() {
    for name in [
        "sample.elf",
        "sample.mp4",
        "sample.png",
        "sample.pdf",
        "sample.zip",
        "unknown.bin",
    ] {
        let output = rc()
            .arg("probe")
            .arg(fixture(name))
            .output()
            .expect("run rc probe");
        assert!(
            output.status.success(),
            "probe {name} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn probe_url_plans_the_web_driver() {
    let output = rc()
        .arg("probe")
        .arg("https://example.com/game")
        .output()
        .expect("run rc probe");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Evidence   O: 0  D: 0  I: 1  S: 0"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Drivers    rc-driver-web, rc-driver-mock"),
        "{stdout}"
    );
    assert!(stdout.contains("Plan       2 probes"), "{stdout}");
}

#[test]
fn drivers_lists_six_with_status() {
    let output = rc().arg("drivers").output().expect("rc drivers");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let rows: Vec<&str> = stdout
        .lines()
        .filter(|line| line.starts_with("rc-driver-"))
        .collect();
    assert_eq!(rows.len(), 6, "drivers output:\n{stdout}");
    for id in [
        "rc-driver-web",
        "rc-driver-native",
        "rc-driver-media",
        "rc-driver-game",
        "rc-driver-desktop",
        "rc-driver-mock",
    ] {
        assert!(
            rows.iter().any(|row| row.starts_with(id)),
            "missing {id} in:\n{stdout}"
        );
    }
    assert_eq!(rows.iter().filter(|row| row.contains("stub")).count(), 0);
    assert_eq!(rows.iter().filter(|row| row.contains("real")).count(), 6);
}

#[test]
fn mcp_serves_initialize_over_stdio() {
    let mut child = rc()
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn rc mcp");
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05","capabilities":{{}},"clientInfo":{{"name":"test","version":"0"}}}}}}"#
        )
        .expect("write initialize");
    }
    drop(child.stdin.take());

    let output = child.wait_with_output().expect("rc mcp output");
    assert!(
        output.status.success(),
        "mcp failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"serverInfo\""), "stdout: {stdout}");
    assert!(stdout.contains("protocolVersion"), "stdout: {stdout}");
}

#[test]
fn emit_fails_without_evidence() {
    let run_dir = temp_dir("emit");
    let output = rc()
        .arg("emit")
        .arg(&run_dir)
        .args(["--stack", "web"])
        .output()
        .expect("rc emit");
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("emit failed:"), "stdout: {stdout}");
    fs::remove_dir_all(&run_dir).ok();
}

#[test]
fn run_mp4_writes_the_four_artifacts() {
    let out = temp_dir("run-mp4");
    let output = rc()
        .arg("run")
        .arg(fixture("sample.mp4"))
        .args(["--level", "L2", "--yes", "--out"])
        .arg(&out)
        .output()
        .expect("run rc run");

    assert!(
        output.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("G0          PASS"), "stdout: {stdout}");

    for name in [
        "evidence.jsonl",
        "spec.md",
        "report.html",
        "gate-report.json",
    ] {
        assert!(out.join(name).is_file(), "missing {name}");
    }

    let gate = fs::read_to_string(out.join("gate-report.json")).expect("gate report");
    assert!(gate.contains("\"passed\": true"), "gate: {gate}");

    let evidence = fs::read_to_string(out.join("evidence.jsonl")).expect("evidence");
    assert_eq!(evidence.lines().count(), 11, "evidence: {evidence}");
    assert!(
        evidence
            .lines()
            .all(|line| serde_json::from_str::<serde_json::Value>(line).is_ok()),
        "every evidence line must be JSON"
    );

    let spec = fs::read_to_string(out.join("spec.md")).expect("spec");
    assert!(spec.starts_with("# Spec"));
    let report = fs::read_to_string(out.join("report.html")).expect("report");
    assert!(report.contains("Gate G0"));

    let shown = rc()
        .args(["ledger", "show"])
        .arg(&out)
        .output()
        .expect("ledger show");
    assert!(shown.status.success());
    assert_eq!(
        String::from_utf8_lossy(&shown.stdout).lines().count(),
        11,
        "ledger show prints one claim per line"
    );

    let rechecked = rc().arg("gate").arg(&out).output().expect("gate");
    assert!(rechecked.status.success());
    assert!(String::from_utf8_lossy(&rechecked.stdout).contains("GATE  PASS"));

    fs::remove_dir_all(&out).ok();
}

#[test]
fn gate_cli_fails_on_observed_claim_without_evidence() {
    let dir = temp_dir("gate-fail");
    let hash = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    let claim = format!(
        r#"{{"id":"c-bad","domain":"unknown","subject":"{hash}","predicate":"format","value":"elf","grade":"o","evidence":[],"counter":[],"method":{{"tool":"test","version":"0","params":null}},"inputs_hash":"{hash}","created_at":"2026-11-25T00:00:00Z"}}"#
    );
    fs::write(dir.join("evidence.jsonl"), format!("{claim}\n")).expect("write ledger");

    let output = rc().arg("gate").arg(&dir).output().expect("rc gate");
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("GATE  FAIL"), "stdout: {stdout}");
    assert!(stdout.contains("G0.observed-evidence"), "stdout: {stdout}");

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn run_unknown_bin_writes_bundle_and_passes_gate() {
    let out = temp_dir("run-unknown");
    let output = rc()
        .arg("run")
        .arg(fixture("unknown.bin"))
        .args(["--level", "L2", "--yes", "--out"])
        .arg(&out)
        .output()
        .expect("run rc run");

    assert!(
        output.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("G0          PASS"),
        "unknown.bin must pass G0"
    );
    for name in [
        "evidence.jsonl",
        "spec.md",
        "report.html",
        "gate-report.json",
    ] {
        assert!(out.join(name).is_file(), "missing {name}");
    }
    let gate = fs::read_to_string(out.join("gate-report.json")).expect("gate report");
    assert!(gate.contains("\"passed\": true"), "gate: {gate}");
    let evidence = fs::read_to_string(out.join("evidence.jsonl")).expect("evidence");
    assert_eq!(evidence.lines().count(), 4, "evidence: {evidence}");

    fs::remove_dir_all(&out).ok();
}

#[test]
fn gate_l3_without_rebuilt_reports_not_run() {
    let out = temp_dir("gate-l3");
    let run = rc()
        .arg("run")
        .arg(fixture("sample.mp4"))
        .args(["--level", "L2", "--yes", "--out"])
        .arg(&out)
        .output()
        .expect("rc run");
    assert!(run.status.success());

    let output = rc()
        .args(["gate", "--level", "L3"])
        .arg(&out)
        .output()
        .expect("rc gate --level L3");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("not_run:"), "stdout: {stdout}");
    fs::remove_dir_all(&out).ok();
}

#[test]
fn gate_l4_without_cases_exits_one() {
    let out = temp_dir("gate-l4");
    let run = rc()
        .arg("run")
        .arg(fixture("sample.mp4"))
        .args(["--level", "L2", "--yes", "--out"])
        .arg(&out)
        .output()
        .expect("rc run");
    assert!(run.status.success());

    let output = rc()
        .args(["gate", "--level", "L4", "--allow-exec"])
        .arg(&out)
        .output()
        .expect("rc gate --level L4");
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("G4.behavioral-cases"), "stdout: {stdout}");
    fs::remove_dir_all(&out).ok();
}

#[test]
fn run_native_l4_with_allow_exec_records_smoke_case() {
    let out = temp_dir("run-smoke");
    let output = rc()
        .arg("run")
        .arg(env!("CARGO_BIN_EXE_rc"))
        .args(["--level", "L4", "--yes", "--allow-exec", "--out"])
        .arg(&out)
        .output()
        .expect("run rc run");

    assert!(
        output.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let spec = fs::read_to_string(out.join("spec.md")).expect("spec");
    assert!(spec.contains("smoke-noargs"), "spec: {spec}");
    assert!(spec.contains("expect exit:"), "spec: {spec}");
    let gate = fs::read_to_string(out.join("gate-report.json")).expect("gate report");
    assert!(gate.contains("\"passed\": true"), "gate: {gate}");

    fs::remove_dir_all(&out).ok();
}

#[test]
fn help_lists_all_subcommands() {
    let output = rc().arg("--help").output().expect("rc --help");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    for command in ["doctor", "probe", "run", "ledger", "gate"] {
        assert!(stdout.contains(command), "help missing {command}: {stdout}");
    }
}

#[test]
fn doctor_passes() {
    let cwd = temp_dir("doctor");
    let output = rc()
        .arg("doctor")
        .current_dir(&cwd)
        .output()
        .expect("rc doctor");
    assert!(
        output.status.success(),
        "doctor failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("PASS"));
    assert!(!stdout.contains("FAIL"));
    assert!(cwd.join("out").is_dir());
    fs::remove_dir_all(&cwd).ok();
}
