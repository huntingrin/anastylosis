//! rc-engine: the probe/run pipeline.
//!
//! The CLI is a thin argument parser; this crate owns driver selection, the
//! ingest -> evidence -> spec -> report flow, and the L3/L4 behavioral smoke
//! case. `rc-mcp` can reuse the same entry points.

use anyhow::{Context, Result};
use rc_core::{
    Artifact, ArtifactStore, Case, Claim, Domain, Format, Grade, Hash, Ledger, Level, Method, Spec,
};
use rc_gate::{Gate, GateReport};
use rc_ingest::{Ingest, TargetGraph, is_url};
use rc_probe::{Driver, ProbePlan, Registry, collect, plan};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Wall-clock cap for one behavioral smoke run.
pub const SMOKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub target: String,
    pub level: Level,
    pub out: PathBuf,
    pub allow_exec: bool,
}

#[derive(Debug)]
pub struct RunOutcome {
    pub out: PathBuf,
    pub claims: usize,
    pub gate: GateReport,
    pub warnings: Vec<String>,
}

#[derive(Debug)]
pub struct ProbeOutcome {
    pub graph: TargetGraph,
    pub plan: ProbePlan,
    pub counts: [usize; 4],
    pub drivers: Vec<String>,
}

/// The six installed drivers: five domains plus the mock reference driver.
pub fn registry() -> Vec<Box<dyn Driver>> {
    vec![
        rc_driver_web::driver(),
        rc_driver_native::driver(),
        rc_driver_media::driver(),
        rc_driver_game::driver(),
        rc_driver_desktop::driver(),
        Box::new(rc_driver_mock::MockDriver),
    ]
}

/// `(id, accepts, status)` rows for `rc drivers`.
pub fn driver_status() -> Vec<(String, String, &'static str)> {
    registry()
        .iter()
        .map(|driver| {
            (
                driver.id().to_string(),
                accepts_label(driver.id()).to_string(),
                "real",
            )
        })
        .collect()
}

fn accepts_label(id: &str) -> &'static str {
    match id {
        "rc-driver-web" => "http(s) URL",
        "rc-driver-native" => "ELF, PE, MACH-O",
        "rc-driver-media" => "MP4, PNG, JPEG",
        "rc-driver-game" => "ZIP, APK",
        "rc-driver-desktop" => "MACH-O",
        "rc-driver-mock" => "any artifact",
        _ => "unknown",
    }
}

fn registry_struct() -> Registry {
    Registry::from_drivers(registry())
}

pub fn probe(target: &str) -> Result<ProbeOutcome> {
    let graph = Ingest::default()
        .classify(target)
        .with_context(|| format!("failed to classify target {target}"))?;
    let plan = plan(&graph, &registry_struct());
    let counts = Grade::ALL.map(|grade| graph.claims.iter().filter(|c| c.grade == grade).count());
    let drivers = plan.drivers.clone();
    Ok(ProbeOutcome {
        graph,
        plan,
        counts,
        drivers,
    })
}

pub fn run(options: &RunOptions) -> Result<RunOutcome> {
    let mut graph = Ingest::default()
        .classify(&options.target)
        .with_context(|| format!("failed to classify target {}", options.target))?;

    // L0 stops at magic bytes; L1 and above add fingerprint claims.
    if options.level == Level::L0 {
        graph
            .claims
            .retain(|claim| claim.predicate != "profile.fingerprint");
        for node in &mut graph.nodes {
            node.profile.clear();
            node.detect = Grade::O;
        }
    }

    let registry = registry_struct();
    let plan = plan(&graph, &registry);
    fs::create_dir_all(&options.out)
        .with_context(|| format!("failed to create output dir {}", options.out.display()))?;

    if !is_url(&options.target) {
        ArtifactStore::new(&options.out)
            .put_file(&options.target)
            .with_context(|| format!("failed to store artifact {}", options.target))?;
    }

    let mut ledger = Ledger::new();
    ledger.extend(graph.claims.iter().cloned());
    if options.level.runs_drivers() {
        ledger.extend(collect(&graph, &registry));
    }

    let mut warnings = Vec::new();
    if options.level.needs_emit_ring() {
        warnings.push(format!(
            "Level {} requested: the emit ring is a separate step; run `rc emit` to build the Ring 2 scaffold.",
            options.level
        ));
    }

    let artifact = graph
        .node(&graph.root)
        .context("target graph is missing its root node")?
        .artifact
        .clone();

    let mut behaviors = Vec::new();
    if options.level.needs_emit_ring()
        && options.allow_exec
        && is_native(artifact.format)
        && !is_url(&options.target)
    {
        match smoke(&artifact) {
            Ok(case) => {
                ledger.extend(case.claims);
                behaviors.push(case.case);
            }
            Err(error) => {
                warnings.push(format!("behavioral smoke did not complete: {error}"));
                ledger.push(behavior_error(&artifact, error.to_string()));
            }
        }
    }

    let mut spec = Spec::from_ledger(&ledger);
    spec.behaviors = behaviors;

    // Persist the recorded behavioral case(s) so G4 can replay them. A case
    // with no argv in the spec is materialized against the analyzed target.
    if !spec.behaviors.is_empty() {
        let cases_path = options.out.join("cases.json");
        let records: Vec<serde_json::Value> = spec
            .behaviors
            .iter()
            .map(|case| {
                let argv = if case.argv.is_empty() {
                    vec![artifact.uri.clone()]
                } else {
                    case.argv.clone()
                };
                json!({
                    "name": case.name,
                    "argv": argv,
                    "expect_exit": case.expect_exit,
                    "expect_stdout_sha256": case.expect_stdout_sha256,
                    "timeout_ms": SMOKE_TIMEOUT.as_millis() as u64,
                })
            })
            .collect();
        let cases = serde_json::to_string_pretty(&records)
            .context("failed to serialize behavioral cases")?;
        fs::write(&cases_path, format!("{cases}\n"))
            .with_context(|| format!("failed to write {}", cases_path.display()))?;
    }

    let evidence_path = options.out.join("evidence.jsonl");
    let spec_path = options.out.join("spec.md");
    let report_path = options.out.join("report.html");
    let gate_path = options.out.join("gate-report.json");

    ledger
        .write_jsonl(&evidence_path)
        .with_context(|| format!("failed to write {}", evidence_path.display()))?;
    fs::write(&spec_path, spec.to_markdown())
        .with_context(|| format!("failed to write {}", spec_path.display()))?;

    let gate = Gate::g0(&ledger);
    fs::write(
        &gate_path,
        gate.to_json_pretty()
            .context("failed to serialize gate report")?,
    )
    .with_context(|| format!("failed to write {}", gate_path.display()))?;

    fs::write(
        &report_path,
        render_report(&options.target, &ledger, &gate, &plan),
    )
    .with_context(|| format!("failed to write {}", report_path.display()))?;

    Ok(RunOutcome {
        out: options.out.clone(),
        claims: ledger.len(),
        gate,
        warnings,
    })
}

fn is_native(format: Format) -> bool {
    matches!(format, Format::Elf | Format::Pe | Format::MachO)
}

struct SmokeOutcome {
    claims: Vec<Claim>,
    case: Case,
}

fn smoke_method() -> Method {
    Method::new("rc-engine", env!("CARGO_PKG_VERSION")).with_params(json!({
        "argv": [],
        "stdin": "empty",
        "watchdog_secs": SMOKE_TIMEOUT.as_secs(),
        "cwd": "temp",
    }))
}

fn behavior_error(artifact: &Artifact, message: String) -> Claim {
    Claim::new(
        Domain::Native,
        artifact.hash.to_string(),
        "behavior.error",
        json!({"message": message}),
        Grade::I,
        Vec::new(),
        smoke_method(),
        artifact.hash.clone(),
    )
}

/// Run a native target with no args, empty stdin, cwd in a temp dir and a
/// 10 s watchdog. Records exit code and output hashes as observed claims.
fn smoke(artifact: &Artifact) -> Result<SmokeOutcome> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let cwd = std::env::temp_dir().join(format!("rc-smoke-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&cwd).with_context(|| format!("failed to create {}", cwd.display()))?;

    let mut child = Command::new(&artifact.uri)
        .current_dir(&cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot start {}", artifact.uri))?;

    let deadline = Instant::now() + SMOKE_TIMEOUT;
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                fs::remove_dir_all(&cwd).ok();
                return Err(error).context("failed while watching target");
            }
        }
    }

    if timed_out {
        fs::remove_dir_all(&cwd).ok();
        anyhow::bail!("timed out after {}s", SMOKE_TIMEOUT.as_secs());
    }

    let output = child
        .wait_with_output()
        .context("failed to collect target output")?;
    fs::remove_dir_all(&cwd).ok();

    let code = output.status.code().unwrap_or(-1);
    let stdout_hash = Hash::of_bytes(&output.stdout);
    let stderr_hash = Hash::of_bytes(&output.stderr);
    let method = smoke_method();
    let subject = artifact.hash.to_string();

    let claims = vec![
        Claim::new(
            Domain::Native,
            subject.clone(),
            "behavior.exit",
            json!({"code": code}),
            Grade::O,
            vec![artifact.hash.clone()],
            method.clone(),
            artifact.hash.clone(),
        ),
        Claim::new(
            Domain::Native,
            subject.clone(),
            "behavior.stdout.sha256",
            json!({"sha256": stdout_hash.to_string(), "bytes": output.stdout.len()}),
            Grade::O,
            vec![artifact.hash.clone(), stdout_hash.clone()],
            method.clone(),
            artifact.hash.clone(),
        ),
        Claim::new(
            Domain::Native,
            subject,
            "behavior.stderr.sha256",
            json!({"sha256": stderr_hash.to_string(), "bytes": output.stderr.len()}),
            Grade::O,
            vec![artifact.hash.clone(), stderr_hash],
            method,
            artifact.hash.clone(),
        ),
    ];

    let case = Case {
        name: "smoke-noargs".to_string(),
        argv: Vec::new(),
        stdin_hash: Hash::of_bytes(b"").to_string(),
        expect_exit: code,
        expect_stdout_sha256: stdout_hash.to_string(),
    };

    Ok(SmokeOutcome { claims, case })
}

fn render_report(
    target: &str,
    ledger: &Ledger,
    gate_report: &GateReport,
    plan: &ProbePlan,
) -> String {
    let mut html = String::new();
    let status_class = if gate_report.passed { "pass" } else { "fail" };
    let status = if gate_report.passed { "PASS" } else { "FAIL" };

    let _ = std::fmt::Write::write_fmt(
        &mut html,
        format_args!(
            r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>rc report — {target}</title>
<style>
:root {{ color-scheme: light; }}
body {{ margin: 0; padding: 2rem; font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #1d2330; background: #f6f7f9; }}
main {{ max-width: 1100px; margin: 0 auto; background: #fff; border: 1px solid #e3e6eb; border-radius: 10px; padding: 2rem; }}
h1 {{ margin: 0 0 .25rem; font-size: 1.5rem; }}
h2 {{ margin: 2rem 0 .5rem; font-size: 1.05rem; text-transform: uppercase; letter-spacing: .06em; color: #5a6478; }}
.meta {{ color: #6b7385; margin: 0 0 1.5rem; }}
.pass {{ color: #0f7b3d; }}
.fail {{ color: #b42318; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
th, td {{ text-align: left; padding: .45rem .6rem; border-bottom: 1px solid #eceef2; vertical-align: top; }}
th {{ color: #5a6478; font-weight: 600; }}
code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; }}
ul.checks {{ list-style: none; padding: 0; }}
ul.checks li {{ padding: .25rem 0; }}
footer {{ margin-top: 2rem; color: #6b7385; font-size: 12px; border-top: 1px solid #eceef2; padding-top: 1rem; }}
</style>
</head>
<body>
<main>
<h1>Evidence report</h1>
<p class="meta">{target} · generated {generated} · {claims} claims</p>

<section>
<h2>Gate G0 <span class="{status_class}">{status}</span></h2>
<ul class="checks">
"#,
            target = esc(target),
            generated = rc_core::now_rfc3339(),
            claims = ledger.len(),
            status_class = status_class,
            status = status,
        ),
    );

    for (name, passed, detail) in &gate_report.checks {
        let _ = std::fmt::Write::write_fmt(
            &mut html,
            format_args!(
                "<li><span class=\"{}\">{}</span> <code>{}</code> — {}</li>\n",
                if *passed { "pass" } else { "fail" },
                if *passed { "PASS" } else { "FAIL" },
                esc(name),
                esc(detail)
            ),
        );
    }

    let _ = std::fmt::Write::write_fmt(
        &mut html,
        format_args!(
            r#"</ul>
</section>

<section>
<h2>Claims</h2>
<table>
<thead><tr><th>id</th><th>grade</th><th>domain</th><th>predicate</th><th>value</th><th>evidence</th></tr></thead>
<tbody>
"#
        ),
    );
    for claim in ledger.claims() {
        let _ = std::fmt::Write::write_fmt(
            &mut html,
            format_args!(
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>\n",
                esc(&claim.id),
                claim.grade,
                claim.domain,
                esc(&claim.predicate),
                esc(&claim.value.to_string()),
                claim.evidence.len()
            ),
        );
    }

    let _ = std::fmt::Write::write_fmt(
        &mut html,
        format_args!(
            r#"</tbody>
</table>
</section>

<section>
<h2>Probe plan</h2>
<p>{} probe(s) · est. ${:.2} · ~{} min · drivers: {}</p>
</section>

<footer>anastylosis · tools emit evidence, never conclusions</footer>
</main>
</body>
</html>
"#,
            plan.probes,
            plan.est_usd,
            plan.est_minutes,
            if plan.drivers.is_empty() {
                "none".to_string()
            } else {
                esc(&plan.drivers.join(", "))
            }
        ),
    );

    html
}

fn esc(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixtures() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../rc-cli/tests/fixtures")
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("rc-engine-{tag}-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn registry_has_six_real_drivers() {
        let status = driver_status();
        assert_eq!(status.len(), 6);
        assert!(status.iter().all(|(_, _, state)| *state == "real"));
        assert!(status.iter().any(|(id, _, _)| id == "rc-driver-mock"));
    }

    #[test]
    fn probe_reports_counts_and_plan() {
        let outcome = probe(fixtures().join("sample.elf").to_str().unwrap()).expect("probe");
        assert_eq!(outcome.counts[0] + outcome.counts[1] + outcome.counts[2], 2);
        assert!(outcome.drivers.contains(&"rc-driver-native".to_string()));
        assert_eq!(outcome.graph.nodes.len(), 1);
    }

    #[test]
    fn run_writes_bundle_and_passes_g0() {
        let out = temp_dir("run");
        let options = RunOptions {
            target: fixtures().join("sample.mp4").to_str().unwrap().to_string(),
            level: Level::L2,
            out: out.clone(),
            allow_exec: false,
        };
        let outcome = run(&options).expect("run");
        assert!(outcome.gate.passed);
        assert!(outcome.claims >= 4);
        for name in [
            "evidence.jsonl",
            "spec.md",
            "report.html",
            "gate-report.json",
        ] {
            assert!(out.join(name).is_file(), "missing {name}");
        }
        fs::remove_dir_all(&out).ok();
    }

    #[test]
    fn no_exec_without_allow_exec_at_l4() {
        let out = temp_dir("no-exec");
        let options = RunOptions {
            target: fixtures().join("sample.elf").to_str().unwrap().to_string(),
            level: Level::L4,
            out: out.clone(),
            allow_exec: false,
        };
        let outcome = run(&options).expect("run");
        assert!(outcome.gate.passed);
        let spec = fs::read_to_string(out.join("spec.md")).expect("spec");
        assert!(!spec.contains("smoke-noargs"));
        assert!(
            !out.join("cases.json").exists(),
            "no case was recorded, so no cases.json"
        );
        assert!(outcome.warnings.iter().any(|w| w.contains("emit ring")));
        fs::remove_dir_all(&out).ok();
    }

    #[test]
    fn l4_with_allow_exec_persists_cases_json() {
        let Some(target) = ["/bin/true", "/usr/bin/true"]
            .iter()
            .find(|path| PathBuf::from(path).is_file())
        else {
            eprintln!("no system true binary; skipping");
            return;
        };
        let out = temp_dir("cases");
        let options = RunOptions {
            target: target.to_string(),
            level: Level::L4,
            out: out.clone(),
            allow_exec: true,
        };
        run(&options).expect("run");
        let raw = fs::read_to_string(out.join("cases.json")).expect("cases.json");
        let cases: serde_json::Value = serde_json::from_str(&raw).expect("cases json");
        let cases = cases.as_array().expect("array of cases");
        assert_eq!(cases.len(), 1);
        assert_eq!(cases[0]["name"], "smoke-noargs");
        assert_eq!(cases[0]["argv"][0], target.to_string());
        assert_eq!(cases[0]["expect_exit"], 0);
        assert_eq!(
            cases[0]["expect_stdout_sha256"],
            rc_core::Hash::of_bytes(b"").to_string()
        );
        assert_eq!(cases[0]["timeout_ms"], 10_000);
        fs::remove_dir_all(&out).ok();
    }
}
