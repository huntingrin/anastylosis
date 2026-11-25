use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use rc_core::{ArtifactStore, Format, Grade, Ledger, Spec};
use rc_driver_mock::MockDriver;
use rc_gate::{Gate, GateReport};
use rc_ingest::{Ingest, TargetGraph, is_url};
use rc_probe::{ProbePlan, Registry, plan};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

/// Write to stdout without panicking when the reader has gone away
/// (`rc probe ... | head` must exit 0, not 101).
macro_rules! outln {
    ($($arg:tt)*) => {{
        let _ = writeln!(io::stdout(), $($arg)*);
    }};
}

macro_rules! out {
    ($($arg:tt)*) => {{
        let _ = write!(io::stdout(), $($arg)*);
    }};
}

#[derive(Parser)]
#[command(
    name = "rc",
    version,
    about = "anastylosis: evidence-first reverse engineering",
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check the toolchain, output dir, drivers, and the G0 gate.
    Doctor,
    /// Detect format and profile for a local path or URL.
    Probe {
        /// Local path or http(s) URL.
        target: String,
    },
    /// Ingest a target, run drivers, and write the evidence bundle.
    Run {
        /// Local path or http(s) URL.
        target: String,
        /// Analysis level.
        #[arg(long, value_enum, ignore_case = true, default_value = "L2")]
        level: Level,
        /// Skip the confirmation line.
        #[arg(long)]
        yes: bool,
        /// Output directory.
        #[arg(long, default_value = "./out")]
        out: PathBuf,
    },
    /// Emit a new artifact set from a run directory (Ring 2).
    Emit {
        /// Run directory produced by `rc run`.
        run_dir: PathBuf,
        /// Target stack.
        #[arg(long, value_enum, ignore_case = true)]
        stack: StackArg,
    },
    /// List registered drivers and their status.
    Drivers,
    /// Run the MCP stdio server.
    Mcp,
    /// Inspect evidence ledgers.
    Ledger {
        #[command(subcommand)]
        command: LedgerCommand,
    },
    /// Re-run a gate on an existing ledger.
    Gate {
        /// Directory containing evidence.jsonl.
        dir: PathBuf,
        /// Gate level: L0-L2 run G0, L3/L4 select their gate.
        #[arg(long, value_enum, ignore_case = true, default_value = "L2")]
        level: Level,
    },
}

#[derive(Subcommand)]
enum LedgerCommand {
    /// Print claims, one per line.
    Show {
        /// Directory containing evidence.jsonl.
        dir: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum StackArg {
    Web,
    Rust,
}

impl From<StackArg> for rc_emit::Stack {
    fn from(stack: StackArg) -> Self {
        match stack {
            StackArg::Web => rc_emit::Stack::Web,
            StackArg::Rust => rc_emit::Stack::Rust,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Level {
    #[value(name = "L0")]
    L0,
    #[value(name = "L1")]
    L1,
    #[value(name = "L2")]
    L2,
    #[value(name = "L3")]
    L3,
    #[value(name = "L4")]
    L4,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Level::L0 => "L0",
            Level::L1 => "L1",
            Level::L2 => "L2",
            Level::L3 => "L3",
            Level::L4 => "L4",
        }
    }

    fn needs_emit_ring(self) -> bool {
        matches!(self, Level::L3 | Level::L4)
    }

    fn runs_drivers(self) -> bool {
        !matches!(self, Level::L0 | Level::L1)
    }
}

fn main() {
    let code = match execute() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("rc: {error:#}");
            1
        }
    };
    std::process::exit(code);
}

fn execute() -> Result<i32> {
    let cli = Cli::parse();
    match cli.command {
        Command::Doctor => doctor(),
        Command::Probe { target } => probe(&target),
        Command::Run {
            target,
            level,
            yes,
            out,
        } => run(&target, level, yes, &out),
        Command::Ledger { command } => match command {
            LedgerCommand::Show { dir } => ledger_show(&dir),
        },
        Command::Gate { dir, level } => gate(&dir, level),
        Command::Emit { run_dir, stack } => emit(&run_dir, stack),
        Command::Drivers => drivers(),
        Command::Mcp => mcp(),
    }
}

fn registry() -> Registry {
    Registry::new()
        .with(rc_driver_web::driver())
        .with(rc_driver_native::driver())
        .with(rc_driver_media::driver())
        .with(rc_driver_game::driver())
        .with(rc_driver_desktop::driver())
        .with(Box::new(MockDriver))
}

fn drivers() -> Result<i32> {
    outln!("{:<18} {:<24} {}", "ID", "ACCEPTS", "STATUS");
    for id in registry().ids() {
        outln!(
            "{:<18} {:<24} {}",
            id,
            accepts_label(&id),
            driver_status(&id)
        );
    }
    Ok(0)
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

fn driver_status(id: &str) -> &'static str {
    if id == "rc-driver-mock" {
        "real"
    } else {
        "stub"
    }
}

fn emit(run_dir: &Path, stack: StackArg) -> Result<i32> {
    match rc_emit::emit(run_dir, stack.into()) {
        Ok(report) => {
            outln!(
                "emitted {} file(s) from {} claim(s)",
                report.files.len(),
                report.claims_used
            );
            Ok(0)
        }
        Err(_) => {
            outln!("emit is not implemented in this build step: NotImplemented");
            Ok(1)
        }
    }
}

fn mcp() -> Result<i32> {
    match rc_mcp::serve_stdio() {
        Ok(()) => Ok(0),
        Err(_) => {
            outln!("MCP server not implemented in this build step");
            Ok(1)
        }
    }
}

fn probe(target: &str) -> Result<i32> {
    let ingest = Ingest::default();
    let graph = ingest
        .classify(target)
        .with_context(|| format!("failed to classify target {target}"))?;
    let node = graph
        .node(&graph.root)
        .context("target graph is missing its root node")?;
    let plan = plan(&graph, &registry());

    outln!(
        "Artifact   {}   {}   {}",
        display_name(target),
        human_size(node.artifact.size),
        node.artifact.hash
    );

    let detail = container_detail(node.artifact.format, &node.profile);
    match detail {
        Some(detail) => outln!("Format     {} · {detail}", node.artifact.format),
        None => outln!("Format     {}", node.artifact.format),
    }

    outln!(
        "Profile    {}",
        if node.profile.is_empty() {
            "unknown".to_string()
        } else {
            node.profile.join(" · ")
        }
    );

    outln!(
        "Evidence   O: {}  D: {}  I: {}  S: {}",
        count_grade(&graph, Grade::O),
        count_grade(&graph, Grade::D),
        count_grade(&graph, Grade::I),
        count_grade(&graph, Grade::S)
    );

    outln!(
        "Drivers    {}",
        if plan.drivers.is_empty() {
            "none".to_string()
        } else {
            plan.drivers.join(", ")
        }
    );

    outln!(
        "Plan       {} probes · est. ${:.2} · ~{} min",
        plan.probes,
        plan.est_usd,
        plan.est_minutes
    );

    for note in &plan.notes {
        outln!("Note       {note}");
    }

    Ok(0)
}

fn run(target: &str, level: Level, yes: bool, out: &Path) -> Result<i32> {
    if level.needs_emit_ring() {
        outln!(
            "Level {} requested: the emit ring (L3/L4) is not in M0; running the ingest + evidence kernel.",
            level.as_str()
        );
    }

    if !yes {
        if io::stdin().is_terminal() {
            out!(
                "Probe {target} at {} into {}? [y/N] ",
                level.as_str(),
                out.display()
            );
            let _ = io::stdout().flush();
            let mut answer = String::new();
            io::stdin()
                .read_line(&mut answer)
                .context("failed to read confirmation")?;
            if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                outln!("aborted");
                return Ok(1);
            }
        } else {
            outln!(
                "Probing {target} at {} into {} (non-interactive: auto-confirmed)",
                level.as_str(),
                out.display()
            );
        }
    }

    let ingest = Ingest::default();
    let mut graph = ingest
        .classify(target)
        .with_context(|| format!("failed to classify target {target}"))?;

    // L0 stops at magic bytes; L1 and above add fingerprint claims.
    if level == Level::L0 {
        graph
            .claims
            .retain(|claim| claim.predicate != "profile.fingerprint");
        for node in &mut graph.nodes {
            node.profile.clear();
            node.detect = Grade::O;
        }
    }

    let plan = plan(&graph, &registry());
    fs::create_dir_all(out)
        .with_context(|| format!("failed to create output dir {}", out.display()))?;

    if !is_url(target) {
        let store = ArtifactStore::new(out);
        store
            .put_file(target)
            .with_context(|| format!("failed to store artifact {target}"))?;
    }

    let mut ledger = Ledger::new();
    ledger.extend(graph.claims.iter().cloned());
    if level.runs_drivers() {
        ledger.extend(rc_probe::collect(&graph, &registry()));
    }

    let evidence_path = out.join("evidence.jsonl");
    let spec_path = out.join("spec.md");
    let report_path = out.join("report.html");
    let gate_path = out.join("gate-report.json");

    ledger
        .write_jsonl(&evidence_path)
        .with_context(|| format!("failed to write {}", evidence_path.display()))?;

    let spec = Spec::from_ledger(&ledger);
    fs::write(&spec_path, spec.to_markdown())
        .with_context(|| format!("failed to write {}", spec_path.display()))?;

    let report = Gate::g0(&ledger);
    fs::write(
        &gate_path,
        report
            .to_json_pretty()
            .context("failed to serialize gate report")?,
    )
    .with_context(|| format!("failed to write {}", gate_path.display()))?;

    fs::write(&report_path, render_report(target, &ledger, &report, &plan))
        .with_context(|| format!("failed to write {}", report_path.display()))?;

    outln!("evidence    {}", evidence_path.display());
    outln!("spec        {}", spec_path.display());
    outln!("report      {}", report_path.display());
    outln!("gate-report {}", gate_path.display());
    outln!(
        "G0          {}",
        if report.passed { "PASS" } else { "FAIL" }
    );

    Ok(if report.passed { 0 } else { 1 })
}

fn ledger_show(dir: &Path) -> Result<i32> {
    let path = dir.join("evidence.jsonl");
    let ledger =
        Ledger::load(&path).with_context(|| format!("failed to load {}", path.display()))?;
    for claim in ledger.claims() {
        outln!(
            "{}  {}  {}  {}  subject={}  value={}  evidence={}",
            claim.id,
            claim.grade,
            claim.domain,
            claim.predicate,
            claim.subject,
            claim.value,
            claim.evidence.len()
        );
    }
    if ledger.is_empty() {
        outln!("no claims in {}", path.display());
    }
    Ok(0)
}

fn gate(dir: &Path, level: Level) -> Result<i32> {
    let path = dir.join("evidence.jsonl");
    let ledger =
        Ledger::load(&path).with_context(|| format!("failed to load {}", path.display()))?;
    let (gate_name, report) = match level {
        Level::L0 | Level::L1 | Level::L2 => ("G0", Gate::g0(&ledger)),
        Level::L3 => ("G3", Gate::g3(&ledger)),
        Level::L4 => ("G4", Gate::g4(&ledger)),
    };
    for (name, passed, detail) in &report.checks {
        outln!(
            "{}  {}  {}",
            if *passed { "PASS" } else { "FAIL" },
            name,
            detail
        );
    }
    if gate_name != "G0" {
        outln!("{gate_name} not implemented in this build step");
    }
    outln!(
        "{gate_name}  {}",
        if report.passed { "PASS" } else { "FAIL" }
    );
    Ok(if report.passed { 0 } else { 1 })
}

fn doctor() -> Result<i32> {
    let mut checks: Vec<(String, bool, String)> = Vec::new();

    match std::process::Command::new("rustc")
        .arg("--version")
        .output()
    {
        Ok(output) if output.status.success() => checks.push((
            "rustc".to_string(),
            true,
            String::from_utf8_lossy(&output.stdout).trim().to_string(),
        )),
        Ok(output) => checks.push((
            "rustc".to_string(),
            false,
            format!("rustc exited with {}", output.status),
        )),
        Err(error) => checks.push(("rustc".to_string(), false, error.to_string())),
    }

    let out = std::env::current_dir()
        .context("cannot determine current directory")?
        .join("out");
    let writable = (|| -> Result<()> {
        fs::create_dir_all(&out)?;
        let marker = out.join(".rc-doctor");
        fs::write(&marker, b"ok")?;
        fs::remove_file(&marker)?;
        Ok(())
    })();
    checks.push((
        "output dir writable".to_string(),
        writable.is_ok(),
        match &writable {
            Ok(()) => out.display().to_string(),
            Err(error) => error.to_string(),
        },
    ));

    let registry = registry();
    checks.push((
        "driver registry".to_string(),
        !registry.is_empty(),
        format!(
            "{} driver(s): {}",
            registry.len(),
            registry.ids().join(", ")
        ),
    ));

    checks.push((
        "g0 gate self-test".to_string(),
        Gate::self_test(),
        "rejects bare O, accepts bare I".to_string(),
    ));

    outln!("CHECK                    RESULT  DETAIL");
    for (name, passed, detail) in &checks {
        outln!(
            "{:<24} {}  {}",
            name,
            if *passed { "PASS" } else { "FAIL" },
            detail
        );
    }

    Ok(if checks.iter().all(|(_, passed, _)| *passed) {
        0
    } else {
        1
    })
}

fn count_grade(graph: &TargetGraph, grade: Grade) -> usize {
    graph.claims.iter().filter(|c| c.grade == grade).count()
}

fn display_name(target: &str) -> String {
    if is_url(target) {
        return target.to_string();
    }
    Path::new(target).file_name().map_or_else(
        || target.to_string(),
        |name| name.to_string_lossy().into_owned(),
    )
}

fn human_size(size: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let value = size as f64;
    if value >= GIB {
        format!("{:.1} GiB", value / GIB)
    } else if value >= MIB {
        format!("{:.1} MiB", value / MIB)
    } else if value >= KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{size} B")
    }
}

fn container_detail(format: Format, profiles: &[String]) -> Option<&'static str> {
    match format {
        Format::Apk => Some("ZIP container, AndroidManifest.xml present"),
        _ if profiles.iter().any(|p| p == "mp4-container") => Some("ISO BMFF ftyp box"),
        _ => None,
    }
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

    let _ = write!(
        html,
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
    );

    for (name, passed, detail) in &gate_report.checks {
        let _ = writeln!(
            html,
            "<li><span class=\"{}\">{}</span> <code>{}</code> — {}</li>",
            if *passed { "pass" } else { "fail" },
            if *passed { "PASS" } else { "FAIL" },
            esc(name),
            esc(detail)
        );
    }

    let _ = write!(
        html,
        r#"</ul>
</section>

<section>
<h2>Claims</h2>
<table>
<thead><tr><th>id</th><th>grade</th><th>domain</th><th>predicate</th><th>value</th><th>evidence</th></tr></thead>
<tbody>
"#
    );
    for claim in ledger.claims() {
        let _ = writeln!(
            html,
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>",
            esc(&claim.id),
            claim.grade,
            claim.domain,
            esc(&claim.predicate),
            esc(&claim.value.to_string()),
            claim.evidence.len()
        );
    }

    let _ = write!(
        html,
        r#"</tbody>
</table>
</section>

<section>
<h2>Probe plan</h2>
<p>{} probe(s) · est. ${:.2} · ~{} min · drivers: {}</p>
</section>

<footer>anastylosis M0 · tools emit evidence, never conclusions</footer>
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
