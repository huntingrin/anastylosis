use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use rc_core::{Format, Ledger, Level};
use rc_engine::RunOptions;
use rc_ingest::is_url;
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
        level: LevelArg,
        /// Skip the confirmation line.
        #[arg(long)]
        yes: bool,
        /// Permit the behavioral smoke run at L3+ (never implied).
        #[arg(long)]
        allow_exec: bool,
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
    /// Run the gates for a level on an existing run directory.
    Gate {
        /// Directory containing evidence.jsonl.
        dir: PathBuf,
        /// Gate level: L0-L2 run G0/G1, L3 adds G5, L4 adds G2-G4.
        #[arg(long, value_enum, ignore_case = true, default_value = "L2")]
        level: LevelArg,
        /// Permit G4 to replay behavioral cases.
        #[arg(long)]
        allow_exec: bool,
    },
}

#[derive(Subcommand)]
enum LedgerCommand {
    /// Print claims, one per line.
    Show {
        /// Directory containing evidence.jsonl.
        dir: PathBuf,
    },
    /// Compare two run directories by claim identity.
    ///
    /// Exits 0 when identical, 1 when they differ, 2 on error.
    Diff {
        /// Baseline run directory.
        dir_a: PathBuf,
        /// Comparison run directory.
        dir_b: PathBuf,
    },
}

/// CLI-side value parser; the shared enum lives in `rc-core`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum LevelArg {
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

impl From<LevelArg> for Level {
    fn from(level: LevelArg) -> Self {
        match level {
            LevelArg::L0 => Level::L0,
            LevelArg::L1 => Level::L1,
            LevelArg::L2 => Level::L2,
            LevelArg::L3 => Level::L3,
            LevelArg::L4 => Level::L4,
        }
    }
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
            allow_exec,
            out,
        } => run(&target, level, yes, allow_exec, &out),
        Command::Emit { run_dir, stack } => emit(&run_dir, stack),
        Command::Drivers => drivers(),
        Command::Mcp => mcp(),
        Command::Ledger { command } => match command {
            LedgerCommand::Show { dir } => ledger_show(&dir),
            LedgerCommand::Diff { dir_a, dir_b } => ledger_diff(&dir_a, &dir_b),
        },
        Command::Gate {
            dir,
            level,
            allow_exec,
        } => gate(&dir, level, allow_exec),
    }
}

fn probe(target: &str) -> Result<i32> {
    let outcome = rc_engine::probe(target)?;
    let node = outcome
        .graph
        .node(&outcome.graph.root)
        .context("target graph is missing its root node")?;

    outln!(
        "Artifact   {}   {}   {}",
        display_name(target),
        if is_url(target) {
            // A URL is probed by plan only; its body is not fetched here.
            "URL (not fetched)".to_string()
        } else {
            human_size(node.artifact.size)
        },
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
        outcome.counts[0],
        outcome.counts[1],
        outcome.counts[2],
        outcome.counts[3]
    );

    outln!(
        "Drivers    {}",
        if outcome.drivers.is_empty() {
            "none".to_string()
        } else {
            outcome.drivers.join(", ")
        }
    );

    outln!(
        "Plan       {} probes · ~{} min · model calls: none",
        outcome.plan.probes,
        outcome.plan.est_minutes
    );

    for note in &outcome.plan.notes {
        outln!("Note       {note}");
    }

    Ok(0)
}

fn run(target: &str, level: LevelArg, yes: bool, allow_exec: bool, out: &Path) -> Result<i32> {
    if !yes {
        if io::stdin().is_terminal() {
            out!(
                "Probe {target} at {} into {}? [y/N] ",
                Level::from(level),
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
                Level::from(level),
                out.display()
            );
        }
    }

    let options = RunOptions {
        target: target.to_string(),
        level: level.into(),
        out: out.to_path_buf(),
        allow_exec,
    };
    let outcome = rc_engine::run(&options)?;

    for warning in &outcome.warnings {
        outln!("Warning    {warning}");
    }
    outln!(
        "evidence    {}",
        outcome.out.join("evidence.jsonl").display()
    );
    outln!("spec        {}", outcome.out.join("spec.md").display());
    outln!("report      {}", outcome.out.join("report.html").display());
    outln!(
        "gate-report {}",
        outcome.out.join("gate-report.json").display()
    );
    outln!(
        "G0          {} ({} claims)",
        if outcome.gate.passed { "PASS" } else { "FAIL" },
        outcome.claims
    );

    Ok(if outcome.gate.passed { 0 } else { 1 })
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

/// Keep one `ledger diff` line readable: canonical values can be long JSON.
fn compact_value(value: &str) -> String {
    const LIMIT: usize = 60;
    if value.chars().count() <= LIMIT {
        value.to_string()
    } else {
        let head: String = value.chars().take(LIMIT).collect();
        format!("{head}…")
    }
}

/// diff(1)-style exits: 0 identical, 1 differences, 2 error.
fn ledger_diff(a_dir: &Path, b_dir: &Path) -> Result<i32> {
    let load = |dir: &Path| {
        let path = dir.join("evidence.jsonl");
        Ledger::load(&path).with_context(|| format!("failed to load {}", path.display()))
    };
    let (a, b) = match (load(a_dir), load(b_dir)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(error), _) | (_, Err(error)) => {
            eprintln!("rc: {error:#}");
            return Ok(2);
        }
    };

    let diff = a.diff(&b);
    for claim in &diff.added {
        outln!(
            "added     {}  {}  subject={}",
            claim.id,
            claim.predicate,
            claim.subject
        );
    }
    for claim in &diff.removed {
        outln!(
            "removed   {}  {}  subject={}",
            claim.id,
            claim.predicate,
            claim.subject
        );
    }
    for claim in &diff.changed {
        // The id is content-derived, so it only differs when the change altered
        // the claim's identity; a grade/value edit keeps the stale id.
        let id = if claim.before == claim.after {
            claim.before.clone()
        } else {
            format!("[{} -> {}]", claim.before, claim.after)
        };
        outln!(
            "changed   subject={}  {}  {}->{}  {} -> {}  {}",
            claim.subject,
            claim.predicate,
            claim.before_grade,
            claim.after_grade,
            compact_value(&claim.before_value),
            compact_value(&claim.after_value),
            id
        );
    }

    if diff.is_empty() {
        outln!("ledgers are identical");
        Ok(0)
    } else {
        Ok(1)
    }
}

fn gate(dir: &Path, level: LevelArg, allow_exec: bool) -> Result<i32> {
    match rc_gate::run(level.into(), dir, allow_exec) {
        Ok(report) => {
            for (name, passed, detail) in &report.checks {
                outln!(
                    "{}  {}  {}",
                    if *passed { "PASS" } else { "FAIL" },
                    name,
                    detail
                );
            }
            let report_path = dir.join("gate-report.json");
            fs::write(
                &report_path,
                report
                    .to_json_pretty()
                    .context("failed to serialize gate report")?,
            )
            .with_context(|| format!("failed to write {}", report_path.display()))?;
            outln!("GATE  {}", if report.passed { "PASS" } else { "FAIL" });
            Ok(if report.passed { 0 } else { 1 })
        }
        Err(error) => {
            outln!("{error}");
            Ok(1)
        }
    }
}

fn drivers() -> Result<i32> {
    outln!("{:<18} {:<24} {}", "ID", "ACCEPTS", "STATUS");
    for (id, accepts, status) in rc_engine::driver_status() {
        outln!("{:<18} {:<24} {}", id, accepts, status);
    }
    Ok(0)
}

fn emit(run_dir: &Path, stack: StackArg) -> Result<i32> {
    match rc_emit::emit(run_dir, stack.into()) {
        Ok(report) => {
            for file in &report.files {
                outln!("emitted     {file}");
            }
            outln!("claims used {}", report.claims_used);
            Ok(0)
        }
        Err(error) => {
            outln!("emit failed: {error}");
            Ok(1)
        }
    }
}

fn mcp() -> Result<i32> {
    match rc_mcp::serve_stdio() {
        Ok(()) => Ok(0),
        Err(error) => {
            outln!("MCP server failed to start: {error}");
            Ok(1)
        }
    }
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
        std::fs::create_dir_all(&out)?;
        let marker = out.join(".rc-doctor");
        std::fs::write(&marker, b"ok")?;
        std::fs::remove_file(&marker)?;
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

    let status = rc_engine::driver_status();
    let ids: Vec<&str> = status.iter().map(|(id, _, _)| id.as_str()).collect();
    checks.push((
        "driver registry".to_string(),
        !status.is_empty(),
        format!("{} driver(s): {}", status.len(), ids.join(", ")),
    ));

    checks.push((
        "g0 gate self-test".to_string(),
        rc_gate::Gate::self_test(),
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
