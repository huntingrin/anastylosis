//! rc-gate: gates over an evidence ledger.
//!
//! # Level ladder
//!
//! | Level | Gates that run |
//! | ----- | -------------- |
//! | L0/L1 | G0 |
//! | L2    | G0, G1 |
//! | L3    | G0, G1, G5 (a missing `rebuilt/trace.json` is *not run*, not a failure) |
//! | L4    | G0, G1, G2, G3, G4, G5 (G4 and G5 failures are hard failures) |
//!
//! # Check shape
//!
//! A check is `(id, passed, detail)` and serializes as a three-element array,
//! the shape frozen by M0's `gate-report.json` and printed by `rc gate`.
//!
//! A check that could not be evaluated is reported *not run*: it keeps
//! `passed = true` (so a level-appropriate absence does not fail the run) but
//! its detail starts with [`NOT_RUN_PREFIX`]. [`GateReport::not_run`] exposes
//! those checks. A check that was evaluated and failed has `passed = false`.
//!
//! # Gates
//!
//! - **G0** (unchanged): every observed/derived claim carries evidence and ids
//!   are non-empty and unique.
//! - **G1** reproducibility: each claim id is re-derived from its own fields,
//!   and provenance (`method.tool`, `method.version`, a `sha256:` inputs hash)
//!   is present.
//! - **G2** promotion discipline: derived claims cite non-empty, non-model
//!   evidence that resolves to a stored artifact or to an observed claim.
//! - **G3** consistency: observed claims never disagree on the same
//!   `(subject, predicate)`, and no claim counters evidence asserted at `O`
//!   for the same pair.
//! - **G4** behavior: persistable cases run against the target and must match
//!   their recorded exit code and stdout hash. Never executes without
//!   `allow_exec`.
//! - **G5** emit traceability: `rebuilt/trace.json` names files that exist and
//!   claim ids that exist in the ledger.

use rc_core::{Claim, Grade, Hash, Ledger, Level};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// One gate check: `(id, passed, detail)`.
pub type Check = (String, bool, String);

/// Prefix marking a check that was not evaluated (`not_run`) rather than
/// passed by evidence.
pub const NOT_RUN_PREFIX: &str = "not_run: ";

/// Default watchdog for one behavioral case.
pub const DEFAULT_CASE_TIMEOUT: Duration = Duration::from_secs(10);

/// Poll granularity while watching a behavioral case.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// A gate result. Each check is `(name, passed, detail)`; JSON serializes it
/// as a three-element array, which is the frozen M0 shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateReport {
    pub passed: bool,
    pub checks: Vec<Check>,
}

impl GateReport {
    pub fn failing(&self) -> Vec<&Check> {
        self.checks
            .iter()
            .filter(|(_, passed, _)| !passed)
            .collect()
    }

    /// Checks that were not evaluated. They are `passed = true` by the
    /// three-state encoding documented on the crate.
    pub fn not_run(&self) -> Vec<&Check> {
        self.checks
            .iter()
            .filter(|(_, _, detail)| detail.starts_with(NOT_RUN_PREFIX))
            .collect()
    }

    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

pub struct Gate;

/// Load the ledger in `run_dir` and apply the gates for `level`.
///
/// Nothing is executed unless `allow_exec` is true; G4 is the only gate that
/// runs a target.
pub fn run(level: Level, run_dir: &Path, allow_exec: bool) -> anyhow::Result<GateReport> {
    let ledger = Ledger::load(run_dir.join("evidence.jsonl"))?;

    let mut checks = Gate::g0(&ledger).checks;
    if level >= Level::L2 {
        checks.extend(Gate::g1(&ledger).checks);
    }
    if level == Level::L4 {
        checks.extend(Gate::g2(&ledger, run_dir).checks);
        checks.extend(Gate::g3(&ledger).checks);
        checks.extend(Gate::g4(level, run_dir, allow_exec).checks);
    }
    if level >= Level::L3 {
        checks.extend(Gate::g5(level, &ledger, run_dir).checks);
    }

    let passed = checks.iter().all(|(_, passed, _)| *passed);
    Ok(GateReport { passed, checks })
}

impl Gate {
    /// G0: observed and derived claims must carry evidence.
    pub fn g0(ledger: &Ledger) -> GateReport {
        let mut checks: Vec<Check> = Vec::new();

        let observed: Vec<_> = ledger
            .claims()
            .iter()
            .filter(|c| c.grade == Grade::O)
            .collect();
        let observed_missing: Vec<_> = observed
            .iter()
            .filter(|c| !c.has_evidence())
            .map(|c| c.id.as_str())
            .collect();
        checks.push((
            "G0.observed-evidence".to_string(),
            observed_missing.is_empty(),
            if observed_missing.is_empty() {
                format!("{} observed claim(s) carry evidence", observed.len())
            } else {
                format!(
                    "{} observed claim(s) lack evidence: {}",
                    observed_missing.len(),
                    observed_missing.join(", ")
                )
            },
        ));

        let derived: Vec<_> = ledger
            .claims()
            .iter()
            .filter(|c| c.grade == Grade::D)
            .collect();
        let derived_missing: Vec<_> = derived
            .iter()
            .filter(|c| !c.has_evidence())
            .map(|c| c.id.as_str())
            .collect();
        checks.push((
            "G0.derived-evidence".to_string(),
            derived_missing.is_empty(),
            if derived_missing.is_empty() {
                format!("{} derived claim(s) carry evidence", derived.len())
            } else {
                format!(
                    "{} derived claim(s) lack evidence: {}",
                    derived_missing.len(),
                    derived_missing.join(", ")
                )
            },
        ));

        let mut ids = HashSet::new();
        let mut duplicate = false;
        for claim in ledger.claims() {
            if claim.id.is_empty() || !ids.insert(claim.id.as_str()) {
                duplicate = true;
            }
        }
        checks.push((
            "G0.ledger-integrity".to_string(),
            !duplicate,
            if duplicate {
                "claim ids are empty or duplicated".to_string()
            } else {
                format!("{} claim id(s) unique and non-empty", ledger.len())
            },
        ));

        let passed = checks.iter().all(|(_, passed, _)| *passed);
        GateReport { passed, checks }
    }

    /// G1: rebuild every claim id from its own fields and require usable
    /// provenance (`method.tool`, `method.version`, `sha256:` inputs hash).
    pub fn g1(ledger: &Ledger) -> GateReport {
        let mut mismatched: Vec<&str> = Vec::new();
        let mut bad_provenance: Vec<&str> = Vec::new();
        let mut bad_inputs: Vec<&str> = Vec::new();

        for claim in ledger.claims() {
            let rebuilt = Claim::new(
                claim.domain,
                claim.subject.clone(),
                claim.predicate.clone(),
                claim.value.clone(),
                claim.grade,
                claim.evidence.clone(),
                claim.method.clone(),
                claim.inputs_hash.clone(),
            );
            if rebuilt.id != claim.id {
                mismatched.push(claim.id.as_str());
            }
            if claim.method.tool.trim().is_empty() || claim.method.version.trim().is_empty() {
                bad_provenance.push(claim.id.as_str());
            }
            if Hash::parse(claim.inputs_hash.as_str()).is_err() {
                bad_inputs.push(claim.id.as_str());
            }
        }

        let mut checks: Vec<Check> = Vec::with_capacity(3);
        checks.push((
            "G1.id-reproducible".to_string(),
            mismatched.is_empty(),
            if mismatched.is_empty() {
                format!("{} claim id(s) rebuild from their fields", ledger.len())
            } else {
                format!(
                    "{} claim id(s) do not rebuild: {}",
                    mismatched.len(),
                    mismatched.join(", ")
                )
            },
        ));
        checks.push((
            "G1.method-provenance".to_string(),
            bad_provenance.is_empty(),
            if bad_provenance.is_empty() {
                "every claim names a tool and a version".to_string()
            } else {
                format!(
                    "{} claim(s) lack method.tool or method.version: {}",
                    bad_provenance.len(),
                    bad_provenance.join(", ")
                )
            },
        ));
        checks.push((
            "G1.inputs-hash".to_string(),
            bad_inputs.is_empty(),
            if bad_inputs.is_empty() {
                "every claim carries a sha256: inputs hash".to_string()
            } else {
                format!(
                    "{} claim(s) carry a malformed inputs hash: {}",
                    bad_inputs.len(),
                    bad_inputs.join(", ")
                )
            },
        ));

        let passed = checks.iter().all(|(_, passed, _)| *passed);
        GateReport { passed, checks }
    }

    /// G2: derived claims need non-empty, non-model evidence that resolves.
    ///
    /// A hash resolves when `<run_dir>/artifacts/<hex>` exists or when an
    /// observed claim references it as `inputs_hash`, `subject`, or a string
    /// inside its value.
    pub fn g2(ledger: &Ledger, run_dir: &Path) -> GateReport {
        let mut asserted: BTreeSet<String> = BTreeSet::new();
        for claim in ledger.claims().iter().filter(|c| c.grade == Grade::O) {
            asserted.insert(claim.inputs_hash.to_string());
            asserted.insert(claim.subject.clone());
            collect_strings(&claim.value, &mut asserted);
        }

        let artifacts = run_dir.join("artifacts");
        let mut no_evidence: Vec<&str> = Vec::new();
        let mut model_tool: Vec<&str> = Vec::new();
        let mut unresolved: Vec<&str> = Vec::new();

        for claim in ledger.claims().iter().filter(|c| c.grade == Grade::D) {
            if !claim.has_evidence() {
                no_evidence.push(claim.id.as_str());
            }
            let tool = claim.method.tool.to_ascii_lowercase();
            if ["model", "vlm", "llm"]
                .iter()
                .any(|marker| tool.contains(marker))
            {
                model_tool.push(claim.id.as_str());
            }
            let mut resolved = true;
            for evidence in &claim.evidence {
                if !resolves(evidence, &artifacts, &asserted) {
                    resolved = false;
                    break;
                }
            }
            if !resolved {
                unresolved.push(claim.id.as_str());
            }
        }

        let mut checks: Vec<Check> = Vec::with_capacity(3);
        checks.push((
            "G2.derived-evidence".to_string(),
            no_evidence.is_empty(),
            if no_evidence.is_empty() {
                "every derived claim cites evidence".to_string()
            } else {
                format!(
                    "{} derived claim(s) cite no evidence: {}",
                    no_evidence.len(),
                    no_evidence.join(", ")
                )
            },
        ));
        checks.push((
            "G2.non-model-method".to_string(),
            model_tool.is_empty(),
            if model_tool.is_empty() {
                "every derived claim came from a non-model probe".to_string()
            } else {
                format!(
                    "{} derived claim(s) name a model tool: {}",
                    model_tool.len(),
                    model_tool.join(", ")
                )
            },
        ));
        checks.push((
            "G2.evidence-resolves".to_string(),
            unresolved.is_empty(),
            if unresolved.is_empty() {
                "every derived evidence hash resolves to an artifact or an observed claim"
                    .to_string()
            } else {
                format!(
                    "{} derived claim(s) cite unresolvable evidence: {}",
                    unresolved.len(),
                    unresolved.join(", ")
                )
            },
        ));

        let passed = checks.iter().all(|(_, passed, _)| *passed);
        GateReport { passed, checks }
    }

    /// G3: no two observed claims disagree on `(subject, predicate)`, and no
    /// claim counters evidence that observed claims assert for the same pair.
    pub fn g3(ledger: &Ledger) -> GateReport {
        let mut groups: BTreeMap<(&str, &str), Vec<&Claim>> = BTreeMap::new();
        for claim in ledger.claims() {
            groups
                .entry((claim.subject.as_str(), claim.predicate.as_str()))
                .or_default()
                .push(claim);
        }

        let mut disagreements: Vec<String> = Vec::new();
        let mut counter_conflicts: Vec<String> = Vec::new();

        for ((subject, predicate), claims) in &groups {
            let observed: Vec<&Claim> = claims
                .iter()
                .copied()
                .filter(|c| c.grade == Grade::O)
                .collect();

            let mut distinct: Vec<String> = Vec::new();
            for claim in &observed {
                let canonical = canonical_json(&claim.value);
                if !distinct.contains(&canonical) {
                    distinct.push(canonical);
                }
            }
            if distinct.len() > 1 {
                let ids: Vec<&str> = observed.iter().map(|c| c.id.as_str()).collect();
                disagreements.push(format!(
                    "{} disagree on ({subject}, {predicate})",
                    ids.join(", ")
                ));
            }

            let mut asserted: BTreeSet<String> = BTreeSet::new();
            for claim in &observed {
                asserted.insert(claim.inputs_hash.to_string());
                asserted.insert(claim.subject.clone());
                for evidence in &claim.evidence {
                    asserted.insert(evidence.to_string());
                }
            }
            for claim in claims {
                if claim
                    .counter
                    .iter()
                    .any(|counter| asserted.contains(counter.as_str()))
                {
                    counter_conflicts.push(format!(
                        "{} counters evidence asserted at O for ({subject}, {predicate})",
                        claim.id
                    ));
                }
            }
        }

        let mut checks: Vec<Check> = Vec::with_capacity(2);
        checks.push((
            "G3.value-agreement".to_string(),
            disagreements.is_empty(),
            if disagreements.is_empty() {
                format!("{} claim group(s) agree on observed values", groups.len())
            } else {
                format!(
                    "{} observed value disagreement(s): {}",
                    disagreements.len(),
                    disagreements.join("; ")
                )
            },
        ));
        checks.push((
            "G3.no-counter-asserted".to_string(),
            counter_conflicts.is_empty(),
            if counter_conflicts.is_empty() {
                "no counter-evidence is also asserted as observed".to_string()
            } else {
                format!(
                    "{} counter conflict(s): {}",
                    counter_conflicts.len(),
                    counter_conflicts.join("; ")
                )
            },
        ));

        let passed = checks.iter().all(|(_, passed, _)| *passed);
        GateReport { passed, checks }
    }

    /// G4: replay `<run_dir>/cases.json` and compare exit code + stdout hash.
    ///
    /// Requires `allow_exec`; without it the check fails with the exact detail
    /// `allow_exec=false` and nothing is spawned. At L4 a missing cases file
    /// is a hard failure; below L4 it is `not_run`.
    pub fn g4(level: Level, run_dir: &Path, allow_exec: bool) -> GateReport {
        let id = "G4.behavioral-cases".to_string();
        if !allow_exec {
            return single(id, false, "allow_exec=false".to_string());
        }

        let path = run_dir.join("cases.json");
        if !path.is_file() {
            return not_run_or_fail(level, id, "no behavioral cases".to_string());
        }

        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(error) => {
                return single(
                    id,
                    false,
                    format!("cannot read {}: {error}", path.display()),
                );
            }
        };
        let cases: Vec<CaseSpec> = match serde_json::from_str(&raw) {
            Ok(cases) => cases,
            Err(error) => {
                return single(id, false, format!("invalid cases.json: {error}"));
            }
        };
        if cases.is_empty() {
            return not_run_or_fail(level, id, "no behavioral cases".to_string());
        }

        let mut failures: Vec<String> = Vec::new();
        let mut executed = 0usize;
        for case in &cases {
            match run_case(case) {
                Ok(()) => executed += 1,
                Err(error) => failures.push(format!("{}: {error}", case.name)),
            }
        }

        if failures.is_empty() {
            single(id, true, format!("{executed} behavioral case(s) matched"))
        } else {
            single(id, false, failures.join("; "))
        }
    }

    /// G5: `rebuilt/trace.json` must be traceable back into the ledger.
    ///
    /// At L4 a missing trace is a hard failure; at L3 it is `not_run`.
    pub fn g5(level: Level, ledger: &Ledger, run_dir: &Path) -> GateReport {
        let trace_path = run_dir.join("rebuilt").join("trace.json");
        if !trace_path.is_file() {
            return not_run_or_fail(
                level,
                "G5.trace".to_string(),
                "no emitted artifact".to_string(),
            );
        }

        let raw = match fs::read_to_string(&trace_path) {
            Ok(raw) => raw,
            Err(error) => {
                return single(
                    "G5.trace".to_string(),
                    false,
                    format!("cannot read {}: {error}", trace_path.display()),
                );
            }
        };
        let trace: Trace = match serde_json::from_str(&raw) {
            Ok(trace) => trace,
            Err(error) => {
                return single(
                    "G5.trace".to_string(),
                    false,
                    format!("invalid trace.json: {error}"),
                );
            }
        };
        let Trace { claims_used, files } = trace;
        let files = files.into_entries();

        let ledger_ids: HashSet<&str> = ledger.claims().iter().map(|c| c.id.as_str()).collect();
        let mut unreadable: Vec<String> = Vec::new();
        let mut untraceable: Vec<String> = Vec::new();
        let mut unknown_ids: Vec<String> = Vec::new();

        for (path, ids) in &files {
            if resolve_trace_path(run_dir, path).is_none() {
                unreadable.push(path.clone());
            }
            if ids.is_empty() {
                untraceable.push(path.clone());
            }
            for id in ids {
                if !ledger_ids.contains(id.as_str()) && !unknown_ids.contains(id) {
                    unknown_ids.push(id.clone());
                }
            }
        }

        let referenced: BTreeSet<&str> = files
            .iter()
            .flat_map(|(_, ids)| ids.iter().map(String::as_str))
            .collect();
        let claims_used = claims_used.unwrap_or(referenced.len());

        let mut checks: Vec<Check> = Vec::with_capacity(4);
        checks.push((
            "G5.files-exist".to_string(),
            unreadable.is_empty(),
            if unreadable.is_empty() {
                format!("{} emitted file(s) exist", files.len())
            } else {
                format!(
                    "{} emitted file(s) are missing: {}",
                    unreadable.len(),
                    unreadable.join(", ")
                )
            },
        ));
        checks.push((
            "G5.claims-exist".to_string(),
            unknown_ids.is_empty(),
            if unknown_ids.is_empty() {
                "every emitted claim id is in the ledger".to_string()
            } else {
                format!(
                    "{} emitted claim id(s) are not in the ledger: {}",
                    unknown_ids.len(),
                    unknown_ids.join(", ")
                )
            },
        ));
        checks.push((
            "G5.claims-used".to_string(),
            claims_used > 0,
            if claims_used > 0 {
                format!("{claims_used} claim(s) supported the emitted artifact")
            } else {
                "the emitted artifact cites no claims".to_string()
            },
        ));
        checks.push((
            "G5.files-traceable".to_string(),
            untraceable.is_empty(),
            if untraceable.is_empty() {
                "every emitted file maps to at least one claim".to_string()
            } else {
                format!(
                    "{} emitted file(s) map to no claims: {}",
                    untraceable.len(),
                    untraceable.join(", ")
                )
            },
        ));

        let passed = checks.iter().all(|(_, passed, _)| *passed);
        GateReport { passed, checks }
    }

    /// Self-test used by `rc doctor`: a bad O claim must fail, a bare I claim
    /// must pass.
    pub fn self_test() -> bool {
        use rc_core::{Claim, Domain, Method};
        use serde_json::json;

        let method = Method::new("rc-gate", env!("CARGO_PKG_VERSION"));
        let hash = Hash::of_bytes(b"gate-self-test");
        let bad = Claim::new(
            Domain::Unknown,
            hash.to_string(),
            "self.test",
            json!("observed without evidence"),
            Grade::O,
            Vec::new(),
            method.clone(),
            hash.clone(),
        );
        let mut bad_ledger = Ledger::new();
        bad_ledger.push(bad);
        let rejects = !Gate::g0(&bad_ledger).passed;

        let inferred = Claim::new(
            Domain::Unknown,
            hash.to_string(),
            "self.test",
            json!("inference without evidence"),
            Grade::I,
            Vec::new(),
            method,
            hash,
        );
        let mut inferred_ledger = Ledger::new();
        inferred_ledger.push(inferred);
        let accepts = Gate::g0(&inferred_ledger).passed;

        rejects && accepts
    }
}

/// The `cases.json` record the engine persists and G4 replays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseSpec {
    pub name: String,
    pub argv: Vec<String>,
    pub expect_exit: i32,
    pub expect_stdout_sha256: String,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_timeout_ms() -> u64 {
    u64::try_from(DEFAULT_CASE_TIMEOUT.as_millis()).unwrap_or(10_000)
}

/// `rebuilt/trace.json`: the file -> claim-id map for one emitted artifact set.
#[derive(Debug, Default, Deserialize)]
struct Trace {
    #[serde(default)]
    claims_used: Option<usize>,
    #[serde(default)]
    files: TraceFiles,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum TraceFiles {
    List(Vec<TraceFile>),
    Map(BTreeMap<String, Vec<String>>),
}

impl Default for TraceFiles {
    fn default() -> Self {
        Self::List(Vec::new())
    }
}

impl TraceFiles {
    fn into_entries(self) -> Vec<(String, Vec<String>)> {
        match self {
            TraceFiles::List(files) => files
                .into_iter()
                .map(|file| (file.path, file.claims))
                .collect(),
            TraceFiles::Map(files) => files.into_iter().collect(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct TraceFile {
    path: String,
    #[serde(default, alias = "ids")]
    claims: Vec<String>,
}

fn single(id: String, passed: bool, detail: String) -> GateReport {
    GateReport {
        passed,
        checks: vec![(id, passed, detail)],
    }
}

fn not_run_or_fail(level: Level, id: String, reason: String) -> GateReport {
    if level >= Level::L4 {
        single(id, false, reason)
    } else {
        single(id, true, format!("{NOT_RUN_PREFIX}{reason}"))
    }
}

fn collect_strings(value: &serde_json::Value, out: &mut BTreeSet<String>) {
    match value {
        serde_json::Value::String(text) => {
            out.insert(text.to_ascii_lowercase());
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_strings(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for item in map.values() {
                collect_strings(item, out);
            }
        }
        _ => {}
    }
}

fn resolves(hash: &Hash, artifacts: &Path, asserted: &BTreeSet<String>) -> bool {
    if asserted.contains(hash.as_str()) {
        return true;
    }
    match Hash::parse(hash.as_str()) {
        Ok(parsed) => artifacts.join(parsed.hex()).is_file(),
        Err(_) => false,
    }
}

/// Canonical JSON text: object keys sorted, arrays in order.
fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let fields: Vec<String> = keys
                .into_iter()
                .map(|key| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(key).unwrap_or_default(),
                        canonical_json(&map[key])
                    )
                })
                .collect();
            format!("{{{}}}", fields.join(","))
        }
        serde_json::Value::Array(items) => {
            let fields: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", fields.join(","))
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn resolve_trace_path(run_dir: &Path, path: &str) -> Option<PathBuf> {
    let candidate = Path::new(path);
    if candidate.is_absolute() {
        if candidate.is_file() {
            return Some(candidate.to_path_buf());
        }
        return None;
    }
    let attempts = [
        run_dir.join(candidate),
        run_dir.join("rebuilt").join(candidate),
    ];
    attempts.into_iter().find(|attempt| attempt.is_file())
}

/// Run one case in a fresh temp cwd with empty stdin and a hard timeout.
fn run_case(case: &CaseSpec) -> Result<(), String> {
    if case.argv.is_empty() {
        return Err("empty argv".to_string());
    }
    let cwd = unique_temp_dir("rc-gate-case");
    fs::create_dir_all(&cwd).map_err(|error| format!("cannot create cwd: {error}"))?;

    let mut child = Command::new(&case.argv[0])
        .args(&case.argv[1..])
        .current_dir(&cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| {
            fs::remove_dir_all(&cwd).ok();
            format!("cannot start {}: {error}", case.argv[0])
        })?;

    let (mut stdout, mut stderr) = match (child.stdout.take(), child.stderr.take()) {
        (Some(stdout), Some(stderr)) => (stdout, stderr),
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            fs::remove_dir_all(&cwd).ok();
            return Err("cannot capture process output".to_string());
        }
    };
    let stdout_reader = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stdout.read_to_end(&mut buffer);
        buffer
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stderr.read_to_end(&mut buffer);
        buffer
    });

    let timeout = Duration::from_millis(case.timeout_ms);
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_reader.join();
                    let _ = stderr_reader.join();
                    fs::remove_dir_all(&cwd).ok();
                    return Err(format!("timed out after {}ms", case.timeout_ms));
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                fs::remove_dir_all(&cwd).ok();
                return Err(format!("failed to watch process: {error}"));
            }
        }
    };

    let stdout = stdout_reader.join().unwrap_or_default();
    let _stderr = stderr_reader.join().unwrap_or_default();
    fs::remove_dir_all(&cwd).ok();

    let actual_exit = status.code().unwrap_or(-1);
    let actual_stdout = Hash::of_bytes(&stdout);
    let mut problems: Vec<String> = Vec::new();
    if actual_exit != case.expect_exit {
        problems.push(format!(
            "exit expected {} got {actual_exit}",
            case.expect_exit
        ));
    }
    if normalize_sha256(&case.expect_stdout_sha256) != actual_stdout.hex() {
        problems.push(format!(
            "stdout sha256 expected {} got {}",
            normalize_sha256(&case.expect_stdout_sha256),
            actual_stdout.hex()
        ));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join(", "))
    }
}

fn normalize_sha256(raw: &str) -> String {
    raw.trim()
        .trim_start_matches(rc_core::HASH_PREFIX)
        .to_ascii_lowercase()
}

fn unique_temp_dir(prefix: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    std::env::temp_dir().join(format!("{prefix}-{}-{stamp}-{seq}", std::process::id()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::{Claim, Domain, Method};
    use serde_json::json;

    fn claim(grade: Grade) -> Claim {
        let hash = Hash::of_bytes(b"gate");
        let evidence = if grade.requires_evidence() {
            vec![hash.clone()]
        } else {
            Vec::new()
        };
        Claim::new(
            Domain::Unknown,
            hash.to_string(),
            "gate.test",
            json!("v"),
            grade,
            evidence,
            Method::new("test", "0"),
            hash,
        )
    }

    fn run_dir() -> tempfile::TempDir {
        tempfile::tempdir().expect("tempdir")
    }

    fn write_ledger(dir: &Path, claims: &[Claim]) {
        let mut ledger = Ledger::new();
        ledger.extend(claims.iter().cloned());
        ledger
            .write_jsonl(dir.join("evidence.jsonl"))
            .expect("ledger");
    }

    #[allow(clippy::too_many_arguments)]
    fn claim_with(
        domain: Domain,
        subject: impl Into<String>,
        predicate: &str,
        value: serde_json::Value,
        grade: Grade,
        evidence: Vec<Hash>,
        method: Method,
        inputs: Hash,
    ) -> Claim {
        Claim::new(
            domain, subject, predicate, value, grade, evidence, method, inputs,
        )
    }

    // ---- G0 regression -----------------------------------------------------

    #[test]
    fn rejects_observed_claim_without_evidence() {
        let hash = Hash::of_bytes(b"gate");
        let claim = Claim::new(
            Domain::Unknown,
            hash.to_string(),
            "gate.test",
            json!("v"),
            Grade::O,
            Vec::new(),
            Method::new("test", "0"),
            hash,
        );
        let mut ledger = Ledger::new();
        ledger.push(claim);
        let report = Gate::g0(&ledger);
        assert!(!report.passed);
        assert!(!report.checks[0].1);
    }

    #[test]
    fn rejects_derived_claim_without_evidence() {
        let hash = Hash::of_bytes(b"gate");
        let claim = Claim::new(
            Domain::Unknown,
            hash.to_string(),
            "gate.test",
            json!("v"),
            Grade::D,
            Vec::new(),
            Method::new("test", "0"),
            hash,
        );
        let mut ledger = Ledger::new();
        ledger.push(claim);
        assert!(!Gate::g0(&ledger).passed);
    }

    #[test]
    fn accepts_inferred_claim_without_evidence() {
        let mut ledger = Ledger::new();
        ledger.push(claim(Grade::I));
        let report = Gate::g0(&ledger);
        assert!(report.passed);
        assert!(report.checks.iter().all(|(_, passed, _)| *passed));
    }

    // ---- G1 ----------------------------------------------------------------

    #[test]
    fn g1_clean_ledger_passes() {
        let mut ledger = Ledger::new();
        ledger.push(claim(Grade::O));
        ledger.push(claim(Grade::D));
        let report = Gate::g1(&ledger);
        assert!(report.passed, "checks: {:?}", report.checks);
        assert_eq!(report.checks.len(), 3);
    }

    #[test]
    fn g1_tampered_id_fails() {
        let mut ledger = Ledger::new();
        let mut tampered = claim(Grade::O);
        tampered.id = "c-0000000000000000".to_string();
        ledger.push(tampered);
        let report = Gate::g1(&ledger);
        assert!(!report.passed);
        assert!(!report.checks[0].1);
        assert!(report.checks[0].2.contains("c-0000000000000000"));
    }

    #[test]
    fn g1_requires_provenance_and_inputs_hash() {
        let hash = Hash::of_bytes(b"gate-g1");
        let mut bad = claim_with(
            Domain::Unknown,
            hash.to_string(),
            "gate.test",
            json!("v"),
            Grade::I,
            Vec::new(),
            Method::new("", ""),
            hash.clone(),
        );
        bad.inputs_hash = serde_json::from_str("\"not-a-sha256\"").expect("malformed hash");
        let mut ledger = Ledger::new();
        ledger.push(bad);
        let report = Gate::g1(&ledger);
        assert!(!report.passed);
        assert!(!report.checks[1].1, "empty method must fail");
        assert!(!report.checks[2].1, "malformed inputs hash must fail");
    }

    // ---- G2 ----------------------------------------------------------------

    #[test]
    fn g2_model_tool_on_derived_claim_fails() {
        let dir = run_dir();
        let hash = Hash::of_bytes(b"g2-model");
        let claim = claim_with(
            Domain::Unknown,
            hash.to_string(),
            "gate.derived",
            json!("v"),
            Grade::D,
            vec![hash.clone()],
            Method::new("rc-models", "0"),
            hash.clone(),
        );
        write_ledger(dir.path(), &[claim.clone()]);
        let mut ledger = Ledger::new();
        ledger.push(claim);
        let report = Gate::g2(&ledger, dir.path());
        assert!(!report.passed);
        assert!(!report.checks[1].1);
        assert!(report.checks[1].2.contains(&ledger.claims()[0].id));
    }

    #[test]
    fn g2_resolvable_evidence_passes() {
        let dir = run_dir();
        let artifact = Hash::of_bytes(b"g2-artifact");
        fs::create_dir_all(dir.path().join("artifacts")).expect("artifacts");
        fs::write(
            dir.path().join("artifacts").join(artifact.hex()),
            b"g2-artifact",
        )
        .expect("artifact");

        let claim = claim_with(
            Domain::Unknown,
            artifact.to_string(),
            "gate.derived",
            json!("v"),
            Grade::D,
            vec![artifact.clone()],
            Method::new("rc-driver-native", "0"),
            artifact.clone(),
        );
        let mut ledger = Ledger::new();
        ledger.push(claim);
        let report = Gate::g2(&ledger, dir.path());
        assert!(report.passed, "checks: {:?}", report.checks);
    }

    #[test]
    fn g2_evidence_referenced_by_observed_claim_passes() {
        let dir = run_dir();
        let artifact = Hash::of_bytes(b"g2-observed");
        let observed = claim_with(
            Domain::Unknown,
            artifact.to_string(),
            "format",
            json!("elf"),
            Grade::O,
            vec![artifact.clone()],
            Method::new("rc-ingest", "0"),
            artifact.clone(),
        );
        let derived = claim_with(
            Domain::Unknown,
            artifact.to_string(),
            "gate.derived",
            json!({"sha256": artifact.to_string()}),
            Grade::D,
            vec![artifact.clone()],
            Method::new("rc-driver-native", "0"),
            artifact.clone(),
        );
        let mut ledger = Ledger::new();
        ledger.push(observed);
        ledger.push(derived);
        let report = Gate::g2(&ledger, dir.path());
        assert!(report.passed, "checks: {:?}", report.checks);
    }

    #[test]
    fn g2_unresolvable_evidence_fails() {
        let dir = run_dir();
        let artifact = Hash::of_bytes(b"g2-missing");
        let claim = claim_with(
            Domain::Unknown,
            artifact.to_string(),
            "gate.derived",
            json!("v"),
            Grade::D,
            vec![artifact.clone()],
            Method::new("rc-driver-native", "0"),
            artifact.clone(),
        );
        let mut ledger = Ledger::new();
        ledger.push(claim);
        let report = Gate::g2(&ledger, dir.path());
        assert!(!report.passed);
        assert!(!report.checks[2].1);
    }

    // ---- G3 ----------------------------------------------------------------

    #[test]
    fn g3_conflicting_observed_values_fail() {
        let a = Hash::of_bytes(b"g3-a");
        let b = Hash::of_bytes(b"g3-b");
        let first = claim_with(
            Domain::Unknown,
            a.to_string(),
            "format",
            json!({"format": "elf", "bits": 64}),
            Grade::O,
            vec![a.clone()],
            Method::new("rc-driver-native", "0"),
            a.clone(),
        );
        let second = claim_with(
            Domain::Unknown,
            a.to_string(),
            "format",
            json!({"bits": 64, "format": "pe"}),
            Grade::O,
            vec![b.clone()],
            Method::new("rc-driver-native", "0"),
            b.clone(),
        );
        let mut ledger = Ledger::new();
        ledger.push(first);
        ledger.push(second);
        let report = Gate::g3(&ledger);
        assert!(!report.passed);
        assert!(!report.checks[0].1);
        assert!(report.checks[0].2.contains(&ledger.claims()[0].id));
    }

    #[test]
    fn g3_consistent_values_pass() {
        let a = Hash::of_bytes(b"g3-consistent-a");
        let b = Hash::of_bytes(b"g3-consistent-b");
        let first = claim_with(
            Domain::Unknown,
            a.to_string(),
            "format",
            json!({"format": "elf", "bits": 64}),
            Grade::O,
            vec![a.clone()],
            Method::new("rc-driver-native", "0"),
            a.clone(),
        );
        let second = claim_with(
            Domain::Unknown,
            a.to_string(),
            "format",
            json!({"bits": 64, "format": "elf"}),
            Grade::O,
            vec![b.clone()],
            Method::new("rc-driver-native", "0"),
            b.clone(),
        );
        let mut ledger = Ledger::new();
        ledger.push(first);
        ledger.push(second);
        assert!(Gate::g3(&ledger).passed);
    }

    #[test]
    fn g3_counter_asserted_at_o_fails() {
        let a = Hash::of_bytes(b"g3-counter-a");
        let b = Hash::of_bytes(b"g3-counter-b");
        let observed = claim_with(
            Domain::Unknown,
            a.to_string(),
            "purpose",
            json!("editor"),
            Grade::O,
            vec![a.clone()],
            Method::new("rc-driver-native", "0"),
            a.clone(),
        );
        let contradictory = claim_with(
            Domain::Unknown,
            a.to_string(),
            "purpose",
            json!("player"),
            Grade::O,
            vec![b.clone()],
            Method::new("rc-driver-native", "0"),
            b.clone(),
        )
        .with_counter(vec![a.clone()]);
        let mut ledger = Ledger::new();
        ledger.push(observed);
        ledger.push(contradictory);
        let report = Gate::g3(&ledger);
        assert!(!report.passed);
        assert!(!report.checks[1].1);
        assert!(report.checks[1].2.contains(&ledger.claims()[1].id));
    }

    // ---- G4 ----------------------------------------------------------------

    fn empty_stdout_hash() -> String {
        Hash::of_bytes(b"").to_string()
    }

    /// macOS keeps `true`/`false` under `/usr/bin`; Linux under `/bin`.
    fn binary(name: &str) -> String {
        ["/bin", "/usr/bin"]
            .iter()
            .map(|dir| format!("{dir}/{name}"))
            .find(|path| Path::new(path).is_file())
            .expect("true/false binary")
    }

    fn write_cases(dir: &Path, cases: serde_json::Value) {
        fs::write(dir.join("cases.json"), cases.to_string()).expect("cases");
    }

    #[test]
    fn g4_passing_case_runs_with_allow_exec() {
        let dir = run_dir();
        write_cases(
            dir.path(),
            json!([{
                "name": "true-case",
                "argv": [binary("true")],
                "expect_exit": 0,
                "expect_stdout_sha256": empty_stdout_hash(),
                "timeout_ms": 5000,
            }]),
        );
        let report = Gate::g4(Level::L4, dir.path(), true);
        assert!(report.passed, "checks: {:?}", report.checks);
        assert!(report.checks[0].2.contains("1 behavioral case"));
    }

    #[test]
    fn g4_failing_case_reports_expected_and_actual() {
        let dir = run_dir();
        write_cases(
            dir.path(),
            json!([{
                "name": "false-case",
                "argv": [binary("false")],
                "expect_exit": 0,
                "expect_stdout_sha256": empty_stdout_hash(),
            }]),
        );
        let report = Gate::g4(Level::L4, dir.path(), true);
        assert!(!report.passed);
        let detail = &report.checks[0].2;
        assert!(detail.contains("false-case"), "detail: {detail}");
        assert!(detail.contains("expected 0 got 1"), "detail: {detail}");
    }

    #[test]
    fn g4_without_allow_exec_fails_with_detail() {
        let dir = run_dir();
        write_cases(
            dir.path(),
            json!([{
                "name": "true-case",
                "argv": [binary("true")],
                "expect_exit": 0,
                "expect_stdout_sha256": empty_stdout_hash(),
            }]),
        );
        let report = Gate::g4(Level::L4, dir.path(), false);
        assert!(!report.passed);
        assert_eq!(report.checks[0].2, "allow_exec=false");
    }

    #[test]
    fn g4_missing_cases_at_l4_fails() {
        let dir = run_dir();
        let report = Gate::g4(Level::L4, dir.path(), true);
        assert!(!report.passed);
        assert_eq!(report.checks[0].2, "no behavioral cases");
    }

    #[test]
    fn g4_missing_cases_below_l4_is_not_run() {
        let dir = run_dir();
        let report = Gate::g4(Level::L3, dir.path(), true);
        assert!(report.passed);
        assert!(report.checks[0].2.starts_with(NOT_RUN_PREFIX));
        assert_eq!(report.not_run().len(), 1);
    }

    // ---- G5 ----------------------------------------------------------------

    fn write_trace(dir: &Path, trace: serde_json::Value) {
        fs::create_dir_all(dir.join("rebuilt")).expect("rebuilt");
        fs::write(dir.join("rebuilt/trace.json"), trace.to_string()).expect("trace");
    }

    #[test]
    fn g5_valid_trace_passes() {
        let dir = run_dir();
        let claim = claim(Grade::O);
        let mut ledger = Ledger::new();
        ledger.push(claim.clone());
        fs::create_dir_all(dir.path().join("rebuilt")).expect("rebuilt");
        fs::write(dir.path().join("rebuilt/out.bin"), b"emitted").expect("out");
        write_trace(
            dir.path(),
            json!({
                "claims_used": 1,
                "files": [{"path": "rebuilt/out.bin", "claims": [claim.id]}],
            }),
        );
        let report = Gate::g5(Level::L4, &ledger, dir.path());
        assert!(report.passed, "checks: {:?}", report.checks);
        assert_eq!(report.checks.len(), 4);
    }

    #[test]
    fn g5_unknown_claim_id_fails() {
        let dir = run_dir();
        let claim = claim(Grade::O);
        let mut ledger = Ledger::new();
        ledger.push(claim);
        fs::create_dir_all(dir.path().join("rebuilt")).expect("rebuilt");
        fs::write(dir.path().join("rebuilt/out.bin"), b"emitted").expect("out");
        write_trace(
            dir.path(),
            json!({
                "claims_used": 1,
                "files": [{"path": "rebuilt/out.bin", "claims": ["c-deadbeefdeadbeef"]}],
            }),
        );
        let report = Gate::g5(Level::L4, &ledger, dir.path());
        assert!(!report.passed);
        assert!(!report.checks[1].1);
        assert!(report.checks[1].2.contains("c-deadbeefdeadbeef"));
    }

    #[test]
    fn g5_absent_trace_is_not_run_at_l3_and_fails_at_l4() {
        let dir = run_dir();
        let ledger = Ledger::new();
        let l3 = Gate::g5(Level::L3, &ledger, dir.path());
        assert!(l3.passed);
        assert!(l3.checks[0].2.starts_with(NOT_RUN_PREFIX));

        let l4 = Gate::g5(Level::L4, &ledger, dir.path());
        assert!(!l4.passed);
        assert_eq!(l4.checks[0].2, "no emitted artifact");
    }

    // ---- level ladder ------------------------------------------------------

    #[test]
    fn run_applies_gates_by_level() {
        let dir = run_dir();
        let artifact = Hash::of_bytes(b"ladder");
        write_ledger(
            dir.path(),
            &[claim_with(
                Domain::Unknown,
                artifact.to_string(),
                "format",
                json!("elf"),
                Grade::O,
                vec![artifact.clone()],
                Method::new("rc-ingest", "0"),
                artifact.clone(),
            )],
        );

        let l1 = run(Level::L1, dir.path(), false).expect("l1");
        assert_eq!(l1.checks.len(), 3, "L1 runs G0 only");
        assert!(l1.passed);

        let l2 = run(Level::L2, dir.path(), false).expect("l2");
        assert_eq!(l2.checks.len(), 6, "L2 runs G0 and G1");
        assert!(l2.passed);

        let l3 = run(Level::L3, dir.path(), false).expect("l3");
        assert_eq!(l3.checks.len(), 7, "L3 adds G5 as not_run");
        assert!(l3.passed);
        assert_eq!(l3.not_run().len(), 1);
    }

    #[test]
    fn run_at_l4_applies_every_gate() {
        let dir = run_dir();
        let artifact = Hash::of_bytes(b"l4-ladder");
        let observed = claim_with(
            Domain::Unknown,
            artifact.to_string(),
            "format",
            json!("elf"),
            Grade::O,
            vec![artifact.clone()],
            Method::new("rc-ingest", "0"),
            artifact.clone(),
        );
        write_ledger(dir.path(), &[observed.clone()]);
        fs::create_dir_all(dir.path().join("artifacts")).expect("artifacts");
        fs::write(dir.path().join("artifacts").join(artifact.hex()), b"x").expect("artifact");
        fs::create_dir_all(dir.path().join("rebuilt")).expect("rebuilt");
        fs::write(dir.path().join("rebuilt/out.bin"), b"emitted").expect("out");
        write_trace(
            dir.path(),
            json!({
                "claims_used": 1,
                "files": [{"path": "rebuilt/out.bin", "claims": [observed.id]}],
            }),
        );
        write_cases(
            dir.path(),
            json!([{
                "name": "true-case",
                "argv": [binary("true")],
                "expect_exit": 0,
                "expect_stdout_sha256": empty_stdout_hash(),
            }]),
        );

        let report = run(Level::L4, dir.path(), true).expect("l4");
        assert!(report.passed, "checks: {:?}", report.checks);
        assert_eq!(report.checks.len(), 3 + 3 + 3 + 2 + 1 + 4);

        let without_exec = run(Level::L4, dir.path(), false).expect("l4 no exec");
        assert!(!without_exec.passed);
        assert!(
            without_exec
                .checks
                .iter()
                .any(|(id, passed, detail)| id == "G4.behavioral-cases"
                    && !passed
                    && detail == "allow_exec=false")
        );
    }

    #[test]
    fn report_serializes() {
        let mut ledger = Ledger::new();
        ledger.push(claim(Grade::O));
        let report = Gate::g0(&ledger);
        let json = report.to_json_pretty().unwrap();
        assert!(json.contains("\"passed\": true"));
        assert!(json.contains("G0.observed-evidence"));
        assert!(Gate::self_test());
    }
}
