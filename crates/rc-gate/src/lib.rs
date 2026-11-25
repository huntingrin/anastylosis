//! rc-gate: gates over an evidence ledger.
//!
//! M0 implements G0 only: every observed (O) or derived (D) claim must carry
//! at least one evidence hash. Inferred (I) and speculative (S) claims are
//! exempt. G1-G5 are documented in `docs/SPEC.md` but not implemented here.

use rc_core::{Grade, Ledger, Level};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

/// A gate result. Each check is `(name, passed, detail)`; JSON serializes it
/// as a three-element array, which is the frozen M0 shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateReport {
    pub passed: bool,
    pub checks: Vec<(String, bool, String)>,
}

impl GateReport {
    pub fn failing(&self) -> Vec<&(String, bool, String)> {
        self.checks
            .iter()
            .filter(|(_, passed, _)| !passed)
            .collect()
    }

    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

pub struct Gate;

/// Load the ledger in `run_dir` and apply the highest gate available at
/// `level`. L0-L2 run G0; L3/L4 are frozen stubs that fail loudly until their
/// gates land.
pub fn run(level: Level, run_dir: &Path, _allow_exec: bool) -> anyhow::Result<GateReport> {
    match level {
        Level::L0 | Level::L1 | Level::L2 => {
            let ledger = Ledger::load(run_dir.join("evidence.jsonl"))?;
            Ok(Gate::g0(&ledger))
        }
        Level::L3 => anyhow::bail!("G3 not implemented in this build step"),
        Level::L4 => anyhow::bail!("G4 not implemented in this build step"),
    }
}

impl Gate {
    /// G0: observed and derived claims must carry evidence.
    pub fn g0(ledger: &Ledger) -> GateReport {
        let mut checks: Vec<(String, bool, String)> = Vec::new();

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

    /// G1-G5 are frozen as failing stubs: later waves replace them with real
    /// checks. A failing stub is safer than a missing gate.
    pub fn g1(_ledger: &Ledger) -> GateReport {
        not_implemented("G1")
    }

    pub fn g2(_ledger: &Ledger) -> GateReport {
        not_implemented("G2")
    }

    pub fn g3(_ledger: &Ledger) -> GateReport {
        not_implemented("G3")
    }

    pub fn g4(_ledger: &Ledger) -> GateReport {
        not_implemented("G4")
    }

    pub fn g5(_ledger: &Ledger) -> GateReport {
        not_implemented("G5")
    }

    /// Self-test used by `rc doctor`: a bad O claim must fail, a bare I claim
    /// must pass.
    pub fn self_test() -> bool {
        use rc_core::{Claim, Domain, Hash, Method};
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

fn not_implemented(gate: &str) -> GateReport {
    GateReport {
        passed: false,
        checks: vec![(
            gate.to_string(),
            false,
            "not implemented in this build step".to_string(),
        )],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::{Claim, Domain, Hash, Method};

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
            serde_json::json!("v"),
            grade,
            evidence,
            Method::new("test", "0"),
            hash,
        )
    }

    #[test]
    fn rejects_observed_claim_without_evidence() {
        let hash = Hash::of_bytes(b"gate");
        let claim = Claim::new(
            Domain::Unknown,
            hash.to_string(),
            "gate.test",
            serde_json::json!("v"),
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
            serde_json::json!("v"),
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

    #[test]
    fn unfinished_gates_are_failing_stubs() {
        let ledger = Ledger::new();
        for (name, report) in [
            ("G1", Gate::g1(&ledger)),
            ("G2", Gate::g2(&ledger)),
            ("G3", Gate::g3(&ledger)),
            ("G4", Gate::g4(&ledger)),
            ("G5", Gate::g5(&ledger)),
        ] {
            assert!(!report.passed, "{name} must not pass");
            assert_eq!(report.checks.len(), 1);
            assert_eq!(report.checks[0].0, name);
            assert!(!report.checks[0].1);
            assert!(report.checks[0].2.contains("not implemented"));
        }
    }

    #[test]
    fn run_gates_by_level_and_loads_the_ledger() {
        let dir = std::env::temp_dir().join(format!("rc-gate-run-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut ledger = Ledger::new();
        ledger.push(claim(Grade::O));
        ledger.write_jsonl(dir.join("evidence.jsonl")).unwrap();

        let g0 = run(Level::L2, &dir, false).expect("G0 runs");
        assert!(g0.passed);
        let error = run(Level::L3, &dir, false).expect_err("G3 is a stub");
        assert!(error.to_string().contains("G3 not implemented"));

        std::fs::remove_dir_all(&dir).ok();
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
