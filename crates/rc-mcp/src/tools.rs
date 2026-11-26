//! The ten MCP tools exposed by rc-mcp.
//!
//! Every tool is a thin adapter over `rc-engine`, `rc-emit`, `rc-gate` and
//! `rc-core`. Tools return JSON values; the transport wraps them in MCP
//! `content` blocks. A tool failure is a normal value with `isError: true`,
//! never a JSON-RPC protocol error.

use anyhow::{Context, bail};
use rc_core::{Grade, Ledger, Level};
use rc_engine::{ProbeOutcome, RunOptions};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// MCP tool definitions, in advertised order.
pub fn definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "rc_probe",
            "description": "Classify a target and show the probe plan (drivers, probes, cost, time) without running it.",
            "inputSchema": schema(json!({
                "target": {"type": "string", "description": "Local path or http(s) URL."}
            }), &["target"]),
        }),
        json!({
            "name": "rc_run",
            "description": "Ingest a target, run drivers at the requested level, and write an evidence bundle.",
            "inputSchema": schema(json!({
                "target": {"type": "string", "description": "Local path or http(s) URL."},
                "level": {"type": "string", "enum": ["L0", "L1", "L2", "L3", "L4"], "default": "L2"},
                "out": {"type": "string", "description": "Output run directory (defaults to a temp dir)."},
                "allow_exec": {"type": "boolean", "default": false, "description": "Permit the behavioral smoke run at L3+. Never implied."}
            }), &["target"]),
        }),
        json!({
            "name": "rc_claims",
            "description": "List the claims in a run directory, optionally filtered by grade.",
            "inputSchema": schema(json!({
                "run_dir": {"type": "string", "description": "Directory produced by rc_run."},
                "grade": {"type": "string", "enum": ["O", "D", "I", "S"], "description": "Optional grade filter."}
            }), &["run_dir"]),
        }),
        json!({
            "name": "rc_spec",
            "description": "Return the spec.md text for a run directory.",
            "inputSchema": schema(json!({
                "run_dir": {"type": "string", "description": "Directory produced by rc_run."}
            }), &["run_dir"]),
        }),
        json!({
            "name": "rc_emit",
            "description": "Emit a new artifact set from a run directory (Ring 2).",
            "inputSchema": schema(json!({
                "run_dir": {"type": "string", "description": "Directory produced by rc_run."},
                "stack": {"type": "string", "enum": ["web", "rust"]}
            }), &["run_dir", "stack"]),
        }),
        json!({
            "name": "rc_gate",
            "description": "Apply the gate for the requested level to a run directory.",
            "inputSchema": schema(json!({
                "run_dir": {"type": "string", "description": "Directory produced by rc_run."},
                "level": {"type": "string", "enum": ["L0", "L1", "L2", "L3", "L4"], "default": "L2"},
                "allow_exec": {"type": "boolean", "default": false}
            }), &["run_dir"]),
        }),
        json!({
            "name": "rc_report",
            "description": "Return a short summary of a run, or the path to its HTML report.",
            "inputSchema": schema(json!({
                "run_dir": {"type": "string", "description": "Directory produced by rc_run."},
                "format": {"type": "string", "enum": ["summary", "html"], "default": "summary"}
            }), &["run_dir"]),
        }),
        json!({
            "name": "rc_ledger_diff",
            "description": "Diff two run directories by claim identity, returning added, removed and changed claim ids. Claims are compared by (subject, predicate) and grade/value content, so duplicates and in-place mutations are reported.",
            "inputSchema": schema(json!({
                "run_a": {"type": "string", "description": "Baseline run directory."},
                "run_b": {"type": "string", "description": "Comparison run directory."}
            }), &["run_a", "run_b"]),
        }),
        json!({
            "name": "rc_budget",
            "description": "Report the model budget from the rc-models environment and, if given, a run's spent USD.",
            "inputSchema": schema(json!({
                "run_dir": {"type": "string", "description": "Optional run directory containing calls.jsonl."}
            }), &[]),
        }),
        json!({
            "name": "rc_drivers",
            "description": "List installed drivers with what they accept and their status.",
            "inputSchema": schema(json!({}), &[]),
        }),
    ]
}

fn schema(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
    })
}

/// Dispatch one `tools/call` request.
pub fn call(params: &Value) -> anyhow::Result<Value> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .context("tools/call is missing a tool name")?;
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    dispatch(name, &arguments)
}

fn dispatch(name: &str, args: &Value) -> anyhow::Result<Value> {
    #[cfg(test)]
    if name == "__panic" {
        panic!("intentional test panic");
    }

    match name {
        "rc_probe" => rc_probe(args),
        "rc_run" => rc_run(args),
        "rc_claims" => rc_claims(args),
        "rc_spec" => rc_spec(args),
        "rc_emit" => rc_emit(args),
        "rc_gate" => rc_gate(args),
        "rc_report" => rc_report(args),
        "rc_ledger_diff" => rc_ledger_diff(args),
        "rc_budget" => rc_budget(args),
        "rc_drivers" => rc_drivers(),
        other => bail!("unknown tool {other:?}"),
    }
}

fn rc_probe(args: &Value) -> anyhow::Result<Value> {
    let target = arg_str(args, "target")?;
    let ProbeOutcome {
        graph,
        plan,
        counts,
        drivers,
    } = rc_engine::probe(target)?;

    let nodes: Vec<Value> = graph
        .nodes
        .iter()
        .map(|node| {
            json!({
                "hash": node.artifact.hash,
                "uri": node.artifact.uri,
                "size": node.artifact.size,
                "format": node.artifact.format.as_str(),
                "detect": node.detect.as_str(),
            })
        })
        .collect();
    let total: usize = counts.iter().sum();

    Ok(json!({
        "target": target,
        "graph": {
            "root": graph.root,
            "nodes": nodes,
            "edges": graph.edges.len(),
            "claims": graph.claims.len(),
        },
        "plan": {
            "drivers": plan.drivers,
            "probes": plan.probes,
            "est_minutes": plan.est_minutes,
            "notes": plan.notes,
        },
        "counts": {"o": counts[0], "d": counts[1], "i": counts[2], "s": counts[3], "total": total},
        "drivers": drivers,
    }))
}

fn rc_run(args: &Value) -> anyhow::Result<Value> {
    let target = arg_str(args, "target")?.to_string();
    let level = level_arg(args)?;
    let allow_exec = arg_bool(args, "allow_exec");
    let out = match args.get("out").and_then(Value::as_str) {
        Some(raw) => PathBuf::from(raw),
        None => default_run_dir(),
    };

    let outcome = rc_engine::run(&RunOptions {
        target,
        level,
        out: out.clone(),
        allow_exec,
    })?;

    Ok(json!({
        "run_dir": out.to_string_lossy(),
        "level": level.as_str(),
        "claims": outcome.claims,
        "gate": {"passed": outcome.gate.passed, "checks": outcome.gate.checks},
        "warnings": outcome.warnings,
    }))
}

fn rc_claims(args: &Value) -> anyhow::Result<Value> {
    let dir = run_dir(args, "run_dir")?;
    let ledger = load_ledger(&dir)?;
    let filter = match args.get("grade").and_then(Value::as_str) {
        Some(raw) => Some(parse_grade(raw)?),
        None => None,
    };

    let claims: Vec<Value> = ledger
        .claims()
        .iter()
        .filter(|claim| filter.is_none_or(|grade| claim.grade == grade))
        .map(|claim| {
            json!({
                "id": claim.id,
                "predicate": claim.predicate,
                "grade": claim.grade.as_str(),
                "value": claim.value,
            })
        })
        .collect();

    Ok(json!(claims))
}

fn rc_spec(args: &Value) -> anyhow::Result<Value> {
    let dir = run_dir(args, "run_dir")?;
    let path = dir.join("spec.md");
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("spec.md is missing in {}", dir.display()))?;
    Ok(Value::String(text))
}

fn rc_emit(args: &Value) -> anyhow::Result<Value> {
    let dir = run_dir(args, "run_dir")?;
    let stack = match arg_str(args, "stack")? {
        "web" => rc_emit::Stack::Web,
        "rust" => rc_emit::Stack::Rust,
        other => bail!("unknown stack {other:?}: expected web or rust"),
    };
    let report = rc_emit::emit(&dir, stack)?;
    Ok(json!({"files": report.files, "claims_used": report.claims_used}))
}

fn rc_gate(args: &Value) -> anyhow::Result<Value> {
    let dir = run_dir(args, "run_dir")?;
    let level = level_arg(args)?;
    let report = rc_gate::run(level, &dir, arg_bool(args, "allow_exec"))?;
    Ok(serde_json::to_value(&report)?)
}

fn rc_report(args: &Value) -> anyhow::Result<Value> {
    let dir = run_dir(args, "run_dir")?;
    let format = args
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or("summary");

    match format {
        "summary" => {
            let ledger = load_ledger(&dir)?;
            let gate = rc_gate::Gate::g0(&ledger);
            let text = format!(
                "run: {}\nclaims: {}\ngrades: O {} · D {} · I {} · S {}\ngate G0: {}\n",
                dir.display(),
                ledger.len(),
                ledger.count(Grade::O),
                ledger.count(Grade::D),
                ledger.count(Grade::I),
                ledger.count(Grade::S),
                if gate.passed { "PASS" } else { "FAIL" },
            );
            Ok(Value::String(text))
        }
        "html" => {
            let path = dir.join("report.html");
            if !path.is_file() {
                bail!("report.html is missing in {}", dir.display());
            }
            Ok(json!({"format": "html", "path": path.to_string_lossy()}))
        }
        other => bail!("unknown format {other:?}: expected summary or html"),
    }
}

fn rc_ledger_diff(args: &Value) -> anyhow::Result<Value> {
    let a_dir = run_dir(args, "run_a")?;
    let b_dir = run_dir(args, "run_b")?;
    let a = load_ledger(&a_dir)?;
    let b = load_ledger(&b_dir)?;

    let diff = a.diff(&b);
    Ok(json!({
        "added": diff.added.iter().map(|claim| claim.id.clone()).collect::<Vec<_>>(),
        "removed": diff.removed.iter().map(|claim| claim.id.clone()).collect::<Vec<_>>(),
        "changed": diff.changed.iter().map(|claim| claim.after.clone()).collect::<Vec<_>>(),
    }))
}

fn rc_budget(args: &Value) -> anyhow::Result<Value> {
    let per_target = env_usd("RC_MODEL_BUDGET_USD").unwrap_or(2.0);
    let configured = std::env::var("RC_MODEL_API_KEY")
        .map(|key| !key.trim().is_empty())
        .unwrap_or(false);
    let spent = match args.get("run_dir").and_then(Value::as_str) {
        Some(raw) => spent_from_calls(Path::new(raw)),
        None => 0.0,
    };

    Ok(json!({
        "configured": configured,
        "spent_usd": round_usd(spent),
        "remaining_usd": round_usd((per_target - spent).max(0.0)),
        "per_target_usd": round_usd(per_target),
    }))
}

fn rc_drivers() -> anyhow::Result<Value> {
    let rows: Vec<Value> = rc_engine::driver_status()
        .into_iter()
        .map(|(id, accepts, status)| json!({"id": id, "accepts": accepts, "status": status}))
        .collect();
    Ok(json!(rows))
}

fn arg_str<'a>(args: &'a Value, key: &str) -> anyhow::Result<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("missing string argument `{key}`"))
}

fn arg_bool(args: &Value, key: &str) -> bool {
    args.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn run_dir(args: &Value, key: &str) -> anyhow::Result<PathBuf> {
    Ok(PathBuf::from(arg_str(args, key)?))
}

fn level_arg(args: &Value) -> anyhow::Result<Level> {
    let raw = args.get("level").and_then(Value::as_str).unwrap_or("L2");
    raw.parse::<Level>()
        .map_err(|error| anyhow::anyhow!("{error}"))
}

fn parse_grade(raw: &str) -> anyhow::Result<Grade> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "O" => Ok(Grade::O),
        "D" => Ok(Grade::D),
        "I" => Ok(Grade::I),
        "S" => Ok(Grade::S),
        other => bail!("unknown grade {other:?}: expected O, D, I or S"),
    }
}

fn load_ledger(dir: &Path) -> anyhow::Result<Ledger> {
    Ledger::load(dir.join("evidence.jsonl"))
        .with_context(|| format!("cannot load evidence from {}", dir.display()))
}

fn spent_from_calls(dir: &Path) -> f64 {
    let Ok(text) = std::fs::read_to_string(dir.join("calls.jsonl")) else {
        return 0.0;
    };
    text.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter_map(|value| value.get("usd").and_then(Value::as_f64))
        .sum()
}

fn env_usd(key: &str) -> Option<f64> {
    std::env::var(key)
        .ok()
        .and_then(|raw| raw.trim().parse::<f64>().ok())
        .filter(|usd| usd.is_finite() && *usd >= 0.0)
}

fn round_usd(value: f64) -> f64 {
    (value * 1_000_000.0).round() / 1_000_000.0
}

fn default_run_dir() -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    std::env::temp_dir().join(format!("rc-mcp-run-{}-{stamp}", std::process::id()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::{Claim, Domain, Hash, Method};

    fn claim(value: &str, grade: Grade) -> Claim {
        Claim::new(
            Domain::Unknown,
            "subject",
            "predicate",
            json!({"v": value}),
            grade,
            Vec::new(),
            Method::new("test", "0"),
            Hash::of_bytes(b"mcp-diff"),
        )
    }

    fn write(dir: &Path, claims: &[Claim]) {
        let text: String = claims
            .iter()
            .map(|claim| format!("{}\n", serde_json::to_string(claim).unwrap()))
            .collect();
        std::fs::write(dir.join("evidence.jsonl"), text).unwrap();
    }

    #[test]
    fn rc_ledger_diff_keeps_shape_and_reports_value_mutation() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let base = claim("one", Grade::I);
        let extra = claim("two", Grade::I);
        write(a.path(), std::slice::from_ref(&base));

        // Value mutated in place: the id is stale but content differs.
        let mut mutated = base.clone();
        mutated.value = json!({"v": "two"});
        write(b.path(), &[mutated, extra.clone()]);

        let out = rc_ledger_diff(&json!({"run_a": a.path(), "run_b": b.path()})).unwrap();

        assert_eq!(out["added"], json!([extra.id]));
        assert_eq!(out["removed"], json!([]));
        assert_eq!(out["changed"], json!([base.id]));
        assert!(out["added"].is_array());
        assert!(out["removed"].is_array());
        assert!(out["changed"].is_array());
    }
}
