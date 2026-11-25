# rc tool reference

All tools are called through MCP `tools/call`. Arguments are JSON objects; a
tool failure returns `isError: true` with a short message.

| Tool | Arguments (one line) | Returns |
| --- | --- | --- |
| `rc_probe` | `{target: string}` | Graph summary, probe plan (drivers, probes, est_usd, est_minutes), grade counts, driver ids. |
| `rc_run` | `{target: string, level?: "L0".."L4" = "L2", out?: string, allow_exec?: bool = false}` | `{run_dir, level, claims, gate, warnings}`. |
| `rc_claims` | `{run_dir: string, grade?: "O"\|"D"\|"I"\|"S"}` | Array of `{id, predicate, grade, value}`. |
| `rc_spec` | `{run_dir: string}` | Text of `spec.md` (error if missing). |
| `rc_emit` | `{run_dir: string, stack: "web"\|"rust"}` | `{files, claims_used}`. |
| `rc_gate` | `{run_dir: string, level?: "L0".."L4" = "L2", allow_exec?: bool = false}` | `{passed, checks}`. |
| `rc_report` | `{run_dir: string, format?: "summary"\|"html" = "summary"}` | Summary text, or `{format:"html", path}`. |
| `rc_ledger_diff` | `{run_a: string, run_b: string}` | `{added, removed, changed}` claim ids. |
| `rc_budget` | `{run_dir?: string}` | `{configured, spent_usd, remaining_usd, per_target_usd}`. |
| `rc_drivers` | `{}` | Array of `{id, accepts, status}` (6 installed drivers). |

Notes:

- `level` accepts `L0`–`L4` case-insensitively; it defaults to `L2`.
- `allow_exec` defaults to `false` and is only honored at `L3`/`L4`.
- `rc_budget` reads `RC_MODEL_BUDGET_USD` (default `2.0`) and
  `RC_MODEL_API_KEY`; with `run_dir` it sums `calls.jsonl` for spend.
