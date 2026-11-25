---
name: rc
description: Evidence-first reverse engineering over the rc MCP server. Use when the user asks how an artifact was made, whether it can be rebuilt, or points at a file, URL, binary, game package, or video.
---

# rc — evidence-first reverse engineering

`rc` is an MCP server (`2024-11-05`, stdio) whose tools emit evidence, never
conclusions. Claims carry a grade: `O` observed, `D` derived, `I` inferred,
`S` speculative.

## When to use

Use it when the user asks how something was made, whether it can be rebuilt, or
points at a local file, an http(s) URL, a binary, a game package, or a video.
Call `rc_probe` on that target instead of guessing.

## Standard flow

1. `rc_probe` first. Show the plan (`probes`, `est_usd`, `est_minutes`,
   `drivers`) and the estimated cost, then get the user's consent.
2. `rc_run` at the level they agreed to. Pass `allow_exec: true` only when the
   user explicitly agreed to execute the target.
3. Then `rc_claims` → `rc_emit` → `rc_gate`. Report claim grades alongside
   values; `spec.md` and `report.html` are projections, `evidence.jsonl` is the
   record.

## Three prohibitions

- Never treat `I`-grade claims as facts. Only `O` and `D` claims that carry
  evidence are established.
- Never bypass login, DRM, paywalls, or any other access control.
- Never exceed the model budget (check `rc_budget`) and never execute a target
  without `allow_exec: true`.

## Recovery

- If `rc_gate` fails, read the failing checks and fix the evidence, not the
  gate.
- Use `rc_ledger_diff` to see which claim ids were added, removed, or changed
  between two runs.
- Do not hand-edit `evidence.jsonl`; re-run the probe so new claims are
  content-addressed and graded.

See `reference.md` for the full tool list.
