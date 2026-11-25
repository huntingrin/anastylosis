# SPEC — the evidence schema (M0)

This document freezes the M0 schema. Tools **only emit evidence, never
conclusions**. A tool reports what it observed, what it derived from that
observation, and what it merely guessed. Conclusions are for humans and for
`spec.md`; they are never stored as facts.

- Toolchain: `rustc 1.86.0 (05f9846f8 2025-03-31)`, `cargo 1.86.0`.
- Edition: **2024** (requires Rust >= 1.85).
- Executable: `rc`. Crates: `rc-core`, `rc-ingest`, `rc-probe`, `rc-engine`,
  `rc-gate`, `rc-emit`, `rc-mcp`, `rc-models`, `rc-cli`, and the six
  `rc-driver-*` crates.
- Everything is synchronous. Network access is limited to `rc-driver-web`
  fetches and to an explicitly configured model client.

## 1. Grades

| Grade | Name | Meaning | Evidence required |
| ----- | ---- | ------- | ----------------- |
| `O` | observed | Directly measured from bytes (magic, hash, size). | yes |
| `D` | derived | Computed from observations by a deterministic, non-model probe or rule. | yes |
| `I` | inferred | A model or heuristic interpretation not independently re-observed. | no |
| `S` | speculative | Low-confidence guess, kept only to be contradicted. | no |

Promotion rules:

- `I -> D` requires a **non-model probe** that independently re-observes the
  fact. A language model re-stating its own inference never promotes it.
- `D -> O` requires removing the derivation step: the fact must be directly
  measurable from the artifact.
- `S` may only move to `I` or be dropped. Demotion is always allowed.
- A claim without evidence may exist only at `I` or `S`.

Grades serialize lowercase (`"o"`, `"d"`, `"i"`, `"s"`); the CLI prints the
letters `O`, `D`, `I`, `S`.

## 2. Claim schema

```json
{
  "id": "c-0123456789abcdef",
  "domain": "media",
  "subject": "sha256:<hex>",
  "predicate": "format",
  "value": { "format": "mp4", "by": "magic-bytes" },
  "grade": "o",
  "evidence": ["sha256:<hex>"],
  "counter": [],
  "method": { "tool": "rc-ingest", "version": "0.1.0", "params": {} },
  "inputs_hash": "sha256:<hex>",
  "created_at": "2026-11-25T00:00:00Z"
}
```

- `id` is content-derived (domain, subject, predicate, value, grade, tool,
  version). Re-running an identical probe yields the same id; the ledger
  dedupes by id.
- `domain` is one of `web`, `native`, `media`, `game`, `desktop`, `unknown`.
- `subject` is normally an artifact hash. `inputs_hash` is the hash of the
  bytes the tool actually consumed, allowing re-derivation.
- `evidence` holds content hashes that support the claim; `counter` holds
  hashes that contradict it. Both are `sha256:<64 hex>`.
- `method` records tool, version and parameters; a claim is only reproducible
  if all three are known.

## 3. Ledger

- Append-only. `push` dedupes by claim id; existing claims are never edited.
- On disk: `evidence.jsonl`, one compact JSON object per line, in insertion
  order.
- `Ledger::write_jsonl` / `Ledger::load` are the only persistence paths.
- Artifacts are content-addressed under `<out>/artifacts/<hex>`; the file name
  is the digest without the `sha256:` prefix.

## 4. Format sniff table (L0)

Sniffed from the first bytes, in this exact order:

| Order | Bytes | Format |
| ----- | ----- | ------ |
| 1 | `PK\x03\x04` | `zip` (upgraded to `apk` if `AndroidManifest.xml` appears in the 256 KiB window) |
| 2 | `\x7fELF` | `elf` |
| 3 | `MZ` | `pe` |
| 4 | `\xcf\xfa\xed\xfe` or `\xca\xfe\xba\xbe` | `macho` |
| 5 | `bytes[4..8] == "ftyp"` | `mp4` |
| 6 | `\x89PNG\r\n\x1a\n` | `png` |
| 7 | `\xff\xd8\xff` | `jpeg` |
| 8 | `%PDF` | `pdf` |
| 9 | valid UTF-8 | `text` |
| 10 | otherwise | `unknown` |

An empty file is `unknown`, not `text`.

## 5. L1 fingerprints

Scan the first 256 KiB for needles; each hit produces a `D`-grade claim with
predicate `profile.fingerprint` and value `{profile, needle}`.

| Needle | Profile |
| ------ | ------- |
| `UnityPlayer` | `unity` |
| `il2cpp` | `unity` |
| `libunity.so` | `unity` |
| `AndroidManifest.xml` | `android` |
| `package.json` | `node-project` |
| `Cargo.toml` | `rust-project` |
| `ftypmp4` | `mp4-container` |

## 6. TargetGraph

```
TargetGraph { root: Hash, nodes: Vec<TargetNode>, edges: Vec<Edge>, claims: Vec<Claim> }
TargetNode  { artifact: Artifact, driver: Option<String>, detect: Grade, profile: Vec<String> }
Edge        { from: Hash, to: Hash, relation: String }
```

Rules:

- `root` is always present in `nodes`; it is depth 0.
- **Depth limit 4** by default (`Ingest::depth_limit`). `attach` refuses a
  child that would land below the limit.
- **Hash dedupe**: a node is identified by its artifact hash; inserting the
  same hash twice returns `false` and changes nothing.
- **Unclaimed nodes are legal.** M0 does not enumerate archive entries (no zip
  crate), so a ZIP/APK graph may contain only its root. The child-node and
  edge machinery exists so M1 can fill it without a schema change.
- URLs are not fetched in M0. They produce one `I`-grade `target.web` claim, a
  `web` profile, `detect: I`, and `driver: rc-driver-web`. The probe planner
  notes that the driver is not installed and plans zero probes.
- `claims` on the graph is the evidence produced during classification. It is
  not part of the identity of the graph.

## 7. Driver contract

```rust
trait Driver {
    fn id(&self) -> &'static str;
    fn accepts(&self, artifact: &Artifact) -> bool;
    fn probe(&self, artifact: &Artifact) -> Vec<Claim>;
}
```

- `id` is stable and namespaced (`rc-driver-web`, `rc-driver-mock`, ...).
- `accepts` must be cheap and must not read the artifact.
- `probe` is pure with respect to the artifact: same bytes, same claims.
  Every claim it emits carries the driver in `method`.
- Drivers may emit `O`/`D` only for facts they actually measured or derived.
  Model-based interpretation is `I`/`S`.
- Drivers never write files and never mutate the ledger. Only
  `rc-driver-web` performs bounded network fetches. The caller owns
  persistence.

The M0 mock driver accepts every artifact and emits exactly three claims: one
`O` (format observed), one `D` (size bucket), one `I` (guessed purpose).

## 8. Gates

| Gate | Question | Implemented |
| ---- | -------- | ----------- |
| **G0** | Do all `O`/`D` claims carry evidence, and are ids unique? | yes — L0+ |
| G1 | Are claims reproducible from `method` + `inputs_hash`? | yes — L2+ |
| G2 | Do derived claims cite non-model evidence that resolves? | yes — L4 only |
| G3 | Do observed claims contradict each other or their counters? | yes — L4 only |
| G4 | Do behavioral cases match exit code + stdout hash? | yes — L4 only, `--allow-exec` required |
| G5 | Is the emitted artifact traceable into the ledger? | yes — L3 reports `not_run`, L4 enforces |

Level ladder: `L0`/`L1` run G0; `L2` adds G1; `L3` adds G5 (missing
`rebuilt/trace.json` is `not_run:` rather than a failure); `L4` adds G2, G3
and G4. G4 never spawns anything unless the caller passes `allow_exec`.

G0 output (`gate-report.json`):

```json
{
  "passed": true,
  "checks": [
    ["G0.observed-evidence", true, "..."],
    ["G0.derived-evidence", true, "..."],
    ["G0.ledger-integrity", true, "..."]
  ]
}
```

`I` and `S` claims are exempt from the evidence requirement, but still subject
to id integrity.

## 9. Spec and report

- `spec.md` is a **projection** of the ledger: nodes grouped by subject,
  assets listed by hash, behaviors listed as cases. It is never authoritative;
  deleting it loses nothing.
- `report.html` is a self-contained view of the same ledger plus the G0 result.
  No scripts, no external assets.
- `rc run` writes exactly four files: `evidence.jsonl`, `spec.md`,
  `report.html`, `gate-report.json`, plus the content-addressed artifact store.

## 10. Level semantics

| Level | Meaning |
| ----- | ------- |
| L0 | Hash, size, magic-byte format. |
| L1 | L0 + string fingerprints and profile hints. |
| L2 | L1 + driver probes (all six drivers). |
| L3 | Ring 2 for understanding: `rc emit` scaffolds `rebuilt/`; G5 traces it or reports `not_run`. |
| L4 | G2-G4 enforce evidence resolution, contradiction checks and behavioral replay; native targets may be executed only with `--allow-exec`. |

## 11. Behavioral smoke case (L3/L4)

When `rc run` is called at `--level L3` or `L4` **and** `--allow-exec` is
passed **and** the root artifact is ELF/PE/Mach-O, the engine runs the target
with no arguments, empty stdin, a temporary working directory and a 10 s
watchdog. It records three observed claims:

- `behavior.exit` — `{ "code": <i32> }`
- `behavior.stdout.sha256` — `{ "sha256": "sha256:<hex>", "bytes": <n> }`
- `behavior.stderr.sha256` — `{ "sha256": "sha256:<hex>", "bytes": <n> }`

and appends one behavior case to the spec:

```json
{ "name": "smoke-noargs", "argv": [], "stdin_hash": "sha256:<hex>",
  "expect_exit": 0, "expect_stdout_sha256": "sha256:<hex>" }
```

Without `--allow-exec` nothing is executed. If the process cannot start (or
times out), the engine records an `I` claim `behavior.error` and continues; a
failed smoke never fails the run.

At L4, G3 enforces claim value agreement and rejects counter-evidence that is
also asserted as observed. G4 replays the recorded behavioral cases and
requires the exit code and stdout hash to match; it executes the target only
when `--allow-exec` is passed.
