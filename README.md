# anastylosis (`rc`)

anastylosis reconstructs an understanding of an artifact from evidence, the
way archaeologists reassemble a monument from its own stones. It never invents
what the evidence does not support. Point `rc` at a file, a URL, a binary, a
game package or a macOS app and it produces graded claims (`O` observed, `D`
derived, `I` inferred, `S` speculative), an append-only `evidence.jsonl`, and a
human-readable `spec.md` plus `report.html`. Ring 2 can then emit a new
artifact from those claims and gate it against the ledger.

## Honest ceiling (v1.0)

| Domain | Ceiling | What that means |
| ------ | ------- | --------------- |
| Web | **L3** | Fetch + DOM/CSS facts + stack fingerprints; optional VLM page purpose; offline web scaffold emission and G5 trace. Web L4 needs browser behavioral capture (a Playwright-class sidecar), which is not shipped. |
| Native (ELF/PE/Mach-O) | **L3**, L4 is local-only | Static parse (imports, sections, strings, arch, language). L4 behavioral replay executes the target on the host, only with `--allow-exec`. |
| Game | **L2 + asset L3** | Unity/Unreal/Godot fingerprints and asset inventory. Full L4 game reconstruction is future work. |
| Desktop (macOS) | **L3** | Bundles, plists, frameworks, signing. Behavioral L4 is future work. |
| Image / video | **L2 only** | Container and pixel/stream facts. There is deliberately no L4 media reconstruction. |

The Rust stack emits an evidence-cited scaffold from binary claims; it is not a
source decompiler, and there is no source-domain driver.

## Install

```sh
cargo build --release
./target/release/rc --help
```

Requires a stable Rust toolchain (edition 2024, rustc >= 1.85): no async, no daemon.

## Quick start

```sh
rc probe crates/rc-cli/tests/fixtures/sample.elf
rc run  crates/rc-cli/tests/fixtures/sample.mp4 --level L2 --yes --out ./out
cp -R crates/rc-cli/tests/fixtures/run-web ./out-web   # offline web ledger
rc emit ./out-web --stack web
rc gate ./out-web --level L3
rc drivers
rc doctor
rc mcp                # MCP server on stdio
rc ledger show ./out
```

`rc probe` (detect, plan, no side effects):

```
Artifact   sample.elf   512 B   sha256:38440d57...
Format     ELF
Profile    unity
Evidence   O: 1  D: 1  I: 0  S: 0
Drivers    rc-driver-native, rc-driver-mock
Plan       2 probes · est. $0.04 · ~2 min
```

`rc run` (ingest -> drivers -> ledger -> spec/report):

```
evidence    out/evidence.jsonl
spec        out/spec.md
report      out/report.html
gate-report out/gate-report.json
G0          PASS (11 claims)
```

`rc emit` (Ring 2; deterministic, offline):

```
emitted     README.md
emitted     index.html
emitted     styles.css
emitted     trace.json
claims used 8
```

`rc gate` (level ladder):

```
PASS  G0.observed-evidence   7 observed claim(s) carry evidence
...
PASS  G5.trace               not_run: no emitted artifact
GATE  PASS
```

Gate levels: L0/L1 -> G0; L2 -> +G1; L3 -> +G5 (`not_run` allowed before an
emit); L4 -> G2-G5, with G4 requiring `--allow-exec`.

## Model configuration

Only the web driver uses a model, and only when a key is present. Every
attempt is budgeted and recorded; failure degrades to an `I` claim and never
fails the probe.

| Variable | Default | Meaning |
| -------- | ------- | ------- |
| `RC_MODEL_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible endpoint |
| `RC_MODEL_API_KEY` | unset | Enables model calls; unset disables them |
| `RC_MODEL_DEFAULT` | `gpt-4o-mini` | Default model |
| `RC_MODEL_CHEAP` | same as default | Model used for image description |
| `RC_MODEL_BUDGET_USD` | `2.0` | Per-target budget; exceeding it emits `page.purpose.skipped` |

Media and desktop VLM enrichment are deliberately extension points, not
shipped behaviour.

## MCP and skill

```sh
claude mcp add rc -- "$PWD/target/release/rc" mcp
cp -R skill/rc ~/.claude/skills/rc
```

The MCP server speaks newline-delimited JSON-RPC 2.0 (MCP `2024-11-05`) and
exposes `rc_probe`, `rc_run`, `rc_claims`, `rc_spec`, `rc_emit`, `rc_gate`,
`rc_report`, `rc_ledger_diff`, `rc_budget` and `rc_drivers`.

## Architecture

```
rc-core      grades, claims, ledger, spec, Level
rc-ingest    L0/L1 sniffing, target graph
rc-probe     Driver trait, registry, probe plan
rc-engine    probe/run pipeline, behavioral smoke, report
rc-gate      G0-G5 over the ledger and run dir
rc-emit      Ring 2 scaffolds + trace.json
rc-mcp       MCP stdio server
rc-models    synchronous model client + budget
rc-cli       `rc` argument parser and printer
6 drivers    web, native, media, game, desktop, mock
```

Ring 1 is `ingest -> evidence -> spec -> report` for every domain. Ring 2 is
`emit -> gate` and only starts from a graded ledger.

## Non-goals

- No DRM, login or paywall bypass.
- No 1:1 clone of copyrighted footage or code; media has no L4.
- No GUI in v1.x.
- No async runtime and no daemon.
- Network is used only by the web driver and by an explicitly configured
  model client.

## Verify

```sh
bash scripts/verify.sh
```

That is the only supported check. It runs fmt, clippy, the workspace tests,
Ring 1 probe/run paths, and a fully offline Ring 2 emit/gate/re-emit cycle that
proves byte-identical `rebuilt/` output.
