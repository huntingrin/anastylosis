[中文](README.md) | English

# anastylosis (command name: `rc`)

**Take any black box apart, study it, and rebuild a copy you can verify.**

Written in **Rust**: it compiles to a single standalone executable — no runtime dependencies, no background service, no Python installation.

"Anastylosis" is an archaeology term: putting a collapsed temple back up using **its own stones**. You do not invent missing blocks — you mark them as missing, and every stone can be traced to where it came from. This tool applies the same discipline to web pages, programs, game packages, desktop apps, and image/video files: gather evidence first, rebuild second, verify last.

## What it is for

**1. A web page you want to understand, and then rebuild.**
You have a page with a good design, but no source — or only a pile of someone else's build output. `rc` fetches the page and records which scripts, styles, fonts and third-party components it uses (each with a citation), then writes a human-readable description plus an HTML report. After reading it you know how the page was put together, and you can write your own version from it.

**2. An old program you inherited without its source.**
The program still runs; whoever wrote it is gone. `rc` does not promise "source code restored". It answers more useful questions: what format is this, what language, which libraries does it link, which tell-tale strings does it contain, and how does it behave when run (only if you explicitly allow execution). Those facts go into an evidence ledger, so there is a record when something goes wrong.

**3. A game package you have to inventory.**
A client hands you a Unity / Unreal / Godot package and asks: which engine, how many assets, what kinds, where does the size go? `rc` returns an asset inventory and engine fingerprint instead of "it's a game".

**4. A video whose technical makeup you need to pin down.**
You have an MP4 and need checkable technical answers: container brand, duration, track count, per-track codec, fragmented or not, whether the header is at the front (faststart), and the creation time. With `--allow-exec` and ffprobe installed it also adds bitrate, frame rate and per-stream parameters. All of it goes into the evidence ledger, archivable and re-checkable. It will not tell you how a shot was produced, and it does no AI-generation attribution.

**5. An image you need to archive or check.**
For a PNG or JPEG it reports format, dimensions, bit depth and color type, progressive or not, animated or not, EXIF/ICC presence, and a rough quality estimate. Useful for asset inventory, compliance records and bulk screening. It does not judge how the image was generated and does not reverse-engineer generation parameters.

## How it differs from "one-click AI cloning"

Many tools advertise "give me a link, get a website back". The problem: you cannot tell how much of it is right, wrong parts cannot be checked, and the same input may produce a different answer next time.

anastylosis labels every claim with a confidence grade:

- **O (Observed)** — measured or fetched directly, e.g. "this file is 512 bytes" or "the response carries this header".
- **D (Derived)** — computed from observations by a fixed rule, e.g. "it is an ELF file, so it is a Linux/Unix program".
- **I (Inferred)** — a judgement with support but no certainty, e.g. "this page looks like a product detail page".
- **S (Speculative)** — a possibility, explicitly flagged as "do not rely on this", used to point at what to check next.

Claims are appended, in order, to an evidence ledger (`evidence.jsonl`). It is append-only: each claim records the tool, its version and an input hash, so anyone can re-check a claim later. `rc ledger diff <run-a> <run-b>` compares the ledger contents of two runs: it compares entries by (claim id, grade, value), so any mutated value is reported; duplicate claims that are identical in both runs cancel out, and only copies added to or removed from one side appear as deltas. Exit 0 means identical, 1 differences, 2 error.

Then one hard rule: **a rebuild without acceptance is not a rebuild.**

The tool runs a set of checks (G0 to G5), from "does every claim have a source" up to "can the rebuilt files be traced back to the evidence". A failing check fails; nothing passes because it "looks about right".

## Three steps

### 1. Install

You need a Rust toolchain (1.86 or newer). In the project directory:

```sh
cargo build --release
./target/release/rc --help
```

No background service, no daemon — just one executable after the build.

### 2. Probe first

`probe` looks but does not touch: it detects the format, guesses the target kind, and lists the checks it plans to run. It writes nothing.

```sh
rc probe path/to/sample.elf
```

```
Artifact   sample.elf   512 B   sha256:38440d57...
Format     ELF
Profile    unity
Evidence   O: 1  D: 1  I: 0  S: 0
Drivers    rc-driver-native, rc-driver-mock
Plan       2 probes · ~2 min · model calls: none
```

A few lines tell you what the file is, what it resembles, how many probes are planned and roughly how long they take. `probe` makes no model calls and costs nothing. For a URL target it only detects and plans — the body is not fetched, and the Artifact line reads `URL (not fetched)`.

### 3. Collect, then verify

```sh
rc run path/to/sample.elf --level L3 --yes --out ./out
rc gate ./out --level L3
```

`run` leaves four fixed things in `./out`: the evidence ledger `evidence.jsonl`, a readable description `spec.md`, an HTML report `report.html`, and the **G0 result** `gate-report.json` (sourcing and ledger integrity only). The content-addressed `artifacts/<hex>` store lives there too: for local targets it holds the analysed file, and for URL targets it also holds the fetched page, stylesheets, `/robots.txt` and referenced media bodies under their own sha256. For URL targets the page claims are re-keyed to the document hash, so their subject names the stored file; only the single `artifact.references` index claim keeps the URL-locator hash as its subject, because its job is to tie the locator to the children it pulled in. The full level checks are a separate step: `rc gate ./out --level L3` (any level from L0 to L4).

`gate` prints something like this:

```
PASS  G0.observed-evidence  2 observed claim(s) carry evidence
PASS  G0.derived-evidence   2 derived claim(s) carry evidence
PASS  G0.ledger-integrity   6 claim id(s) unique and non-empty
PASS  G1.id-reproducible    ...
PASS  G5.trace              not_run: no emitted artifact
GATE  PASS
```

To actually produce a rebuild draft, add `rc emit ./out --stack web` (or `rust`); the output lands in `out/rebuilt/`.

### It is also an MCP server

`rc` is a command-line tool and an MCP server at the same time, so Claude Code or Codex can call the same evidence and acceptance pipeline:

```sh
rc mcp                     # run the MCP server on stdio
claude mcp add rc -- "$PWD/target/release/rc" mcp
```

Once connected, the model can call `rc_probe`, `rc_run`, `rc_gate`, `rc_emit`, `rc_ledger_diff` and friends — but its results still go through the same acceptance checks. Being model-generated is not a free pass.

## What it can and cannot do today

"L" is the understanding level: the higher the number, the deeper the dig. Details in the next section.

| Target | Where it stands | What that means |
| --- | --- | --- |
| Web | **L3** | Fetches the page, records structure and styles, fingerprints the stack, optionally asks a model what the page is for; emits an offline web draft with a source trace. Web L4 needs real-browser behavioural capture, which is not shipped. |
| Native (ELF/PE/Mach-O) | **L3**, L4 local-only | Static parsing of imports, sections, strings, architecture and language; a fat Mach-O additionally yields `binary.universal` (slice count and slices), with scalar `binary.*` taken from one fixed primary slice. L4 behavioural replay runs the target only when you pass `--allow-exec`. |
| Game | **L2** | Unity/Unreal/Godot fingerprints plus archive entries and an asset inventory (path, size, sha256) — evidence, not a rebuild. No emit stack consumes `game.*`, so game reconstruction stops at L2. |
| Desktop | **L2** | Accepts `.app` directories, reads `Contents/Info.plist` and the `Contents/MacOS` executable, and reports plist identifier and version as `O` claims; Mach-O header facts are `app.macho.*`, and a fat binary additionally yields `app.macho.universal` (slice count, primary slice, slices). Support is macOS-shaped (Mach-O parser, bundle/plist layout); the driver is registered on every OS but accepts only Mach-O. There is no desktop emit stack (`--stack` is `web` or `rust`), so desktop reconstruction stops at L2. |
| Image / video | **L2 only** | Container and pixel/stream facts. Media reconstruction is deliberately not attempted. |

Execution has a single switch: `--allow-exec` on `run` and `gate`. On `run` it governs both the native behavioural smoke and the media driver's ffprobe/ffmpeg spawns. On `gate` it only governs replay of the `cases.json` behavioural cases and does not touch media tools. Without it nothing is executed; media records a claim marked skipped rather than pretending the probe ran.

Stated plainly, what it **cannot** do right now:

- **No provenance for video or images.** For video it can state container, codecs, duration and tracks; for images, format, dimensions and EXIF/ICC. Neither can tell you how the footage was shot or how the image was generated.
- **No web L4 without a browser.** No recording of real browser clicks, scrolling or network behaviour.
- **No GUI.** v1.x is a command line plus MCP, with no desktop UI.
- **Not a decompiler.** It produces a sourced structural draft, not readable source code.

## How it works

Three boxes, always in this order:

```
Forensics            Evidence ledger            Rebuild + acceptance
──────────────       ────────────────────       ────────────────────
five domains    →    every claim has a     →    emit rebuilt/ draft
web / native /       source and a grade          run G0–G5 checks
game / desktop /     (O/D/I/S), append-only      no pass, no result
image & video
```

**Five forensics domains**: web, native binaries, game packages, desktop apps, image and video. Each has its own set of probes (called "drivers" internally); they run independently and all report into the same ledger.

**The evidence ledger** is the single source of truth for the whole report. Every claim states who measured it, with which version, and from which input — so someone else can rerun the check.

**Rebuild + acceptance**: `emit` picks usable claims from the ledger and produces a draft; `gate` checks the draft for invented content and for traceability back to the ledger. G0 checks sourcing, G1 reproducibility, G2 derivation basis, G3 self-contradiction, G4 behavioural agreement (requires explicit permission to execute), G5 traceability of the output.

**Understanding levels L0–L4**, one line each:

- **L0**: hash, size, file header — first confirm what format this is.
- **L1**: L0 plus string fingerprints, to guess what it is roughly for.
- **L2**: the domain probes run and produce actual facts.
- **L3**: a rebuild draft can be produced from the evidence, and its sourcing is checked.
- **L4**: the strictest — cross-checks, contradiction checks and behavioural replay; running the target requires your explicit go-ahead.

## FAQ

**Is this an infringement risk?**
The tool is designed on clean-room lines: it records observable facts and structure, not copyrighted content itself; it does not bypass DRM, logins or paywalls; it deliberately does not make 1:1 copies of film or music, and media stops at L2. How you use it is your responsibility.

**Does it need the network?**
Almost never. Two cases only: fetching a web page (which is the forensics itself), and a model endpoint you explicitly configured. Everything else is offline, and the acceptance pipeline runs fine on a disconnected machine.

**Does it need a GPU?**
No. No local models, no training, an ordinary laptop is enough.

**What does it cost?**
Model calls are pay-per-use and only happen if you configure a key. Each target has a default $2 budget; exceeding it skips the optional model steps and notes that in the ledger, so it cannot run away. The run directory's `calls.jsonl` records every model-call attempt — successful, budget-skipped and failed alike; `probe` makes no model calls and writes no record.

## Status and license

- Version **1.0.0**. The test count is not fixed; the contract is `bash scripts/verify.sh` exiting 0, covering formatting, static checks, and end-to-end forensics and rebuild paths.
- Licensed under **Apache-2.0**, see [LICENSE](LICENSE).
- Currently a **private preview**: interfaces may change; trial use and feedback welcome.
- The only supported check: `bash scripts/verify.sh`.
