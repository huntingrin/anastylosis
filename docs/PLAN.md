# PLAN — anastylosis (condensed)

Anastylosis reconstructs an understanding of an artifact from evidence, the
way an archaeologist reassembles a monument from its own stones: nothing is
invented that the evidence does not support.

The system is CLI-first (`rc`), has one evidence kernel, and grows by adding
drivers. Five domains share the same pipeline; a domain is not a separate
product, it is a set of drivers plus a level ceiling.

## Two rings

**Ring 1 — understanding (all five domains, L0-L2).**

```
ingest -> evidence -> spec -> report
```

Ingest observes bytes, drivers add graded claims, the ledger is the single
source of truth, and the spec/report are projections. This ring ships first
and is useful on its own: you can point `rc` at anything and get an honest,
graded account of what is known.

**Ring 2 — reconstruction (L3-L4, staged).**

```
emit -> gate
```

Ring 2 produces new artifacts (patches, rebuilt assets, generated behavior)
and must pass gates before anything is claimed. It is staged deliberately: a
wrong conclusion in Ring 1 is a bad report, a wrong emission in Ring 2 is a
broken artifact. No Ring 2 work starts until Ring 1 is trustworthy.

## Milestones

### M0 — done

Kernel + ingest + mock driver + G0.
`rc probe` does L0/L1 detection and prints a plan; `rc run` writes
`evidence.jsonl`, `spec.md`, `report.html`, `gate-report.json`; G0 is
enforced. The mock driver proves grade discipline end to end. No domain
driver is real yet.

### M1-M2 — rc-driver-web — done

Web targets at L2, then L3. Fetch, parse, fingerprint, and emit a scaffold
for a self-contained page. Web L4 needs browser behavioral capture, which is
not shipped. This is also the first real user of the target graph: a page
contains scripts, styles, and media, so child nodes and edges stop being
theoretical.

### M3-M4 — rc-driver-native + behavioral gate — done

Native binaries (ELF/PE/Mach-O) at L2: imports, sections, strings, linked
libraries, build fingerprints. Then the first behavioral gate (G4) that runs a
target in a controlled way and records observed behavior as `O` claims.

### M4-M5 — rc-driver-media — done (media VLM is an extension point)

Media at L2 only: container facts, track layout, codec metadata, embedded
thumbnails. Deliberately capped: reconstructing media is not in scope, so the
driver observes rather than emits.

### M5 — cross-domain crossover — done

A web page embeds a video. The web scan records `<video>`, `<source>`,
`<audio>`, `<embed>` and `<img>` references; the driver fetches up to eight
media bodies (32 MiB per asset, 8 assets, mp4/m4v/mov/png/jpg/jpeg) into the
content-addressed store. Each request is capped at 30 s inside a 60 s probe
pot; the pot, not the per-request cap, is the real bound. The engine then creates a child node per fetched body, adds a
`references` edge, and runs every accepting driver over the child with
`allow_exec=false`; each page with fetched references gets one
`artifact.references` claim and the report counts the resulting nodes and
edges. Two domains' claims therefore sit in one ledger over hashes, not glue
code. Media itself stays at L2.

### M6-M7 — rc-driver-game — L2 evidence only; L3-L4 later

Game targets produce L2 evidence: engine fingerprints (Unity/il2cpp first),
archive enumeration, and an asset inventory with paths, sizes and sha256
(`game.engine`, `game.asset_inventory`, `archive.*`). No emit stack consumes
`game.*`, so there is no game L3 reconstruction, and no redistributable real
Unity bundle is tested — the APK fixture path is the demo. L3-L4 reconstruction
is future work.

### M8-M9 — rc-driver-desktop — L2 bundle/plist; L3-L4 later

`.app` directories are accepted: ingest locates `Contents/Info.plist` and the
`Contents/MacOS` executable, and the engine stores both in `artifacts/`.
Plist facts (`bundle.identifier`, `bundle.version`) are `O` claims, as are the
Mach-O facts the driver observes for the bundle executable. Domain support is
macOS-shaped (Mach-O parser, plist and bundle layout); the driver is registered
on every OS but rejects anything that is not Mach-O. `--stack` remains
`web|rust`, so there is no desktop emit path; desktop reconstruction stops at
L2.

### M10 — v1.0 — reached

Five domains at L2 (web, native, media, game, desktop). Native reaches L4
locally through behavioral replay; web reaches L3 (emit + trace), with web L4
blocked on browser capture. Ring 2 is offline and deterministic for the web
stack. Game and desktop stop at L2 evidence: their L3 reconstruction and L4
behavioral lanes remain future work.

## Non-goals (v1.x)

- **No DRM or login bypass.** Not a feature, not a demo, not a test.
- **No 1:1 clone of real footage.** Media stays at L2; no reconstruction of
  copyrighted frames or audio.
- **No GUI.** CLI and the HTML report only. A GUI would freeze decisions that
  the evidence model should still be free to change.
- Network is used only by `rc-driver-web` and by an explicitly configured
  model client. No async runtime and no global installs.

## Crate map

| Crate | Responsibility |
| ----- | -------------- |
| `rc-core` | Evidence kernel: grades, claims, ledger, spec rendering. |
| `rc-ingest` | L0/L1 detection, target graph, archive enumeration. |
| `rc-probe` | Driver trait, registry, probe planning. |
| `rc-engine` | Probe/run pipeline shared by the CLI and MCP; owns the L3/L4 behavioral smoke case. |
| `rc-gate` | G0-G5 over the ledger and the run directory. |
| `rc-models` | Model config, usage accounting, synchronous model client. |
| `rc-emit` | Ring 2 scaffolds (`Stack`: web/rust) plus `trace.json`. |
| `rc-mcp` | MCP stdio server. |
| `rc-driver-mock` | Grade-discipline reference driver. |
| `rc-driver-web` | Web fetch and probe; the only driver that uses the network. |
| `rc-driver-native` | ELF/PE/Mach-O probe (goblin, iced-x86). |
| `rc-driver-media` | MP4/PNG/JPEG probe (L2 ceiling). |
| `rc-driver-game` | Unity/il2cpp and asset-bundle probe. |
| `rc-driver-desktop` | macOS bundle probe; reports code-signature **presence** (LC_CODE_SIGNATURE) only, with no signature verification or entitlements. |
| `rc-cli` | Command surface and registry wiring; prints the report path written by `rc-engine`. |
