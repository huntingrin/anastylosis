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

### M5 — cross-domain crossover demo — done

A web page embeds a video. The web driver discovers the reference; the media
driver probes the **same artifact hash**. The demo shows one ledger with two
domains' claims over one asset, including a counter-claim when the page and
the container disagree. This is the proof that domains compose through hashes,
not through glue code.

### M6-M7 — rc-driver-game — L2/asset L3 done, L4 later

Game targets: engine fingerprints (Unity/il2cpp first), asset bundles,
scenes, and data tables at L2; staged L3-L4 reconstruction later. Expected to
stress the depth limit and the node dedupe rules more than any other domain.

### M8-M9 — rc-driver-desktop — L2/L3 done, L4 later (VLM is an extension point)

Desktop apps, macOS only. Bundles, plists, frameworks, entitlements at L2,
then a narrow emit path for resources. macOS only because the observation
primitives (code signing, bundle layout) are platform-specific, and pretending
otherwise would produce `I` claims dressed as `O`.

### M10 — v1.0 — reached

Five domains at L2 (web, native, media, game, desktop). Native reaches L4
locally through behavioral replay; web reaches L3 (emit + trace), with web L4
blocked on browser capture. Ring 2 is offline and deterministic for the web
stack. Asset-level game L3 and desktop L3 are in; their L4 behavioral lanes
remain future work.

## Non-goals (v0.x)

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
| `rc-driver-desktop` | macOS bundle/signing probe. |
| `rc-cli` | Command surface, registry wiring, report rendering. |
