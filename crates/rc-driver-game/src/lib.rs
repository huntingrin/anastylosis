//! rc-driver-game: L2 game-package driver.
//!
//! Opens a ZIP/APK container read-only, inventories its entries, and derives
//! the engine from a small signature table. Nothing is extracted: assets are
//! only streamed through SHA-256.
//!
//! Caps are hard limits, not hints: at most [`MAX_ENTRIES`] entries are read
//! from the central directory, at most [`MAX_HASH_BYTES`] are hashed, at most
//! [`TOP_ASSETS`] assets are reported. A corrupt archive never panics; it
//! yields a single `I`-grade `probe.error` claim instead.

use rc_core::{Artifact, Claim, Domain, Format, Grade, Method};
use rc_probe::Driver;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::panic::{self, AssertUnwindSafe};

/// Entries read from the central directory, at most.
const MAX_ENTRIES: usize = 2_000;
/// Total bytes streamed through SHA-256, at most.
const MAX_HASH_BYTES: u64 = 64 * 1024 * 1024;
/// Largest entries listed in the asset inventory.
const TOP_ASSETS: usize = 20;
/// Engine-signature hits listed as notable files.
const MAX_NOTABLE: usize = 40;
/// Top-level directories listed in `archive.entries`.
const MAX_TOP_DIRS: usize = 20;

const TOOL: &str = "rc-driver-game";
const VERSION: &str = "1";

#[derive(Debug, Default, Clone, Copy)]
pub struct GameDriver;

impl Driver for GameDriver {
    fn id(&self) -> &'static str {
        TOOL
    }

    fn accepts(&self, artifact: &Artifact) -> bool {
        matches!(artifact.format, Format::Zip | Format::Apk)
    }

    fn probe(&self, artifact: &Artifact) -> Vec<Claim> {
        match panic::catch_unwind(AssertUnwindSafe(|| scan(artifact))) {
            Ok(Ok(claims)) => claims,
            Ok(Err(error)) => vec![error_claim(artifact, error)],
            Err(_) => vec![error_claim(
                artifact,
                "archive reader panicked on malformed input".to_string(),
            )],
        }
    }
}

pub fn driver() -> Box<dyn Driver> {
    Box::new(GameDriver)
}

// ---------------------------------------------------------------------------
// Engine signatures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Engine {
    Unity,
    Unreal,
    Godot,
    Android,
}

impl Engine {
    fn as_str(self) -> &'static str {
        match self {
            Engine::Unity => "unity",
            Engine::Unreal => "unreal",
            Engine::Godot => "godot",
            Engine::Android => "android",
        }
    }

    /// Tie-break order when two engines score the same number of hits.
    fn rank(self) -> u8 {
        match self {
            Engine::Unity => 0,
            Engine::Unreal => 1,
            Engine::Godot => 2,
            Engine::Android => 3,
        }
    }

    /// True for the wrapper markers that can accompany an engine.
    fn is_wrapper(self) -> bool {
        matches!(self, Engine::Android)
    }
}

/// One signature row. `label` is stable and reported in the claim value.
struct Signature {
    engine: Engine,
    label: &'static str,
    matcher: fn(&str) -> bool,
}

/// Signature table, in reporting order.
const SIGNATURES: &[Signature] = &[
    // unity
    Signature {
        engine: Engine::Unity,
        label: "globalgamemanagers",
        matcher: |p| {
            let Some(name) = basename(p) else {
                return false;
            };
            name == "globalgamemanagers" || name == "globalgamemanagers.assets"
        },
    },
    Signature {
        engine: Engine::Unity,
        label: "assets/bin/Data/",
        matcher: |p| p.starts_with("assets/bin/data/"),
    },
    Signature {
        engine: Engine::Unity,
        label: "Data/Managed/",
        matcher: |p| p.contains("data/managed/"),
    },
    Signature {
        engine: Engine::Unity,
        label: "lib/*/libunity.so",
        matcher: |p| lib_so(p, "/libunity.so"),
    },
    Signature {
        engine: Engine::Unity,
        label: "lib/*/libil2cpp.so",
        matcher: |p| lib_so(p, "/libil2cpp.so"),
    },
    Signature {
        engine: Engine::Unity,
        label: "lib/*/libmain.so",
        matcher: |p| lib_so(p, "/libmain.so"),
    },
    // unreal
    Signature {
        engine: Engine::Unreal,
        label: "Content/Paks/",
        matcher: |p| p.contains("content/paks/"),
    },
    Signature {
        engine: Engine::Unreal,
        label: "*.pak",
        matcher: |p| p.ends_with(".pak"),
    },
    Signature {
        engine: Engine::Unreal,
        label: "Engine/",
        matcher: |p| p.starts_with("engine/") || p.contains("/engine/"),
    },
    Signature {
        engine: Engine::Unreal,
        label: "*.uproject",
        matcher: |p| p.ends_with(".uproject"),
    },
    Signature {
        engine: Engine::Unreal,
        label: "*.uasset",
        matcher: |p| p.ends_with(".uasset"),
    },
    // godot
    Signature {
        engine: Engine::Godot,
        label: "project.godot",
        matcher: |p| basename(p).is_some_and(|n| n == "project.godot"),
    },
    Signature {
        engine: Engine::Godot,
        label: "*.pck",
        matcher: |p| p.ends_with(".pck"),
    },
    Signature {
        engine: Engine::Godot,
        label: ".import/",
        matcher: |p| p.starts_with(".import/") || p.contains("/.import/"),
    },
    // android wrapper
    Signature {
        engine: Engine::Android,
        label: "AndroidManifest.xml",
        matcher: |p| basename(p).is_some_and(|n| n == "androidmanifest.xml"),
    },
    Signature {
        engine: Engine::Android,
        label: "classes.dex",
        matcher: |p| basename(p).is_some_and(|n| n == "classes.dex"),
    },
];

/// `lib/<abi>/lib<name>.so`, i.e. `path` starts with `lib/` and ends with the
/// given suffix after at least one ABI segment.
fn lib_so(path: &str, suffix: &str) -> bool {
    path.starts_with("lib/") && path.ends_with(suffix) && path.len() > 4 + suffix.len()
}

fn basename(path: &str) -> Option<&str> {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.rsplit('/').next().unwrap_or(trimmed))
}

/// Lowercased, forward-slash-normalised path used for matching.
fn normalize(name: &str) -> String {
    let mut out = name.replace('\\', "/").to_ascii_lowercase();
    while let Some(rest) = out.strip_prefix("./") {
        out = rest.to_string();
    }
    out
}

/// Every signature that matches this archive path, one entry per signature.
fn signature_hits(path: &str) -> Vec<Engine> {
    let norm = normalize(path);
    SIGNATURES
        .iter()
        .filter(|sig| (sig.matcher)(&norm))
        .map(|sig| sig.engine)
        .collect()
}

/// Matched signature labels for the reported value, deduped and sorted.
fn matched_labels(path: &str) -> Vec<&'static str> {
    let norm = normalize(path);
    let mut labels: Vec<&'static str> = SIGNATURES
        .iter()
        .filter(|sig| (sig.matcher)(&norm))
        .map(|sig| sig.label)
        .collect();
    labels.sort_unstable();
    labels.dedup();
    labels
}

// ---------------------------------------------------------------------------
// Archive scan
// ---------------------------------------------------------------------------

struct Entry {
    index: usize,
    name: String,
    size: u64,
    compressed: u64,
    is_dir: bool,
}

struct Scan {
    total: usize,
    entries: Vec<Entry>,
}

impl Scan {
    fn truncated(&self) -> bool {
        self.total > self.entries.len()
    }
}

fn scan(artifact: &Artifact) -> Result<Vec<Claim>, String> {
    let file = File::open(&artifact.uri).map_err(|e| format!("open {}: {e}", artifact.uri))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| format!("read zip directory: {e}"))?;

    let total = archive.len();
    let scanned = total.min(MAX_ENTRIES);
    let mut entries = Vec::with_capacity(scanned);
    for index in 0..scanned {
        let file = archive
            .by_index(index)
            .map_err(|e| format!("read entry {index}: {e}"))?;
        entries.push(Entry {
            index,
            name: file.name().to_string(),
            size: file.size(),
            compressed: file.compressed_size(),
            is_dir: file.is_dir(),
        });
    }

    let scan = Scan { total, entries };

    let mut claims = Vec::new();
    claims.push(archive_entries_claim(artifact, &scan));

    let notable = notable_files(&scan);
    let engine = engine_claim(artifact, &notable, &scan);
    // Engine signature hits are game evidence, even though they are read out
    // of the archive directory.
    claims.push(Claim::new(
        Domain::Game,
        artifact.hash.to_string(),
        "archive.notable_files",
        notable.value,
        Grade::O,
        vec![artifact.hash.clone()],
        method(),
        artifact.hash.clone(),
    ));

    claims.push(engine);

    let inventory = asset_inventory(&mut archive, &scan)?;
    claims.push(Claim::new(
        Domain::Game,
        artifact.hash.to_string(),
        "game.asset_inventory",
        inventory,
        Grade::D,
        vec![artifact.hash.clone()],
        method(),
        artifact.hash.clone(),
    ));

    Ok(claims)
}

fn method() -> Method {
    Method::new(TOOL, VERSION)
}

fn archive_entries_claim(artifact: &Artifact, scan: &Scan) -> Claim {
    let mut dirs = BTreeSet::new();
    let mut root_entries = false;
    let mut uncompressed = 0u64;
    let mut compressed = 0u64;

    for entry in &scan.entries {
        uncompressed += entry.size;
        compressed += entry.compressed;
        let clean = entry.name.trim_end_matches('/');
        match clean.split_once('/') {
            Some((dir, _)) if !dir.is_empty() => {
                dirs.insert(dir.to_string());
            }
            _ => {
                if !clean.is_empty() {
                    root_entries = true;
                }
            }
        }
    }

    let mut top: Vec<String> = dirs.into_iter().take(MAX_TOP_DIRS).collect();
    if root_entries && top.len() < MAX_TOP_DIRS {
        top.insert(0, "(root)".to_string());
    }

    Claim::new(
        Domain::Unknown,
        artifact.hash.to_string(),
        "archive.entries",
        serde_json::json!({
            "count": scan.entries.len(),
            "total_entries": scan.total,
            "truncated": scan.truncated(),
            "uncompressed_bytes": uncompressed,
            "compressed_bytes": compressed,
            "top_level_dirs": top,
        }),
        Grade::O,
        vec![artifact.hash.clone()],
        method(),
        artifact.hash.clone(),
    )
}

/// Notable signature hits: the reported value, per-engine hit counts, and
/// whether both Android wrapper markers were seen.
struct Notable {
    value: serde_json::Value,
    hits: Vec<(Engine, &'static str)>,
    android_manifest: bool,
    android_dex: bool,
}

impl Notable {
    fn android_wrapper(&self) -> bool {
        self.android_manifest && self.android_dex
    }
}

fn notable_files(scan: &Scan) -> Notable {
    let mut files = Vec::new();
    let mut hits: Vec<(Engine, &'static str)> = Vec::new();
    let mut matched = 0usize;
    let mut android_manifest = false;
    let mut android_dex = false;

    for entry in &scan.entries {
        let norm = normalize(&entry.name);
        let labels = matched_labels(&norm);
        if labels.is_empty() {
            continue;
        }
        matched += 1;
        if basename(&norm).is_some_and(|n| n == "androidmanifest.xml") {
            android_manifest = true;
        }
        if basename(&norm).is_some_and(|n| n == "classes.dex") {
            android_dex = true;
        }
        for engine in signature_hits(&norm) {
            if let Some(label) = label_for(engine, &norm) {
                hits.push((engine, label));
            }
        }
        if files.len() < MAX_NOTABLE {
            files.push(serde_json::json!({
                "path": entry.name,
                "signatures": labels,
            }));
        }
    }

    let truncated = matched > files.len();

    hits.sort_unstable_by_key(|(engine, label)| (engine.rank(), *label));

    Notable {
        value: serde_json::json!({
            "files": files,
            "truncated": truncated,
        }),
        hits,
        android_manifest,
        android_dex,
    }
}

/// First matching signature label for an engine, in table order.
fn label_for(engine: Engine, path: &str) -> Option<&'static str> {
    SIGNATURES
        .iter()
        .find(|sig| sig.engine == engine && (sig.matcher)(path))
        .map(|sig| sig.label)
}

fn engine_claim(artifact: &Artifact, notable: &Notable, scan: &Scan) -> Claim {
    let mut scores: Vec<(u8, usize, Engine)> = Vec::new();
    for engine in [Engine::Unity, Engine::Unreal, Engine::Godot] {
        let count = notable.hits.iter().filter(|(e, _)| *e == engine).count();
        if count > 0 {
            scores.push((engine.rank(), count, engine));
        }
    }
    // Most signature hits wins; ties fall back to table rank.
    scores.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));

    let labels: Vec<&'static str> = notable.hits.iter().map(|(_, label)| *label).collect();

    let engine = match scores.first() {
        Some((_, _, engine)) => *engine,
        None if notable.android_wrapper() => Engine::Android,
        None => {
            return Claim::new(
                Domain::Game,
                artifact.hash.to_string(),
                "game.engine.unknown",
                serde_json::json!({
                    "reason": "no engine signature matched the scanned entries",
                    "scanned_entries": scan.entries.len(),
                }),
                Grade::I,
                Vec::new(),
                method(),
                artifact.hash.clone(),
            );
        }
    };

    let wrappers: Vec<&str> = if notable.android_wrapper() && !engine.is_wrapper() {
        vec![Engine::Android.as_str()]
    } else {
        Vec::new()
    };

    Claim::new(
        Domain::Game,
        artifact.hash.to_string(),
        "game.engine",
        serde_json::json!({
            "engine": engine.as_str(),
            "wrappers": wrappers,
            "matched_signatures": labels,
        }),
        Grade::D,
        vec![artifact.hash.clone()],
        method(),
        artifact.hash.clone(),
    )
}

/// Hash the 20 largest entries, capped by [`TOP_ASSETS`] and [`MAX_HASH_BYTES`].
fn asset_inventory(
    archive: &mut zip::ZipArchive<File>,
    scan: &Scan,
) -> Result<serde_json::Value, String> {
    let mut candidates: Vec<(usize, &str, u64)> = scan
        .entries
        .iter()
        .filter(|e| !e.is_dir)
        .map(|e| (e.index, e.name.as_str(), e.size))
        .collect();
    candidates.sort_unstable_by(|a, b| b.2.cmp(&a.2).then(a.1.cmp(b.1)));

    let mut top = Vec::new();
    let mut hashed_bytes = 0u64;
    let mut skipped_for_budget = 0usize;

    for (index, name, size) in candidates {
        if top.len() >= TOP_ASSETS {
            break;
        }
        if hashed_bytes.saturating_add(size) > MAX_HASH_BYTES {
            skipped_for_budget += 1;
            continue;
        }
        let digest = hash_entry(archive, index, size)?;
        hashed_bytes += size;
        top.push(serde_json::json!({
            "path": name,
            "size": size,
            "sha256": digest,
        }));
    }

    Ok(serde_json::json!({
        "top20": top,
        "hashed_bytes": hashed_bytes,
        "skipped_for_budget": skipped_for_budget,
        "scanned_entries": scan.entries.len(),
        "truncated": scan.truncated(),
    }))
}

fn hash_entry(
    archive: &mut zip::ZipArchive<File>,
    index: usize,
    expected: u64,
) -> Result<String, String> {
    let mut file = archive
        .by_index(index)
        .map_err(|e| format!("read entry {index}: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut remaining = expected;
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let read = file
            .read(&mut buf[..want])
            .map_err(|e| format!("hash entry {index}: {e}"))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
        remaining -= read as u64;
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn error_claim(artifact: &Artifact, error: String) -> Claim {
    // A read/parse failure is forensic, not game evidence: keep it neutral.
    Claim::new(
        Domain::Unknown,
        artifact.hash.to_string(),
        "probe.error",
        serde_json::json!({ "error": error }),
        Grade::I,
        Vec::new(),
        method(),
        artifact.hash.clone(),
    )
}

/// Convenience for tests and callers that only care about the engine.
pub fn engine_of(claims: &[Claim]) -> Option<String> {
    claims
        .iter()
        .find(|c| c.predicate == "game.engine")
        .and_then(|c| c.value.get("engine"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::Hash;
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default();
        for (name, bytes) in entries {
            writer.start_file(*name, options).expect("start file");
            writer.write_all(bytes).expect("write entry");
        }
        writer.finish().expect("finish zip").into_inner()
    }

    fn artifact_for(bytes: &[u8], format: Format) -> (tempfile::NamedTempFile, Artifact) {
        let mut file = tempfile::NamedTempFile::new().expect("temp file");
        file.write_all(bytes).expect("write temp");
        file.flush().expect("flush");
        let artifact = Artifact::new(
            Hash::of_bytes(bytes),
            file.path().to_string_lossy(),
            bytes.len() as u64,
            format,
        );
        (file, artifact)
    }

    fn claims_for(bytes: &[u8], format: Format) -> (tempfile::NamedTempFile, Vec<Claim>) {
        let (file, artifact) = artifact_for(bytes, format);
        let claims = driver().probe(&artifact);
        (file, claims)
    }

    fn value<'a>(claims: &'a [Claim], predicate: &str) -> Option<&'a serde_json::Value> {
        claims
            .iter()
            .find(|c| c.predicate == predicate)
            .map(|c| &c.value)
    }

    #[test]
    fn accepts_zip_and_apk_only() {
        let zip = Artifact::new(Hash::of_bytes(b"z"), "z", 1, Format::Zip);
        let apk = Artifact::new(Hash::of_bytes(b"a"), "a", 1, Format::Apk);
        let pdf = Artifact::new(Hash::of_bytes(b"p"), "p", 1, Format::Pdf);
        assert!(driver().accepts(&zip));
        assert!(driver().accepts(&apk));
        assert!(!driver().accepts(&pdf));
    }

    #[test]
    fn unity_apk_reports_engine_and_assets() {
        let entries: &[(&str, &[u8])] = &[
            ("lib/arm64-v8a/libunity.so", b"\x7fELF fake unity runtime"),
            (
                "assets/bin/Data/globalgamemanagers",
                b"unity serialized managers",
            ),
            ("AndroidManifest.xml", b"<manifest/>"),
            ("classes.dex", b"dex\n035\0"),
        ];
        let expected_uncompressed: u64 = entries.iter().map(|(_, b)| b.len() as u64).sum();
        let bytes = build_zip(entries);
        let (_file, claims) = claims_for(&bytes, Format::Apk);

        assert_eq!(engine_of(&claims).as_deref(), Some("unity"));
        let wrappers = value(&claims, "game.engine")
            .and_then(|v| v.get("wrappers"))
            .and_then(|v| v.as_array())
            .expect("wrappers array");
        assert!(wrappers.iter().any(|w| w == "android"));

        let inventory = value(&claims, "game.asset_inventory").expect("inventory");
        let top = inventory["top20"].as_array().expect("top20 array");
        assert!(!top.is_empty());
        assert_eq!(top.len(), 4);
        for asset in top {
            assert!(asset["path"].as_str().is_some());
            let sha = asset["sha256"].as_str().expect("sha256");
            assert_eq!(sha.len(), 64);
        }
        // Entries are ordered largest first; globalgamemanagers is the biggest.
        assert_eq!(top[0]["path"], "assets/bin/Data/globalgamemanagers");

        let entries_claim = value(&claims, "archive.entries").expect("entries");
        assert_eq!(entries_claim["count"], 4);
        assert_eq!(entries_claim["uncompressed_bytes"], expected_uncompressed);
        let dirs = entries_claim["top_level_dirs"].as_array().expect("dirs");
        assert!(dirs.iter().any(|d| d == "lib"));
        assert!(dirs.iter().any(|d| d == "assets"));
    }

    #[test]
    fn game_evidence_carries_game_domain() {
        let entries: &[(&str, &[u8])] = &[
            ("lib/arm64-v8a/libunity.so", b"\x7fELF fake unity runtime"),
            (
                "assets/bin/Data/globalgamemanagers",
                b"unity serialized managers",
            ),
        ];
        let bytes = build_zip(entries);
        let (_file, claims) = claims_for(&bytes, Format::Apk);
        let domain = |predicate: &str| {
            claims
                .iter()
                .find(|c| c.predicate == predicate)
                .unwrap_or_else(|| panic!("missing {predicate}"))
                .domain
        };
        assert_eq!(domain("game.engine"), Domain::Game);
        assert_eq!(domain("game.asset_inventory"), Domain::Game);
        // Engine signatures are game evidence even though they are listed as
        // archive entries.
        assert_eq!(domain("archive.notable_files"), Domain::Game);
        // A plain container fact stays neutral.
        assert_eq!(domain("archive.entries"), Domain::Unknown);
    }

    #[test]
    fn unrelated_zip_is_unknown_and_does_not_panic() {
        let bytes = build_zip(&[
            ("notes/readme.txt", b"hello"),
            ("notes/todo.txt", b"world"),
            ("data/blob.bin", &[0u8; 32]),
        ]);
        let (_file, claims) = claims_for(&bytes, Format::Zip);
        assert!(claims.iter().any(|c| c.predicate == "game.engine.unknown"));
        assert!(value(&claims, "game.engine").is_none());
        assert!(value(&claims, "probe.error").is_none());
        assert!(value(&claims, "game.asset_inventory").is_some());
    }

    #[test]
    fn corrupt_zip_yields_probe_error() {
        let mut bytes = b"PK\x03\x04".to_vec();
        bytes.extend_from_slice(&[0xde; 512]);
        let (_file, claims) = claims_for(&bytes, Format::Zip);
        assert_eq!(claims.len(), 1, "only an error claim: {claims:?}");
        assert_eq!(claims[0].predicate, "probe.error");
        assert_eq!(claims[0].grade, Grade::I);
        assert_eq!(claims[0].domain, Domain::Unknown);
        assert!(claims[0].value["error"].as_str().is_some());
    }

    #[test]
    fn ids_are_identical_across_two_probes() {
        let bytes = build_zip(&[
            ("lib/arm64-v8a/libil2cpp.so", b"il2cpp"),
            ("assets/bin/Data/globalgamemanagers", b"ggm"),
        ]);
        let (_file, first) = claims_for(&bytes, Format::Apk);
        let (_same, second) = claims_for(&bytes, Format::Zip);
        let first_ids: Vec<&str> = first.iter().map(|c| c.id.as_str()).collect();
        let second_ids: Vec<&str> = second.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(first_ids, second_ids);
        assert_eq!(first.len(), 4);
    }
}
