//! rc-driver-desktop: L2 driver for macOS desktop applications.
//!
//! The desktop domain is macOS-only by design. A desktop artifact is a Mach-O
//! executable with a sibling `Info.plist`; the driver never executes what it
//! inspects. Every read is static: bytes in, graded claims out.

use goblin::mach::{Mach, MachO, SingleArch, header, load_command::CommandVariant};
use rc_core::{Artifact, Claim, Domain, Format, Grade, Hash, Method};
use rc_probe::Driver;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Predicates this driver can emit.
pub const PREDICATE_MACHO: &str = "app.macho";
pub const PREDICATE_DYLIBS: &str = "app.dylibs";
pub const PREDICATE_SECTIONS: &str = "app.sections";
pub const PREDICATE_OBJC: &str = "app.objc";
pub const PREDICATE_SWIFT: &str = "app.swift";
pub const PREDICATE_ELECTRON: &str = "app.electron";
pub const PREDICATE_FLUTTER: &str = "app.flutter";
pub const PREDICATE_TAURI: &str = "app.tauri";
pub const PREDICATE_KIND: &str = "app.kind";
pub const PREDICATE_PLIST_UNAVAILABLE: &str = "bundle.plist.unavailable";
pub const PREDICATE_PLIST_INVALID: &str = "bundle.plist.invalid";
pub const PREDICATE_ERROR: &str = "probe.error";

#[derive(Debug, Default, Clone, Copy)]
pub struct DesktopDriver;

impl DesktopDriver {
    pub fn new() -> Self {
        Self
    }
}

impl Driver for DesktopDriver {
    fn id(&self) -> &'static str {
        "rc-driver-desktop"
    }

    fn accepts(&self, artifact: &Artifact) -> bool {
        artifact.format == Format::MachO
    }

    fn probe(&self, artifact: &Artifact) -> Vec<Claim> {
        let method = Method::new("rc-driver-desktop", env!("CARGO_PKG_VERSION"))
            .with_params(json!({"static": true, "platform": "macos"}));

        let bytes = match std::fs::read(&artifact.uri) {
            Ok(bytes) => bytes,
            Err(err) => {
                return vec![inferred(
                    artifact,
                    &method,
                    PREDICATE_ERROR,
                    json!({"message": format!("read {}: {err}", artifact.uri)}),
                )];
            }
        };

        let macho = match parse_macho(&bytes) {
            Ok(macho) => macho,
            Err(message) => {
                return vec![inferred(
                    artifact,
                    &method,
                    PREDICATE_ERROR,
                    json!({"message": message}),
                )];
            }
        };

        let mut claims = Vec::new();
        let observed_here = || vec![artifact.hash.clone()];

        let file_type = file_type_name(macho.header.filetype);
        let (min_os, sdk) = build_versions(&macho);
        let code_signed = macho
            .load_commands
            .iter()
            .any(|lc| matches!(&lc.command, CommandVariant::CodeSignature(_)));
        let pie = macho.header.flags & header::MH_PIE != 0;

        claims.push(claim(
            artifact,
            &method,
            PREDICATE_MACHO,
            json!({
                "format": "macho",
                "arch": arch_name(macho.header.cputype),
                "bits": if macho.is_64 { 64 } else { 32 },
                "file_type": file_type,
                "min_os": min_os,
                "sdk": sdk,
                "code_signed": code_signed,
                "pie": pie,
            }),
            Grade::O,
            observed_here(),
        ));

        let dylibs: Vec<&str> = macho.libs.iter().copied().take(100).collect();
        claims.push(claim(
            artifact,
            &method,
            PREDICATE_DYLIBS,
            json!({"count": macho.libs.len(), "paths": dylibs}),
            Grade::O,
            observed_here(),
        ));

        let mut interesting = BTreeMap::new();
        let mut has_objc = false;
        let mut has_swift = false;
        for sections in macho.segments.sections() {
            for entry in sections {
                let Ok((section, _data)) = entry else {
                    continue;
                };
                let segname = field_str(&section.segname);
                let sectname = field_str(&section.sectname);
                if sectname == "__objc_classname" || sectname == "__objc_methname" {
                    has_objc = true;
                }
                if sectname.starts_with("__swift5_") {
                    has_swift = true;
                }
                if sectname == "__objc_classname"
                    || sectname == "__objc_methname"
                    || sectname.starts_with("__swift5_")
                {
                    interesting.insert(sectname.to_string(), section.size);
                } else if segname == "__TEXT" && sectname == "__cstring" {
                    interesting.insert(format!("{segname},{sectname}"), section.size);
                }
            }
        }
        has_swift |= macho.libs.iter().any(|lib| lib.contains("libswift"));

        claims.push(claim(
            artifact,
            &method,
            PREDICATE_SECTIONS,
            json!(interesting),
            Grade::O,
            observed_here(),
        ));

        let electron = contains_ci(&bytes, b"Electron Framework")
            || contains_ci(&bytes, b"node_modules/electron");
        let flutter = contains_ci(&bytes, b"Flutter.framework");
        let tauri = contains_ci(&bytes, b"tauri");

        claims.push(claim(
            artifact,
            &method,
            PREDICATE_OBJC,
            json!(has_objc),
            Grade::D,
            observed_here(),
        ));
        claims.push(claim(
            artifact,
            &method,
            PREDICATE_SWIFT,
            json!(has_swift),
            Grade::D,
            observed_here(),
        ));
        claims.push(claim(
            artifact,
            &method,
            PREDICATE_ELECTRON,
            json!(electron),
            Grade::D,
            observed_here(),
        ));
        claims.push(claim(
            artifact,
            &method,
            PREDICATE_FLUTTER,
            json!(flutter),
            Grade::D,
            observed_here(),
        ));
        claims.push(claim(
            artifact,
            &method,
            PREDICATE_TAURI,
            json!(tauri),
            Grade::D,
            observed_here(),
        ));

        let plist = read_sibling_plist(&artifact.uri);
        let (plist_info, plist_hash) = match plist {
            SiblingPlist::Absent => {
                claims.push(inferred(
                    artifact,
                    &method,
                    PREDICATE_PLIST_UNAVAILABLE,
                    json!({"reason": "no sibling Info.plist"}),
                ));
                (None, None)
            }
            SiblingPlist::Unreadable { path, message } => {
                claims.push(inferred(
                    artifact,
                    &method,
                    PREDICATE_PLIST_INVALID,
                    json!({"path": path.display().to_string(), "message": message}),
                ));
                (None, None)
            }
            SiblingPlist::Bytes { bytes } => match parse_plist(&bytes) {
                Ok(info) => (Some(info), Some(Hash::of_bytes(&bytes))),
                Err(err) => {
                    claims.push(inferred(
                        artifact,
                        &method,
                        PREDICATE_PLIST_INVALID,
                        json!({"message": err.to_string()}),
                    ));
                    (None, None)
                }
            },
        };

        claims.push(claim(
            artifact,
            &method,
            PREDICATE_KIND,
            json!(kind(
                file_type,
                has_objc,
                has_swift,
                plist_info.as_ref().is_some_and(|info| info.background_only)
            )),
            Grade::D,
            observed_here(),
        ));

        if let Some(info) = &plist_info {
            let evidence: Vec<Hash> = plist_hash.into_iter().collect();
            let mut push = |predicate: &str, value: Value| {
                claims.push(claim(
                    artifact,
                    &method,
                    predicate,
                    value,
                    Grade::O,
                    evidence.clone(),
                ));
            };
            if let Some(identifier) = &info.identifier {
                push("bundle.identifier", json!(identifier));
            }
            if let Some(name) = &info.name {
                push("bundle.name", json!(name));
            }
            if let Some(version) = &info.version {
                push("bundle.version", json!(version));
            }
            if let Some(min_os) = &info.min_os {
                push("bundle.min_os", json!(min_os));
            }
            if let Some(principal_class) = &info.principal_class {
                push("bundle.principal_class", json!(principal_class));
            }
            push("bundle.url_schemes", json!(info.url_schemes));
        }

        claims
    }
}

pub fn driver() -> Box<dyn Driver> {
    Box::new(DesktopDriver)
}

/// Facts read from a bundle's `Info.plist`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlistInfo {
    pub identifier: Option<String>,
    pub name: Option<String>,
    pub version: Option<String>,
    pub min_os: Option<String>,
    pub principal_class: Option<String>,
    pub url_schemes: usize,
    /// `LSBackgroundOnly` or `LSUIElement` is true.
    pub background_only: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum PlistError {
    #[error("plist could not be parsed: {0}")]
    Parse(String),
    #[error("plist root is not a dictionary")]
    NotADictionary,
}

/// Parse an XML or binary `Info.plist` from bytes. Never panics.
pub fn parse_plist(bytes: &[u8]) -> Result<PlistInfo, PlistError> {
    let value = plist::Value::from_reader(std::io::Cursor::new(bytes))
        .map_err(|e| PlistError::Parse(e.to_string()))?;
    let dict = value.as_dictionary().ok_or(PlistError::NotADictionary)?;

    let url_schemes = dict
        .get("CFBundleURLTypes")
        .and_then(plist::Value::as_array)
        .map(|types| {
            types
                .iter()
                .filter_map(plist::Value::as_dictionary)
                .filter_map(|entry| entry.get("CFBundleURLSchemes"))
                .filter_map(plist::Value::as_array)
                .map(Vec::len)
                .sum()
        })
        .unwrap_or(0);

    let background_only = dict
        .get("LSBackgroundOnly")
        .and_then(plist::Value::as_boolean)
        .unwrap_or(false)
        || dict
            .get("LSUIElement")
            .and_then(plist::Value::as_boolean)
            .unwrap_or(false);

    Ok(PlistInfo {
        identifier: string_field(dict, "CFBundleIdentifier"),
        name: string_field(dict, "CFBundleName"),
        version: string_field(dict, "CFBundleShortVersionString"),
        min_os: string_field(dict, "LSMinimumSystemVersion"),
        principal_class: string_field(dict, "NSPrincipalClass"),
        url_schemes,
        background_only,
    })
}

enum SiblingPlist {
    Absent,
    Unreadable { path: PathBuf, message: String },
    Bytes { bytes: Vec<u8> },
}

fn read_sibling_plist(uri: &str) -> SiblingPlist {
    let Some(parent) = Path::new(uri).parent() else {
        return SiblingPlist::Absent;
    };
    let path = parent.join("Info.plist");
    if !path.is_file() {
        return SiblingPlist::Absent;
    }
    match std::fs::read(&path) {
        Ok(bytes) => SiblingPlist::Bytes { bytes },
        Err(err) => SiblingPlist::Unreadable {
            path,
            message: err.to_string(),
        },
    }
}

fn parse_macho(bytes: &[u8]) -> Result<MachO<'_>, String> {
    match Mach::parse(bytes) {
        Ok(Mach::Binary(macho)) => Ok(macho),
        Ok(Mach::Fat(multi)) => match multi.get(0) {
            Ok(SingleArch::MachO(macho)) => Ok(macho),
            Ok(SingleArch::Archive(_)) => {
                Err("fat container holds a static archive, not a Mach-O".to_string())
            }
            Err(err) => Err(err.to_string()),
        },
        Err(err) => Err(err.to_string()),
    }
}

fn claim(
    artifact: &Artifact,
    method: &Method,
    predicate: &str,
    value: Value,
    grade: Grade,
    evidence: Vec<Hash>,
) -> Claim {
    Claim::new(
        Domain::Desktop,
        artifact.hash.to_string(),
        predicate,
        value,
        grade,
        evidence,
        method.clone(),
        artifact.hash.clone(),
    )
}

fn inferred(artifact: &Artifact, method: &Method, predicate: &str, value: Value) -> Claim {
    claim(artifact, method, predicate, value, Grade::I, Vec::new())
}

fn string_field(dict: &plist::Dictionary, key: &str) -> Option<String> {
    dict.get(key)
        .and_then(plist::Value::as_string)
        .map(ToString::to_string)
}

fn field_str(raw: &[u8; 16]) -> &str {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    std::str::from_utf8(&raw[..end]).unwrap_or("")
}

fn arch_name(cputype: u32) -> &'static str {
    match cputype {
        0x0100_000c => "arm64",
        0x0200_000c => "arm64_32",
        0x0100_0007 => "x86_64",
        7 => "i386",
        12 => "arm",
        _ => "unknown",
    }
}

fn file_type_name(filetype: u32) -> &'static str {
    match filetype {
        header::MH_EXECUTE => "executable",
        header::MH_DYLIB => "dylib",
        header::MH_BUNDLE => "bundle",
        header::MH_OBJECT => "object",
        header::MH_DSYM => "dsym",
        _ => "unknown",
    }
}

fn kind(file_type: &str, objc: bool, swift: bool, background_only: bool) -> &'static str {
    match file_type {
        "dylib" => "dylib",
        "executable" | "bundle" => {
            if background_only {
                "cli-tool"
            } else if objc || swift || file_type == "bundle" {
                "gui-app"
            } else {
                "cli-tool"
            }
        }
        _ => "unknown",
    }
}

fn build_versions(macho: &MachO<'_>) -> (Option<String>, Option<String>) {
    for lc in &macho.load_commands {
        if let CommandVariant::BuildVersion(build) = &lc.command {
            return (
                Some(format_version(build.minos)),
                Some(format_version(build.sdk)),
            );
        }
    }
    for lc in &macho.load_commands {
        if let CommandVariant::VersionMinMacosx(version) = &lc.command {
            return (Some(format_version(version.version)), None);
        }
    }
    (None, None)
}

fn format_version(raw: u32) -> String {
    let major = raw >> 16;
    let minor = (raw >> 8) & 0xff;
    let patch = raw & 0xff;
    if patch == 0 {
        format!("{major}.{minor}")
    } else {
        format!("{major}.{minor}.{patch}")
    }
}

fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn artifact_for(path: &Path, bytes: &[u8]) -> Artifact {
        Artifact::new(
            Hash::of_bytes(bytes),
            path.to_string_lossy(),
            bytes.len() as u64,
            Format::MachO,
        )
    }

    #[test]
    fn accepts_macho_only() {
        let macho = Artifact::new(Hash::of_bytes(b"m"), "m", 1, Format::MachO);
        let elf = Artifact::new(Hash::of_bytes(b"e"), "e", 1, Format::Elf);
        assert!(driver().accepts(&macho));
        assert!(!driver().accepts(&elf));
    }

    #[test]
    fn probes_current_exe_as_macho() {
        let exe = std::env::current_exe().expect("current exe");
        let bytes = std::fs::read(&exe).expect("read current exe");
        let artifact = artifact_for(&exe, &bytes);

        let claims = DesktopDriver.probe(&artifact);
        let macho = claims
            .iter()
            .find(|c| c.predicate == PREDICATE_MACHO)
            .expect("app.macho claim");
        assert_eq!(macho.value["format"], "macho");
        assert_eq!(macho.grade, Grade::O);
        assert!(macho.evidence.contains(&artifact.hash));
        assert!(
            claims.len() >= 6,
            "expected >=6 claims, got {}: {:?}",
            claims.len(),
            claims.iter().map(|c| &c.predicate).collect::<Vec<_>>()
        );
        assert!(claims.iter().all(|c| c.domain == Domain::Desktop));

        let first: Vec<String> = claims.iter().map(|c| c.id.clone()).collect();
        let second: Vec<String> = DesktopDriver
            .probe(&artifact)
            .iter()
            .map(|c| c.id.clone())
            .collect();
        assert_eq!(first, second, "claim ids must be deterministic");
    }

    #[test]
    fn parse_plist_reads_bundle_fields() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("Info.plist");
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>com.example.fixture</string>
    <key>CFBundleName</key>
    <string>Fixture</string>
    <key>CFBundleShortVersionString</key>
    <string>1.2.3</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
    <key>CFBundleURLTypes</key>
    <array>
        <dict>
            <key>CFBundleURLSchemes</key>
            <array><string>fixture</string><string>fx</string></array>
        </dict>
    </array>
</dict>
</plist>
"#;
        std::fs::write(&path, xml).expect("write plist");
        let bytes = std::fs::read(&path).expect("read plist");

        let info = parse_plist(&bytes).expect("parse plist");
        assert_eq!(info.identifier.as_deref(), Some("com.example.fixture"));
        assert_eq!(info.name.as_deref(), Some("Fixture"));
        assert_eq!(info.version.as_deref(), Some("1.2.3"));
        assert_eq!(info.min_os.as_deref(), Some("13.0"));
        assert_eq!(info.principal_class.as_deref(), Some("NSApplication"));
        assert_eq!(info.url_schemes, 2);
        assert!(!info.background_only);
    }

    #[test]
    fn garbage_bytes_yield_probe_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("garbage.bin");
        let bytes = [0xde_u8; 64];
        std::fs::write(&path, bytes).expect("write garbage");

        let claims = DesktopDriver.probe(&artifact_for(&path, &bytes));
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].predicate, PREDICATE_ERROR);
        assert_eq!(claims[0].grade, Grade::I);
        assert!(claims[0].value["message"].as_str().is_some());
    }

    #[test]
    fn macho_without_plist_marks_unavailable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let exe = std::env::current_exe().expect("current exe");
        let target = dir.path().join("bare-macho");
        std::fs::copy(&exe, &target).expect("copy exe");
        let bytes = std::fs::read(&target).expect("read copy");

        let claims = DesktopDriver.probe(&artifact_for(&target, &bytes));
        assert!(
            claims
                .iter()
                .any(|c| c.predicate == PREDICATE_MACHO && c.grade == Grade::O)
        );
        assert!(
            claims
                .iter()
                .any(|c| c.predicate == PREDICATE_PLIST_UNAVAILABLE && c.grade == Grade::I),
            "expected bundle.plist.unavailable: {:?}",
            claims.iter().map(|c| &c.predicate).collect::<Vec<_>>()
        );
    }

    #[test]
    fn plist_sibling_upgrades_bundle_claims() {
        let dir = tempfile::tempdir().expect("tempdir");
        let exe = std::env::current_exe().expect("current exe");
        let target = dir.path().join("app");
        std::fs::copy(&exe, &target).expect("copy exe");
        std::fs::write(
            dir.path().join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.sibling</string>
<key>CFBundleName</key><string>Sibling</string>
<key>CFBundleShortVersionString</key><string>9.9</string>
</dict></plist>"#,
        )
        .expect("write plist");
        let bytes = std::fs::read(&target).expect("read copy");

        let claims = DesktopDriver.probe(&artifact_for(&target, &bytes));
        let identifier = claims
            .iter()
            .find(|c| c.predicate == "bundle.identifier")
            .expect("bundle.identifier");
        assert_eq!(identifier.value, "com.example.sibling");
        assert_eq!(identifier.grade, Grade::O);
        assert!(
            claims
                .iter()
                .all(|c| c.predicate != PREDICATE_PLIST_UNAVAILABLE)
        );
    }

    #[test]
    fn version_and_kind_helpers_are_stable() {
        assert_eq!(format_version(0x000d_0000), "13.0");
        assert_eq!(format_version(0x000d_0001), "13.0.1");
        assert_eq!(kind("executable", false, false, false), "cli-tool");
        assert_eq!(kind("executable", true, false, false), "gui-app");
        assert_eq!(kind("executable", false, true, true), "cli-tool");
        assert_eq!(kind("dylib", true, true, false), "dylib");
        assert_eq!(kind("object", false, false, false), "unknown");
    }
}
