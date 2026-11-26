//! rc-core: the evidence kernel.
//!
//! Tools emit *evidence* (`Claim`s); they never emit conclusions. A claim is a
//! graded statement about an artifact plus the evidence that supports it. The
//! ledger is append-only and content addressed; the spec is a human-readable
//! projection of the ledger, never a second source of truth.

mod ledger;
mod spec;
mod time;

pub use ledger::{ArtifactStore, ChangedClaim, ClaimRef, Ledger, LedgerDiff, LedgerError};
pub use spec::{Case, Spec, SpecNode};
pub use time::{now_rfc3339, rfc3339_from_unix};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;

/// The five domains anastylosis reasons about, plus a neutral bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Domain {
    Web,
    Native,
    Media,
    Game,
    Desktop,
    #[default]
    Unknown,
}

impl Domain {
    pub const ALL: [Domain; 6] = [
        Domain::Web,
        Domain::Native,
        Domain::Media,
        Domain::Game,
        Domain::Desktop,
        Domain::Unknown,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Domain::Web => "web",
            Domain::Native => "native",
            Domain::Media => "media",
            Domain::Game => "game",
            Domain::Desktop => "desktop",
            Domain::Unknown => "unknown",
        }
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Evidence grade. `O` is observed, `D` derived, `I` inferred, `S` speculative.
///
/// Promotion rule: `I -> D` requires a non-model probe that independently
/// re-observes the fact. Model output can only ever support `I` or `S`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Grade {
    O,
    D,
    I,
    S,
}

impl Grade {
    pub const ALL: [Grade; 4] = [Grade::O, Grade::D, Grade::I, Grade::S];

    pub fn as_str(&self) -> &'static str {
        match self {
            Grade::O => "O",
            Grade::D => "D",
            Grade::I => "I",
            Grade::S => "S",
        }
    }

    /// `O` and `D` claims must carry evidence; `I` and `S` are exempt.
    pub fn requires_evidence(&self) -> bool {
        matches!(self, Grade::O | Grade::D)
    }

    pub fn label(&self) -> &'static str {
        match self {
            Grade::O => "observed",
            Grade::D => "derived",
            Grade::I => "inferred",
            Grade::S => "speculative",
        }
    }
}

impl fmt::Display for Grade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Container/byte format detected at L0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Zip,
    Apk,
    Elf,
    Pe,
    MachO,
    Mp4,
    Png,
    Jpeg,
    Pdf,
    Text,
    #[default]
    Unknown,
}

impl Format {
    pub fn as_str(&self) -> &'static str {
        match self {
            Format::Zip => "zip",
            Format::Apk => "apk",
            Format::Elf => "elf",
            Format::Pe => "pe",
            Format::MachO => "macho",
            Format::Mp4 => "mp4",
            Format::Png => "png",
            Format::Jpeg => "jpeg",
            Format::Pdf => "pdf",
            Format::Text => "text",
            Format::Unknown => "unknown",
        }
    }

    /// Best-effort default domain for a format. Only used to bucket claims;
    /// never treated as a conclusion.
    pub fn default_domain(&self) -> Domain {
        match self {
            Format::Elf | Format::Pe | Format::MachO => Domain::Native,
            Format::Mp4 | Format::Png | Format::Jpeg => Domain::Media,
            _ => Domain::Unknown,
        }
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Format::Zip => "ZIP",
            Format::Apk => "APK",
            Format::Elf => "ELF",
            Format::Pe => "PE",
            Format::MachO => "MACH-O",
            Format::Mp4 => "MP4",
            Format::Png => "PNG",
            Format::Jpeg => "JPEG",
            Format::Pdf => "PDF",
            Format::Text => "TEXT",
            Format::Unknown => "UNKNOWN",
        };
        f.write_str(label)
    }
}

pub const HASH_PREFIX: &str = "sha256:";

/// Analysis depth. One shared definition for the CLI, engine and gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    L0,
    L1,
    L2,
    L3,
    L4,
}

impl Level {
    pub const ALL: [Level; 5] = [Level::L0, Level::L1, Level::L2, Level::L3, Level::L4];

    pub fn as_str(self) -> &'static str {
        match self {
            Level::L0 => "L0",
            Level::L1 => "L1",
            Level::L2 => "L2",
            Level::L3 => "L3",
            Level::L4 => "L4",
        }
    }

    /// L2 and above run driver probes.
    pub fn runs_drivers(self) -> bool {
        self >= Level::L2
    }

    /// L3/L4 are the emit ring.
    pub fn needs_emit_ring(self) -> bool {
        self >= Level::L3
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid level {0:?}: expected L0, L1, L2, L3 or L4")]
pub struct LevelError(String);

impl FromStr for Level {
    type Err = LevelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_uppercase().as_str() {
            "L0" => Ok(Level::L0),
            "L1" => Ok(Level::L1),
            "L2" => Ok(Level::L2),
            "L3" => Ok(Level::L3),
            "L4" => Ok(Level::L4),
            _ => Err(LevelError(s.to_string())),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HashError {
    #[error("hash is missing the {HASH_PREFIX:?} prefix")]
    MissingPrefix,
    #[error("malformed sha256 hash: {0}")]
    Malformed(String),
}

/// Content hash, formatted `sha256:<hex>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Hash(String);

impl Hash {
    pub fn of_bytes(bytes: &[u8]) -> Self {
        Self(format!("{HASH_PREFIX}{:x}", Sha256::digest(bytes)))
    }

    pub fn of_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let read = reader.read(&mut buf)?;
            if read == 0 {
                break;
            }
            hasher.update(&buf[..read]);
        }
        Ok(Self(format!("{HASH_PREFIX}{:x}", hasher.finalize())))
    }

    pub fn parse(raw: &str) -> Result<Self, HashError> {
        let hex = raw
            .strip_prefix(HASH_PREFIX)
            .ok_or(HashError::MissingPrefix)?;
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HashError::Malformed(raw.to_string()));
        }
        Ok(Self(raw.to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Digits after the `sha256:` prefix.
    pub fn hex(&self) -> &str {
        self.0.strip_prefix(HASH_PREFIX).unwrap_or(&self.0)
    }

    /// First `n` hex digits, for compact display.
    pub fn short(&self, n: usize) -> &str {
        let hex = self.hex();
        &hex[..n.min(hex.len())]
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Hash {
    type Err = HashError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    pub hash: Hash,
    pub uri: String,
    pub size: u64,
    pub format: Format,
}

impl Artifact {
    pub fn new(hash: Hash, uri: impl Into<String>, size: u64, format: Format) -> Self {
        Self {
            hash,
            uri: uri.into(),
            size,
            format,
        }
    }
}

/// Provenance of a claim: which tool, at which version, with which parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Method {
    pub tool: String,
    pub version: String,
    pub params: serde_json::Value,
}

impl Method {
    pub fn new(tool: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            tool: tool.into(),
            version: version.into(),
            params: serde_json::Value::Null,
        }
    }

    pub fn with_params(mut self, params: serde_json::Value) -> Self {
        self.params = params;
        self
    }
}

/// One graded statement about one subject.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Claim {
    pub id: String,
    pub domain: Domain,
    pub subject: String,
    pub predicate: String,
    pub value: serde_json::Value,
    pub grade: Grade,
    pub evidence: Vec<Hash>,
    pub counter: Vec<Hash>,
    pub method: Method,
    pub inputs_hash: Hash,
    pub created_at: String,
}

impl Claim {
    /// Build a claim. The id is content-derived, so re-running an identical
    /// probe produces the same id and the ledger dedupes it.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        domain: Domain,
        subject: impl Into<String>,
        predicate: impl Into<String>,
        value: serde_json::Value,
        grade: Grade,
        evidence: Vec<Hash>,
        method: Method,
        inputs_hash: Hash,
    ) -> Self {
        let subject = subject.into();
        let predicate = predicate.into();
        let id = Self::derive_id(domain, &subject, &predicate, &value, grade, &method);
        Self {
            id,
            domain,
            subject,
            predicate,
            value,
            grade,
            evidence,
            counter: Vec::new(),
            method,
            inputs_hash,
            created_at: now_rfc3339(),
        }
    }

    fn derive_id(
        domain: Domain,
        subject: &str,
        predicate: &str,
        value: &serde_json::Value,
        grade: Grade,
        method: &Method,
    ) -> String {
        let canonical = format!(
            "{}|{}|{}|{}|{}|{}|{}",
            domain.as_str(),
            subject,
            predicate,
            value,
            grade.as_str(),
            method.tool,
            method.version
        );
        format!("c-{}", Hash::of_bytes(canonical.as_bytes()).short(16))
    }

    pub fn with_counter(mut self, counter: Vec<Hash>) -> Self {
        self.counter = counter;
        self
    }

    pub fn has_evidence(&self) -> bool {
        !self.evidence.is_empty()
    }

    pub fn requires_evidence(&self) -> bool {
        self.grade.requires_evidence()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_round_trips_and_validates() {
        let h = Hash::of_bytes(b"anastylosis");
        assert!(h.as_str().starts_with(HASH_PREFIX));
        assert_eq!(h.hex().len(), 64);
        assert_eq!(Hash::parse(h.as_str()).expect("valid hash"), h);
        assert!(Hash::parse("md5:abc").is_err());
        assert!(Hash::parse("sha256:xyz").is_err());
    }

    #[test]
    fn grades_serialize_lowercase_and_require_evidence() {
        assert_eq!(serde_json::to_string(&Grade::O).unwrap(), "\"o\"");
        assert!(Grade::O.requires_evidence());
        assert!(Grade::D.requires_evidence());
        assert!(!Grade::I.requires_evidence());
        assert!(!Grade::S.requires_evidence());
    }

    #[test]
    fn claim_ids_are_deterministic() {
        let method = Method::new("test", "0");
        let h = Hash::of_bytes(b"x");
        let a = Claim::new(
            Domain::Unknown,
            h.to_string(),
            "format",
            serde_json::json!("elf"),
            Grade::O,
            vec![h.clone()],
            method.clone(),
            h.clone(),
        );
        let b = Claim::new(
            Domain::Unknown,
            h.to_string(),
            "format",
            serde_json::json!("elf"),
            Grade::O,
            vec![h.clone()],
            method,
            h,
        );
        assert_eq!(a.id, b.id);
    }

    #[test]
    fn level_round_trips_and_orders() {
        assert_eq!(Level::L2.as_str(), "L2");
        assert_eq!(Level::L3.to_string(), "L3");
        assert_eq!("l2".parse::<Level>().expect("parse"), Level::L2);
        assert!("L9".parse::<Level>().is_err());
        assert!(Level::L2.runs_drivers());
        assert!(!Level::L1.runs_drivers());
        assert!(Level::L3.needs_emit_ring());
        assert!(Level::L2 < Level::L3);
        assert_eq!(serde_json::to_string(&Level::L4).unwrap(), "\"l4\"");
    }

    #[test]
    fn rfc3339_epoch_is_stable() {
        assert_eq!(rfc3339_from_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_from_unix(1_700_000_000), "2023-11-14T22:13:20Z");
    }
}
