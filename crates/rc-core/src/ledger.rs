use crate::{Claim, Grade, Hash, HashError};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    #[error("io error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid claim json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid hash: {0}")]
    Hash(#[from] HashError),
}

impl LedgerError {
    fn io(path: impl AsRef<Path>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.as_ref().to_path_buf(),
            source,
        }
    }
}

/// Append-only, content-addressed collection of claims.
///
/// The ledger is the single source of truth. `push` dedupes by claim id, so
/// replaying an identical probe is a no-op rather than a duplicate.
#[derive(Debug, Clone, Default)]
pub struct Ledger {
    claims: Vec<Claim>,
}

impl Ledger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a claim. Returns `false` when the claim id is already present.
    pub fn push(&mut self, claim: Claim) -> bool {
        if self.claims.iter().any(|c| c.id == claim.id) {
            return false;
        }
        self.claims.push(claim);
        true
    }

    pub fn extend<I: IntoIterator<Item = Claim>>(&mut self, claims: I) {
        for claim in claims {
            self.push(claim);
        }
    }

    pub fn claims(&self) -> &[Claim] {
        &self.claims
    }

    pub fn len(&self) -> usize {
        self.claims.len()
    }

    pub fn is_empty(&self) -> bool {
        self.claims.is_empty()
    }

    pub fn count(&self, grade: Grade) -> usize {
        self.claims.iter().filter(|c| c.grade == grade).count()
    }

    /// Write one compact JSON object per line.
    pub fn write_jsonl(&self, path: impl AsRef<Path>) -> Result<(), LedgerError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| LedgerError::io(parent, e))?;
        }
        let file = File::create(path).map_err(|e| LedgerError::io(path, e))?;
        let mut writer = BufWriter::new(file);
        for claim in &self.claims {
            serde_json::to_writer(&mut writer, claim)?;
            writer
                .write_all(b"\n")
                .map_err(|e| LedgerError::io(path, e))?;
        }
        writer.flush().map_err(|e| LedgerError::io(path, e))?;
        Ok(())
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let path = path.as_ref();
        let file = File::open(path).map_err(|e| LedgerError::io(path, e))?;
        let mut ledger = Self::new();
        for (line_no, line) in BufReader::new(file).lines().enumerate() {
            let line = line.map_err(|e| LedgerError::io(path, e))?;
            if line.trim().is_empty() {
                continue;
            }
            let claim: Claim = serde_json::from_str(&line).map_err(|source| LedgerError::Io {
                path: PathBuf::from(format!("{}:{}", path.display(), line_no + 1)),
                source: std::io::Error::new(std::io::ErrorKind::InvalidData, source),
            })?;
            ledger.push(claim);
        }
        Ok(ledger)
    }

    /// Diff `self` (the baseline) against `other` (the comparison).
    ///
    /// Claims are grouped by `(subject, predicate)` and compared as multisets
    /// of `(id, grade, value)`. Identical entries cancel out; leftover entries
    /// sharing an id are reported as changed (a mutated grade/value with the
    /// stale id kept), and remaining leftovers under a key present on both
    /// sides are paired as content changes (the id is content-derived, so a
    /// value edit normally changes the id too). Excess entries are added or
    /// removed. All lists are ordered deterministically.
    pub fn diff(&self, other: &Ledger) -> LedgerDiff {
        let before = claim_index(self);
        let after = claim_index(other);

        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut changed = Vec::new();

        let keys: std::collections::BTreeSet<&(String, String)> =
            before.keys().chain(after.keys()).collect();
        for key in keys {
            let mut olds = before.get(key).cloned().unwrap_or_default();
            let mut news = after.get(key).cloned().unwrap_or_default();

            // Identical (id, grade, value) entries cancel as a multiset.
            cancel_exact(&mut olds, &mut news);

            // Same id on both sides but different grade/value: a mutation that
            // kept the stale id, or a regrade.
            let mut paired_olds = Vec::new();
            for old in olds {
                match news.iter().position(|new| new.id == old.id) {
                    Some(pos) => {
                        let new = news.remove(pos);
                        changed.push(ChangedClaim::from_entries(key, &old, &new));
                    }
                    None => paired_olds.push(old),
                }
            }

            // Different ids under a shared key: pair them in sorted order as
            // content changes; any excess is a genuine add/remove.
            let mut olds = paired_olds.into_iter();
            let mut news = news.into_iter();
            loop {
                match (olds.next(), news.next()) {
                    (Some(old), Some(new)) => {
                        changed.push(ChangedClaim::from_entries(key, &old, &new));
                    }
                    (Some(old), None) => removed.push(ClaimRef::from_key(key, &old.id)),
                    (None, Some(new)) => added.push(ClaimRef::from_key(key, &new.id)),
                    (None, None) => break,
                }
            }
        }

        LedgerDiff {
            added,
            removed,
            changed,
        }
    }
}

/// One ledger entry as compared by [`Ledger::diff`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ClaimEntry {
    id: String,
    grade: String,
    value: String,
}

/// Group claims by `(subject, predicate)`, keeping every copy, sorted so the
/// multiset comparison is deterministic.
fn claim_index(ledger: &Ledger) -> BTreeMap<(String, String), Vec<ClaimEntry>> {
    let mut index: BTreeMap<(String, String), Vec<ClaimEntry>> = BTreeMap::new();
    for claim in ledger.claims() {
        index
            .entry((claim.subject.clone(), claim.predicate.clone()))
            .or_default()
            .push(ClaimEntry {
                id: claim.id.clone(),
                grade: claim.grade.as_str().to_string(),
                value: claim.value.to_string(),
            });
    }
    for entries in index.values_mut() {
        entries.sort();
    }
    index
}

/// Remove equal entries from both lists (multiset cancellation).
fn cancel_exact(olds: &mut Vec<ClaimEntry>, news: &mut Vec<ClaimEntry>) {
    let mut i = 0;
    while i < olds.len() {
        match news.iter().position(|new| new == &olds[i]) {
            Some(pos) => {
                news.remove(pos);
                olds.remove(i);
            }
            None => i += 1,
        }
    }
}

/// Identity of one claim in a [`LedgerDiff`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimRef {
    pub subject: String,
    pub predicate: String,
    pub id: String,
}

impl ClaimRef {
    fn from_key((subject, predicate): &(String, String), id: &str) -> Self {
        Self {
            subject: subject.clone(),
            predicate: predicate.clone(),
            id: id.to_string(),
        }
    }
}

/// A claim that kept its `(subject, predicate)` but whose content changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedClaim {
    pub subject: String,
    pub predicate: String,
    /// Claim id before and after; equal when only grade/value changed.
    pub before: String,
    pub after: String,
    pub before_grade: String,
    pub after_grade: String,
    /// Canonical JSON value before and after.
    pub before_value: String,
    pub after_value: String,
}

impl ChangedClaim {
    fn from_entries(key: &(String, String), before: &ClaimEntry, after: &ClaimEntry) -> Self {
        Self {
            subject: key.0.clone(),
            predicate: key.1.clone(),
            before: before.id.clone(),
            after: after.id.clone(),
            before_grade: before.grade.clone(),
            after_grade: after.grade.clone(),
            before_value: before.value.clone(),
            after_value: after.value.clone(),
        }
    }
}

/// Structural difference between two ledgers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LedgerDiff {
    pub added: Vec<ClaimRef>,
    pub removed: Vec<ClaimRef>,
    pub changed: Vec<ChangedClaim>,
}

impl LedgerDiff {
    /// True when the ledgers have the same claims.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

/// Content-addressed artifact store rooted at `<out>/artifacts/<hex>`.
#[derive(Debug, Clone)]
pub struct ArtifactStore {
    root: PathBuf,
}

impl ArtifactStore {
    pub fn new(out_dir: impl AsRef<Path>) -> Self {
        Self {
            root: out_dir.as_ref().join("artifacts"),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn path_for(&self, hash: &Hash) -> PathBuf {
        self.root.join(hash.hex())
    }

    pub fn contains(&self, hash: &Hash) -> bool {
        self.path_for(hash).is_file()
    }

    pub fn put_bytes(&self, bytes: &[u8]) -> Result<Hash, LedgerError> {
        let hash = Hash::of_bytes(bytes);
        let path = self.path_for(&hash);
        if !path.is_file() {
            fs::create_dir_all(&self.root).map_err(|e| LedgerError::io(&self.root, e))?;
            fs::write(&path, bytes).map_err(|e| LedgerError::io(&path, e))?;
        }
        Ok(hash)
    }

    /// Copy `src` into the store, naming it by the hash of its bytes.
    pub fn put_file(&self, src: impl AsRef<Path>) -> Result<Hash, LedgerError> {
        let src = src.as_ref();
        let mut file = File::open(src).map_err(|e| LedgerError::io(src, e))?;
        let hash = Hash::of_reader(&mut file).map_err(|e| LedgerError::io(src, e))?;
        let path = self.path_for(&hash);
        if !path.is_file() {
            fs::create_dir_all(&self.root).map_err(|e| LedgerError::io(&self.root, e))?;
            fs::copy(src, &path).map_err(|e| LedgerError::io(src, e))?;
        }
        Ok(hash)
    }

    pub fn read(&self, hash: &Hash) -> Result<Vec<u8>, LedgerError> {
        let path = self.path_for(hash);
        fs::read(&path).map_err(|e| LedgerError::io(path, e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Domain, Method};

    fn claim(id_subject: &str, grade: Grade) -> Claim {
        claim_value(id_subject, id_subject, grade)
    }

    fn claim_value(subject: &str, value: &str, grade: Grade) -> Claim {
        let h = Hash::of_bytes(subject.as_bytes());
        let evidence = if grade.requires_evidence() {
            vec![h.clone()]
        } else {
            Vec::new()
        };
        Claim::new(
            Domain::Unknown,
            h.to_string(),
            "test.predicate",
            serde_json::json!({"subject": value}),
            grade,
            evidence,
            Method::new("test", "0"),
            h,
        )
    }

    #[test]
    fn push_dedupes_by_id() {
        let mut ledger = Ledger::new();
        let c = claim("a", Grade::O);
        assert!(ledger.push(c.clone()));
        assert!(!ledger.push(c));
        assert_eq!(ledger.len(), 1);
    }

    #[test]
    fn jsonl_round_trips() {
        let dir = std::env::temp_dir().join(format!("rc-core-ledger-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("evidence.jsonl");

        let mut ledger = Ledger::new();
        ledger.push(claim("a", Grade::O));
        ledger.push(claim("b", Grade::I));
        ledger.write_jsonl(&path).unwrap();

        let loaded = Ledger::load(&path).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded.count(Grade::O), 1);
        assert_eq!(loaded.claims()[0].id, ledger.claims()[0].id);

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn diff_of_identical_ledgers_is_empty() {
        let mut a = Ledger::new();
        a.push(claim("a", Grade::O));
        a.push(claim("b", Grade::I));

        let mut b = Ledger::new();
        b.push(claim("a", Grade::O));
        b.push(claim("b", Grade::I));

        assert!(a.diff(&b).is_empty());
    }

    #[test]
    fn diff_reports_added_claim() {
        let mut a = Ledger::new();
        a.push(claim("a", Grade::O));

        let mut b = a.clone();
        b.push(claim("b", Grade::O));

        let diff = a.diff(&b);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].predicate, "test.predicate");
        assert!(diff.removed.is_empty());
        assert!(diff.changed.is_empty());
    }

    #[test]
    fn diff_reports_removed_claim() {
        let mut a = Ledger::new();
        a.push(claim("a", Grade::O));
        a.push(claim("b", Grade::O));

        let mut b = Ledger::new();
        b.push(claim("a", Grade::O));

        let diff = a.diff(&b);
        assert!(diff.added.is_empty());
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].subject, claim("b", Grade::O).subject);
        assert!(diff.changed.is_empty());
    }

    #[test]
    fn diff_reports_regraded_claim_as_changed() {
        let mut a = Ledger::new();
        a.push(claim("a", Grade::O));

        let mut b = Ledger::new();
        b.push(claim("a", Grade::I));

        let diff = a.diff(&b);
        assert!(diff.added.is_empty());
        assert!(diff.removed.is_empty());
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.changed[0].before, a.claims()[0].id);
        assert_eq!(diff.changed[0].after, b.claims()[0].id);
        assert_ne!(diff.changed[0].before, diff.changed[0].after);
    }

    #[test]
    fn diff_detects_value_only_mutation_with_stale_id() {
        let mut a = Ledger::new();
        a.push(claim("a", Grade::I));

        let mut b = a.clone();
        b.claims[0].value = serde_json::json!({"subject": "mutated"});
        assert_eq!(b.claims[0].id, a.claims[0].id);

        let diff = a.diff(&b);
        assert!(diff.added.is_empty());
        assert!(diff.removed.is_empty());
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.changed[0].before, diff.changed[0].after);
        assert_ne!(diff.changed[0].before_value, diff.changed[0].after_value);
    }

    #[test]
    fn diff_reports_duplicate_claim_added_and_removed() {
        let mut a = Ledger::new();
        a.push(claim_value("a", "one", Grade::I));

        let mut b = a.clone();
        let duplicate = claim_value("a", "two", Grade::I);
        b.push(duplicate.clone());

        let diff = a.diff(&b);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].id, duplicate.id);
        assert!(diff.removed.is_empty());
        assert!(diff.changed.is_empty());

        let diff = b.diff(&a);
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].id, duplicate.id);
        assert!(diff.added.is_empty());
        assert!(diff.changed.is_empty());
    }

    #[test]
    fn diff_of_identical_duplicate_sets_is_empty() {
        let mut a = Ledger::new();
        for value in ["one", "two"] {
            a.push(claim_value("a", value, Grade::I));
        }

        let mut b = Ledger::new();
        for value in ["two", "one"] {
            b.push(claim_value("a", value, Grade::I));
        }

        assert!(a.diff(&b).is_empty());
    }

    #[test]
    fn artifact_store_is_content_addressed() {
        let dir = std::env::temp_dir().join(format!("rc-core-store-{}", std::process::id()));
        let store = ArtifactStore::new(&dir);
        let hash = store.put_bytes(b"payload").unwrap();
        assert!(store.path_for(&hash).ends_with(hash.hex()));
        assert_eq!(store.read(&hash).unwrap(), b"payload");
        assert!(store.put_bytes(b"payload").is_ok());
        fs::remove_dir_all(&dir).ok();
    }
}
