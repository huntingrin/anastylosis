use crate::{Claim, Grade, Hash, HashError};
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
        let h = Hash::of_bytes(id_subject.as_bytes());
        let evidence = if grade.requires_evidence() {
            vec![h.clone()]
        } else {
            Vec::new()
        };
        Claim::new(
            Domain::Unknown,
            h.to_string(),
            "test.predicate",
            serde_json::json!({"subject": id_subject}),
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
