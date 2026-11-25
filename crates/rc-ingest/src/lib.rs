//! rc-ingest: L0/L1 auto-detection.
//!
//! L0 is magic-byte format sniffing. L1 is a cheap needle scan over the first
//! 256 KiB. Archive entry enumeration arrives with rc-driver-web/native in M1;
//! the target graph already carries child nodes and edges so it can be filled
//! without changing the schema.

use rc_core::{Artifact, Claim, Domain, Format, Grade, Hash, Method};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Default graph depth. Root is depth 0, so at most four nested levels.
pub const DEFAULT_DEPTH_LIMIT: usize = 4;

/// Bytes scanned for L1 fingerprints.
pub const SNIFF_WINDOW: usize = 256 * 1024;

/// `(needle, profile)` table used at L1.
pub const FINGERPRINTS: &[(&str, &str)] = &[
    ("UnityPlayer", "unity"),
    ("il2cpp", "unity"),
    ("libunity.so", "unity"),
    ("AndroidManifest.xml", "android"),
    ("package.json", "node-project"),
    ("Cargo.toml", "rust-project"),
    ("ftypmp4", "mp4-container"),
];

#[derive(Debug, thiserror::Error)]
pub enum IngestError {
    #[error("failed to read {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("unsupported target: {0}")]
    Unsupported(String),
}

fn io_error(path: &Path, source: io::Error) -> IngestError {
    IngestError::Io {
        path: path.display().to_string(),
        source,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetNode {
    pub artifact: Artifact,
    /// Declared driver id, when ingest knows which driver owns this node.
    pub driver: Option<String>,
    pub detect: Grade,
    pub profile: Vec<String>,
}

impl TargetNode {
    pub fn new(artifact: Artifact) -> Self {
        Self {
            artifact,
            driver: None,
            detect: Grade::O,
            profile: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Edge {
    pub from: Hash,
    pub to: Hash,
    pub relation: String,
}

/// Root artifact plus the (possibly partial) graph discovered from it.
///
/// Unclaimed nodes are legal: M0 does not enumerate archives, so a graph may
/// contain only its root. `claims` is the evidence produced while classifying.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetGraph {
    pub root: Hash,
    pub nodes: Vec<TargetNode>,
    pub edges: Vec<Edge>,
    #[serde(default)]
    pub claims: Vec<Claim>,
}

impl TargetGraph {
    pub fn new(root: TargetNode) -> Self {
        Self {
            root: root.artifact.hash.clone(),
            nodes: vec![root],
            edges: Vec::new(),
            claims: Vec::new(),
        }
    }

    pub fn node(&self, hash: &Hash) -> Option<&TargetNode> {
        self.nodes.iter().find(|n| &n.artifact.hash == hash)
    }

    /// Insert a node unless a node with the same artifact hash exists.
    pub fn insert(&mut self, node: TargetNode) -> bool {
        if self.node(&node.artifact.hash).is_some() {
            return false;
        }
        self.nodes.push(node);
        true
    }

    pub fn add_edge(&mut self, from: Hash, to: Hash, relation: impl Into<String>) -> bool {
        if self.node(&from).is_none() || self.node(&to).is_none() {
            return false;
        }
        if self.edges.iter().any(|e| e.from == from && e.to == to) {
            return false;
        }
        self.edges.push(Edge {
            from,
            to,
            relation: relation.into(),
        });
        true
    }

    /// BFS depth of a node from the root. `None` means unreachable.
    pub fn depth_of(&self, target: &Hash) -> Option<usize> {
        let mut frontier = vec![self.root.clone()];
        let mut seen = vec![self.root.clone()];
        let mut depth = 0;
        while !frontier.is_empty() {
            if frontier.iter().any(|h| h == target) {
                return Some(depth);
            }
            let mut next = Vec::new();
            for hash in &frontier {
                for edge in self.edges.iter().filter(|e| &e.from == hash) {
                    if !seen.contains(&edge.to) {
                        seen.push(edge.to.clone());
                        next.push(edge.to.clone());
                    }
                }
            }
            frontier = next;
            depth += 1;
        }
        None
    }
}

#[derive(Debug, Clone)]
pub struct Ingest {
    pub depth_limit: usize,
}

impl Default for Ingest {
    fn default() -> Self {
        Self {
            depth_limit: DEFAULT_DEPTH_LIMIT,
        }
    }
}

impl Ingest {
    pub fn new(depth_limit: usize) -> Self {
        Self { depth_limit }
    }

    /// Classify a local path or an `http(s)` URL. URLs are not fetched in M0.
    pub fn classify(&self, target: &str) -> Result<TargetGraph, IngestError> {
        if is_url(target) {
            Ok(self.classify_url(target))
        } else {
            self.classify_path(Path::new(target))
        }
    }

    /// Archive-aware classification path. Identical to [`Ingest::classify`] in
    /// this build step; ZIP/APK enumeration arrives with the zip-capable reader.
    pub fn classify_with_archives(&self, target: &str) -> Result<TargetGraph, IngestError> {
        self.classify(target)
    }

    fn classify_url(&self, url: &str) -> TargetGraph {
        let hash = Hash::of_bytes(url.as_bytes());
        let artifact = Artifact::new(hash.clone(), url, 0, Format::Unknown);
        let mut node = TargetNode::new(artifact);
        node.driver = Some("rc-driver-web".to_string());
        node.detect = Grade::I;
        node.profile = vec!["web".to_string()];

        let mut graph = TargetGraph::new(node);
        let method = Method::new("rc-ingest", env!("CARGO_PKG_VERSION"))
            .with_params(json!({"layer": "L0", "mode": "url"}));
        graph.claims.push(Claim::new(
            Domain::Web,
            hash.to_string(),
            "target.web",
            json!({"uri": url, "note": "web target not yet expanded"}),
            Grade::I,
            Vec::new(),
            method,
            hash,
        ));
        graph
    }

    fn classify_path(&self, path: &Path) -> Result<TargetGraph, IngestError> {
        let mut file = File::open(path).map_err(|e| io_error(path, e))?;
        let size = file.metadata().map_err(|e| io_error(path, e))?.len();

        let mut window = vec![0u8; SNIFF_WINDOW];
        let mut filled = 0;
        while filled < SNIFF_WINDOW {
            match file.read(&mut window[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(io_error(path, e)),
            }
        }
        window.truncate(filled);

        file.seek(SeekFrom::Start(0))
            .map_err(|e| io_error(path, e))?;
        let hash = Hash::of_reader(&mut file).map_err(|e| io_error(path, e))?;

        let format = sniff_container(&window);
        let profiles = fingerprint_profiles(&window);
        let detect = if profiles.is_empty() {
            Grade::O
        } else {
            Grade::D
        };

        let uri = fs::canonicalize(path)
            .unwrap_or_else(|_| PathBuf::from(path))
            .display()
            .to_string();
        let artifact = Artifact::new(hash.clone(), uri, size, format);
        let mut node = TargetNode::new(artifact);
        node.profile = profiles.clone();
        node.detect = detect;

        let mut graph = TargetGraph::new(node);
        let domain = format.default_domain();
        let method = Method::new("rc-ingest", env!("CARGO_PKG_VERSION"))
            .with_params(json!({"layer": "L0", "window": SNIFF_WINDOW}));
        graph.claims.push(Claim::new(
            domain,
            hash.to_string(),
            "format",
            json!({"format": format.as_str(), "by": "magic-bytes"}),
            Grade::O,
            vec![hash.clone()],
            method.clone(),
            hash.clone(),
        ));

        let method = Method::new("rc-ingest", env!("CARGO_PKG_VERSION"))
            .with_params(json!({"layer": "L1", "window": SNIFF_WINDOW}));
        for (needle, profile) in fingerprint_hits(&window) {
            graph.claims.push(Claim::new(
                domain,
                hash.to_string(),
                "profile.fingerprint",
                json!({"profile": profile, "needle": needle}),
                Grade::D,
                vec![hash.clone()],
                method.clone(),
                hash.clone(),
            ));
        }

        Ok(graph)
    }

    /// Attach a child node, enforcing the depth limit and hash dedupe.
    /// Returns `false` when the node would exceed the limit or already exists.
    pub fn attach(&self, graph: &mut TargetGraph, parent: &Hash, node: TargetNode) -> bool {
        let Some(parent_depth) = graph.depth_of(parent) else {
            return false;
        };
        if parent_depth + 1 > self.depth_limit {
            return false;
        }
        let child = node.artifact.hash.clone();
        if graph.node(&child).is_some() {
            return false;
        }
        if !graph.insert(node) {
            return false;
        }
        graph.add_edge(parent.clone(), child, "contains")
    }
}

pub fn is_url(target: &str) -> bool {
    target.starts_with("http://") || target.starts_with("https://")
}

/// Magic-byte sniff, in the documented order.
pub fn sniff(bytes: &[u8]) -> Format {
    if bytes.starts_with(b"PK\x03\x04") {
        Format::Zip
    } else if bytes.starts_with(b"\x7fELF") {
        Format::Elf
    } else if bytes.starts_with(b"MZ") {
        Format::Pe
    } else if bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
    {
        Format::MachO
    } else if bytes.len() >= 8 && &bytes[4..8] == b"ftyp" {
        Format::Mp4
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Format::Png
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Format::Jpeg
    } else if bytes.starts_with(b"%PDF") {
        Format::Pdf
    } else if !bytes.is_empty() && std::str::from_utf8(bytes).is_ok() {
        Format::Text
    } else {
        Format::Unknown
    }
}

/// Sniff plus the one container upgrade M0 can do without a zip reader:
/// a ZIP carrying `AndroidManifest.xml` in its sniff window is an APK.
pub fn sniff_container(bytes: &[u8]) -> Format {
    let format = sniff(bytes);
    if format == Format::Zip && contains(bytes, b"AndroidManifest.xml") {
        Format::Apk
    } else {
        format
    }
}

pub fn fingerprint_hits(bytes: &[u8]) -> Vec<(&'static str, &'static str)> {
    let mut hits = Vec::new();
    for (needle, profile) in FINGERPRINTS {
        if contains(bytes, needle.as_bytes()) {
            hits.push((*needle, *profile));
        }
    }
    hits
}

pub fn fingerprint_profiles(bytes: &[u8]) -> Vec<String> {
    let mut profiles: Vec<String> = Vec::new();
    for (_, profile) in fingerprint_hits(bytes) {
        if !profiles.iter().any(|p| p == profile) {
            profiles.push(profile.to_string());
        }
    }
    profiles
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../rc-cli/tests/fixtures")
    }

    #[test]
    fn sniff_matrix_covers_all_fixtures() {
        let cases = [
            ("sample.elf", Format::Elf),
            ("sample.mp4", Format::Mp4),
            ("sample.png", Format::Png),
            ("sample.pdf", Format::Pdf),
            ("sample.zip", Format::Zip),
            ("unknown.bin", Format::Unknown),
        ];
        for (name, expected) in cases {
            let bytes = fs::read(fixtures_dir().join(name)).expect("fixture readable");
            assert_eq!(sniff(&bytes), expected, "sniff mismatch for {name}");
        }
    }

    #[test]
    fn zip_with_android_manifest_upgrades_to_apk() {
        let mut bytes = b"PK\x03\x04".to_vec();
        bytes.extend_from_slice(b"AndroidManifest.xml");
        assert_eq!(sniff(&bytes), Format::Zip);
        assert_eq!(sniff_container(&bytes), Format::Apk);
    }

    #[test]
    fn fingerprints_are_d_graded_claims() {
        let dir = fixtures_dir();
        let graph = Ingest::default()
            .classify(dir.join("sample.elf").to_str().unwrap())
            .expect("classify elf");
        assert_eq!(graph.nodes.len(), 1);
        assert!(graph.nodes[0].profile.contains(&"unity".to_string()));
        let fingerprints: Vec<_> = graph
            .claims
            .iter()
            .filter(|c| c.predicate == "profile.fingerprint")
            .collect();
        assert!(!fingerprints.is_empty());
        assert!(fingerprints.iter().all(|c| c.grade == Grade::D));
        assert!(fingerprints.iter().all(|c| !c.evidence.is_empty()));
    }

    #[test]
    fn nodes_dedupe_by_hash() {
        let mut graph = TargetGraph::new(TargetNode::new(Artifact::new(
            Hash::of_bytes(b"root"),
            "root",
            1,
            Format::Unknown,
        )));
        let node = TargetNode::new(Artifact::new(
            Hash::of_bytes(b"child"),
            "child",
            1,
            Format::Text,
        ));
        assert_eq!(graph.nodes.len(), 1);
        assert!(graph.insert(node.clone()));
        assert!(!graph.insert(node));
        assert_eq!(graph.nodes.len(), 2);
    }

    #[test]
    fn attach_enforces_depth_limit() {
        let ingest = Ingest::new(2);
        let root_hash = Hash::of_bytes(b"root");
        let mut graph = TargetGraph::new(TargetNode::new(Artifact::new(
            root_hash.clone(),
            "root",
            1,
            Format::Unknown,
        )));

        let mut parent = root_hash;
        for level in 1..=2 {
            let hash = Hash::of_bytes(format!("child-{level}").as_bytes());
            let node = TargetNode::new(Artifact::new(hash.clone(), "child", 1, Format::Text));
            assert!(ingest.attach(&mut graph, &parent, node), "level {level}");
            parent = hash;
        }
        let too_deep = TargetNode::new(Artifact::new(
            Hash::of_bytes(b"child-3"),
            "child",
            1,
            Format::Text,
        ));
        assert!(!ingest.attach(&mut graph, &parent, too_deep));
        assert_eq!(graph.depth_of(&parent), Some(2));
    }

    #[test]
    fn archive_path_matches_classify_in_this_wave() {
        let path = fixtures_dir().join("sample.elf");
        let target = path.to_str().unwrap();
        let plain = Ingest::default().classify(target).expect("classify");
        let archives = Ingest::default()
            .classify_with_archives(target)
            .expect("classify_with_archives");
        assert_eq!(plain.root, archives.root);
        assert_eq!(plain.nodes.len(), archives.nodes.len());
        assert_eq!(
            plain
                .claims
                .iter()
                .map(|c| c.predicate.as_str())
                .collect::<Vec<_>>(),
            archives
                .claims
                .iter()
                .map(|c| c.predicate.as_str())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn urls_are_inferred_and_unfetched() {
        let graph = Ingest::default()
            .classify("https://example.com/game")
            .expect("url classifies");
        assert_eq!(graph.nodes[0].detect, Grade::I);
        assert_eq!(graph.nodes[0].driver.as_deref(), Some("rc-driver-web"));
        assert_eq!(graph.claims[0].predicate, "target.web");
        assert_eq!(graph.claims[0].grade, Grade::I);
        assert!(graph.claims[0].evidence.is_empty());
    }
}
