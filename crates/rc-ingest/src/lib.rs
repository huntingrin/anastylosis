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
use std::path::{Component, Path, PathBuf};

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
        if path.is_dir() {
            if is_bundle(path) {
                return self.classify_bundle(path);
            }
            return Err(IngestError::Unsupported(format!(
                "{} is a directory, not a macOS .app bundle",
                path.display()
            )));
        }

        let (hash, size, window) = inspect_file(path)?;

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

    /// Classify a macOS `.app` bundle. The root node owns the bundle's
    /// executable: its bytes are what a driver can read and hash, while the
    /// bundle root and Info.plist are kept as claims so the bundle survives
    /// canonicalization.
    fn classify_bundle(&self, root: &Path) -> Result<TargetGraph, IngestError> {
        let executable = bundle_executable(root)?;
        let bundle_uri = fs::canonicalize(root)
            .unwrap_or_else(|_| PathBuf::from(root))
            .display()
            .to_string();
        let exe_uri = fs::canonicalize(&executable)
            .unwrap_or_else(|_| executable.clone())
            .display()
            .to_string();
        let (hash, size, window) = inspect_file(Path::new(&exe_uri))?;
        let format = sniff_container(&window);

        let artifact = Artifact::new(hash.clone(), exe_uri.clone(), size, format);
        let mut node = TargetNode::new(artifact);
        node.driver = Some("rc-driver-desktop".to_string());
        node.detect = Grade::O;
        node.profile = vec!["macos-bundle".to_string()];

        let mut graph = TargetGraph::new(node);
        let method = Method::new("rc-ingest", env!("CARGO_PKG_VERSION")).with_params(json!({
            "layer": "L0",
            "mode": "bundle",
            "bundle": bundle_uri,
            "executable": exe_uri,
            "window": SNIFF_WINDOW,
        }));
        graph.claims.push(Claim::new(
            Domain::Desktop,
            hash.to_string(),
            "format",
            json!({"format": format.as_str(), "by": "bundle-executable"}),
            Grade::O,
            vec![hash.clone()],
            method.clone(),
            hash.clone(),
        ));
        graph.claims.push(Claim::new(
            Domain::Desktop,
            hash.to_string(),
            "target.bundle",
            json!({
                "bundle": bundle_uri,
                "executable": exe_uri,
                "plist": bundle_info_plist(root).map(|p| p.display().to_string()),
                "size": size,
            }),
            Grade::O,
            vec![hash.clone()],
            method,
            hash,
        ));

        Ok(graph)
    }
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

/// True when `path` is a directory laid out as a macOS app bundle.
pub fn is_bundle(path: &Path) -> bool {
    path.is_dir()
        && (path.extension().is_some_and(|ext| ext == "app")
            || path.join("Contents/Info.plist").is_file())
}

/// The `Info.plist` belonging to a bundle root or bundle executable. The
/// candidate order matches `rc-driver-desktop`: `Contents/Info.plist`, the
/// binary's sibling plist, `../Info.plist` for a `MacOS` parent, then any
/// enclosing `*.app`.
pub fn bundle_info_plist(path: &Path) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if path.is_dir() {
        candidates.push(path.join("Contents/Info.plist"));
    }
    if let Some(parent) = path.parent() {
        if parent.file_name().is_some_and(|name| name == "MacOS") {
            candidates.push(parent.join("../Info.plist"));
        } else {
            candidates.push(parent.join("Info.plist"));
        }
    }
    for ancestor in path.ancestors() {
        if ancestor.extension().is_some_and(|ext| ext == "app") {
            candidates.push(ancestor.join("Contents/Info.plist"));
        }
    }
    candidates
        .into_iter()
        .find(|candidate| candidate.is_file())
        .map(|candidate| fs::canonicalize(&candidate).unwrap_or(candidate))
}

/// The executable a bundle's root node should point at: the plist's
/// `CFBundleExecutable` when the plist is XML and readable, else the single
/// regular file under `Contents/MacOS`. Either path must resolve inside
/// `Contents/MacOS`; the plist value is untrusted input.
fn bundle_executable(root: &Path) -> Result<PathBuf, IngestError> {
    let macos = root.join("Contents/MacOS");
    let declared = bundle_info_plist(root)
        .and_then(|path| fs::read(path).ok())
        .and_then(|bytes| xml_string_field(&bytes, "CFBundleExecutable"));
    if let Some(name) = declared {
        if let Some(candidate) = declared_executable(&macos, &name) {
            return Ok(candidate);
        }
    }

    let macos_dir = fs::canonicalize(&macos).map_err(|e| io_error(&macos, e))?;
    let mut entries: Vec<PathBuf> = fs::read_dir(&macos)
        .map_err(|e| io_error(&macos, e))?
        .filter_map(Result::ok)
        .filter_map(|entry| confined_to(&macos_dir, &entry.path()))
        .filter(|path| path.is_file())
        .collect();
    entries.sort();
    if entries.len() == 1 {
        return Ok(entries.remove(0));
    }
    entries
        .into_iter()
        .find(|path| has_macho_magic(path))
        .ok_or_else(|| IngestError::Unsupported(format!("no executable in {}", macos.display())))
}

/// Resolve a declared `CFBundleExecutable`: it must be a bare file name (no
/// absolute path, separator, `.` or `..`) whose canonical form stays inside the
/// bundle's `Contents/MacOS`, so a symlinked entry cannot escape.
fn declared_executable(macos: &Path, name: &str) -> Option<PathBuf> {
    let mut parts = Path::new(name).components();
    match (parts.next(), parts.next()) {
        (Some(Component::Normal(part)), None) if part == name => {}
        _ => return None,
    }
    let macos_dir = fs::canonicalize(macos).ok()?;
    confined_to(&macos_dir, &macos.join(name)).filter(|path| path.is_file())
}

/// Canonical `candidate` when it resolves inside the canonical `dir`.
fn confined_to(dir: &Path, candidate: &Path) -> Option<PathBuf> {
    let candidate = fs::canonicalize(candidate).ok()?;
    candidate.starts_with(dir).then_some(candidate)
}

fn has_macho_magic(path: &Path) -> bool {
    let mut magic = [0u8; 4];
    File::open(path)
        .and_then(|mut file| file.read_exact(&mut magic))
        .is_ok()
        && matches!(
            magic,
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xcf, 0xfa, 0xed, 0xfe]
                | [0xca, 0xfe, 0xba, 0xbe]
        )
}

/// Read the first `<string>` after `<key>$key</key>` in an XML plist. Binary
/// plists and unexpected layouts return `None`.
fn xml_string_field(bytes: &[u8], key: &str) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let anchor = format!("<key>{key}</key>");
    let rest = &text[text.find(&anchor)? + anchor.len()..];
    let start = rest.find("<string>")? + "<string>".len();
    let end = rest[start..].find("</string>")? + start;
    Some(rest[start..end].trim().to_string())
}

/// Hash, size, and the L1 sniff window for one regular file.
fn inspect_file(path: &Path) -> Result<(Hash, u64, Vec<u8>), IngestError> {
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
    Ok((hash, size, window))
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

    fn plist_xml(executable: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>{executable}</string>
<key>CFBundleIdentifier</key><string>com.example.fixture</string>
</dict></plist>"#
        )
    }

    /// A minimal `.app` with one real executable, `Contents/MacOS/Fixture`.
    fn bundle_fixture(tag: &str) -> (PathBuf, PathBuf) {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let root = std::env::temp_dir().join(format!(
            "rc-ingest-{tag}-{}-{stamp}.app",
            std::process::id()
        ));
        let macos = root.join("Contents/MacOS");
        fs::create_dir_all(&macos).expect("macos dir");
        fs::copy(
            std::env::current_exe().expect("current exe"),
            macos.join("Fixture"),
        )
        .expect("copy exe");
        fs::write(root.join("Contents/Info.plist"), plist_xml("Fixture")).expect("write plist");
        (root, macos)
    }

    fn classify_uri(root: &Path) -> String {
        let graph = Ingest::default()
            .classify(root.to_str().expect("utf8 path"))
            .expect("classify bundle");
        graph.nodes[0].artifact.uri.clone()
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
    fn app_bundle_classifies_as_desktop_bundle() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let root = std::env::temp_dir().join(format!(
            "rc-ingest-bundle-{}-{stamp}.app",
            std::process::id()
        ));
        let macos = root.join("Contents/MacOS");
        fs::create_dir_all(&macos).expect("macos dir");
        let executable = macos.join("Fixture");
        fs::copy(std::env::current_exe().expect("current exe"), &executable).expect("copy exe");
        fs::write(
            root.join("Contents/Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>Fixture</string>
<key>CFBundleIdentifier</key><string>com.example.fixture</string>
</dict></plist>"#,
        )
        .expect("write plist");

        let graph = Ingest::default()
            .classify(root.to_str().expect("utf8 path"))
            .expect("classify bundle");
        assert_eq!(graph.nodes.len(), 1);
        let node = &graph.nodes[0];
        assert_eq!(node.driver.as_deref(), Some("rc-driver-desktop"));
        assert_eq!(node.artifact.format, Format::MachO);
        assert_eq!(
            node.artifact.size,
            fs::metadata(&executable).expect("exe metadata").len()
        );
        assert!(
            node.artifact.uri.ends_with("Contents/MacOS/Fixture"),
            "root node should point at the bundle executable: {}",
            node.artifact.uri
        );
        let bundle = graph
            .claims
            .iter()
            .find(|claim| claim.predicate == "target.bundle")
            .expect("target.bundle claim");
        assert_eq!(bundle.grade, Grade::O);
        assert!(
            bundle.value["bundle"]
                .as_str()
                .expect("bundle root")
                .ends_with(".app")
        );
        assert_eq!(
            bundle_info_plist(&executable),
            Some(fs::canonicalize(root.join("Contents/Info.plist")).expect("canonical plist"))
        );

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn absolute_cf_bundle_executable_is_ignored() {
        let (root, _macos) = bundle_fixture("absolute");
        fs::write(root.join("Contents/Info.plist"), plist_xml("/bin/sh")).expect("write plist");

        let uri = classify_uri(&root);
        assert!(uri.ends_with("Contents/MacOS/Fixture"), "got {uri}");

        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn parent_dir_cf_bundle_executable_cannot_escape_macos() {
        let (root, _macos) = bundle_fixture("dotdot");
        let decoy = root.join("Contents/Evil");
        fs::copy(std::env::current_exe().expect("current exe"), &decoy).expect("copy decoy");
        fs::write(root.join("Contents/Info.plist"), plist_xml("../Evil")).expect("write plist");

        let uri = classify_uri(&root);
        assert!(uri.ends_with("Contents/MacOS/Fixture"), "got {uri}");

        fs::remove_dir_all(&root).ok();
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_executable_outside_macos_is_rejected() {
        use std::os::unix::fs::symlink;
        let (root, macos) = bundle_fixture("symlink");
        let outside = root.with_extension("outside");
        fs::create_dir_all(&outside).expect("outside dir");
        let outside_exe = outside.join("Outside");
        fs::copy(std::env::current_exe().expect("current exe"), &outside_exe)
            .expect("copy outside exe");
        // Sorts before Fixture, so an unconfined fallback would pick it.
        symlink(&outside_exe, macos.join("AAA")).expect("symlink outside");
        fs::write(root.join("Contents/Info.plist"), plist_xml("AAA")).expect("write plist");

        let uri = classify_uri(&root);
        assert!(uri.ends_with("Contents/MacOS/Fixture"), "escaped to {uri}");

        fs::remove_dir_all(&root).ok();
        fs::remove_dir_all(&outside).ok();
    }

    #[test]
    fn plain_directory_is_rejected_not_opened() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let root =
            std::env::temp_dir().join(format!("rc-ingest-dir-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&root).expect("temp dir");

        let error = Ingest::default()
            .classify(root.to_str().expect("utf8 path"))
            .expect_err("plain directory is unsupported");
        assert!(error.to_string().contains("directory"));

        fs::remove_dir_all(&root).ok();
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
