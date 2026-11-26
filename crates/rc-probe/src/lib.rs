//! rc-probe: the driver contract and probe planner.
//!
//! A driver inspects one artifact and returns claims. It never decides what
//! the artifact *is*; it reports what it observed and what it derived.

use rc_core::{Artifact, Claim};
use rc_ingest::TargetGraph;
use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;

const MINUTES_PER_PROBE: u32 = 1;

/// Construction-time configuration handed to drivers through the registry.
///
/// `allow_exec` is the single switch that lets a driver spawn a helper
/// process; `out_dir` lets a driver record per-run side data (e.g. model
/// calls) under the run directory. Probes use the default: no exec, no out
/// dir.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DriverConfig {
    pub allow_exec: bool,
    pub out_dir: Option<PathBuf>,
}

pub trait Driver {
    fn id(&self) -> &'static str;
    fn accepts(&self, artifact: &Artifact) -> bool;
    fn probe(&self, artifact: &Artifact) -> Vec<Claim>;

    /// Probe plus any sub-resources resolved during the same pass.
    ///
    /// The driver that fetched the bytes owns them; the engine owns storage,
    /// graph wiring and dispatch of the child artifact to accepting drivers.
    /// Drivers that resolve nothing keep the default, so `probe` stays the
    /// only required method.
    fn probe_report(&self, artifact: &Artifact) -> ProbeReport {
        ProbeReport {
            claims: self.probe(artifact),
            sub_resources: Vec::new(),
        }
    }
}

/// A referenced artifact discovered while probing. `url` is the resolved
/// absolute URL the bytes came from; `bytes` are the bounded body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubResource {
    pub relation: String,
    pub url: String,
    pub bytes: Vec<u8>,
}

/// Claims plus the referenced sub-resources from one probe pass.
#[derive(Debug, Default, Clone)]
pub struct ProbeReport {
    pub claims: Vec<Claim>,
    pub sub_resources: Vec<SubResource>,
}

/// Installed drivers, in registration order, plus their configuration.
#[derive(Default)]
pub struct Registry {
    drivers: Vec<Box<dyn Driver>>,
    config: DriverConfig,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adopt an already-built driver vector with the default configuration.
    pub fn from_drivers(drivers: Vec<Box<dyn Driver>>) -> Self {
        Self {
            drivers,
            config: DriverConfig::default(),
        }
    }

    /// Adopt an already-built driver vector and its construction config.
    pub fn from_drivers_with_config(drivers: Vec<Box<dyn Driver>>, config: DriverConfig) -> Self {
        Self { drivers, config }
    }

    /// The configuration the drivers were constructed with.
    pub fn config(&self) -> &DriverConfig {
        &self.config
    }

    pub fn into_drivers(self) -> Vec<Box<dyn Driver>> {
        self.drivers
    }

    pub fn register(&mut self, driver: Box<dyn Driver>) {
        self.drivers.push(driver);
    }

    pub fn with(mut self, driver: Box<dyn Driver>) -> Self {
        self.register(driver);
        self
    }

    pub fn get(&self, id: &str) -> Option<&dyn Driver> {
        self.drivers
            .iter()
            .find(|d| d.id() == id)
            .map(|d| d.as_ref())
    }

    pub fn ids(&self) -> Vec<String> {
        self.drivers.iter().map(|d| d.id().to_string()).collect()
    }

    pub fn drivers(&self) -> &[Box<dyn Driver>] {
        &self.drivers
    }

    pub fn len(&self) -> usize {
        self.drivers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.drivers.is_empty()
    }

    pub fn accepting(&self, artifact: &Artifact) -> Vec<&dyn Driver> {
        self.drivers
            .iter()
            .filter(|d| d.accepts(artifact))
            .map(|d| d.as_ref())
            .collect()
    }
}

impl fmt::Debug for Registry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registry")
            .field("ids", &self.ids())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProbePlan {
    pub drivers: Vec<String>,
    pub probes: usize,
    pub est_minutes: u32,
    /// Why something will not be probed, e.g. a driver that is not installed.
    pub notes: Vec<String>,
}

/// Build the plan for a graph: which installed drivers would touch which nodes.
///
/// Nodes that declare a driver which is not installed are skipped and noted,
/// so a web URL does not silently get probed by an unrelated driver.
pub fn plan(graph: &TargetGraph, registry: &Registry) -> ProbePlan {
    let mut drivers: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut probes = 0usize;

    for node in &graph.nodes {
        if let Some(declared) = &node.driver {
            if registry.get(declared).is_none() {
                notes.push(format!(
                    "{declared} is not installed; {} left unexpanded in M0",
                    node.artifact.hash.short(16)
                ));
                continue;
            }
        }
        let accepting = registry.accepting(&node.artifact);
        if accepting.is_empty() {
            notes.push(format!(
                "no installed driver accepts {}",
                node.artifact.hash.short(16)
            ));
            continue;
        }
        for driver in accepting {
            let id = driver.id().to_string();
            if !drivers.contains(&id) {
                drivers.push(id);
            }
            probes += 1;
        }
    }

    ProbePlan {
        drivers,
        probes,
        est_minutes: probes as u32 * MINUTES_PER_PROBE,
        notes,
    }
}

/// Run every accepting driver over every node, deduped by claim id.
pub fn collect(graph: &TargetGraph, registry: &Registry) -> Vec<Claim> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut claims = Vec::new();
    for node in &graph.nodes {
        for driver in registry.accepting(&node.artifact) {
            for claim in driver.probe(&node.artifact) {
                if seen.insert(claim.id.clone()) {
                    claims.push(claim);
                }
            }
        }
    }
    claims
}

/// Probes that ran for a single artifact, for focused tests.
pub fn probe_one(artifact: &Artifact, registry: &Registry) -> Vec<Claim> {
    let mut seen = HashSet::new();
    let mut claims = Vec::new();
    for driver in registry.accepting(artifact) {
        for claim in driver.probe(artifact) {
            if seen.insert(claim.id.clone()) {
                claims.push(claim);
            }
        }
    }
    claims
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::{Domain, Format, Grade, Hash, Method};
    use rc_ingest::{Ingest, TargetNode};

    struct AlwaysDriver {
        id: &'static str,
    }

    impl Driver for AlwaysDriver {
        fn id(&self) -> &'static str {
            self.id
        }

        fn accepts(&self, _artifact: &Artifact) -> bool {
            true
        }

        fn probe(&self, artifact: &Artifact) -> Vec<Claim> {
            vec![Claim::new(
                Domain::Unknown,
                artifact.hash.to_string(),
                "test.ping",
                serde_json::json!("pong"),
                Grade::I,
                Vec::new(),
                Method::new("test", "0"),
                artifact.hash.clone(),
            )]
        }
    }

    fn artifact() -> Artifact {
        Artifact::new(Hash::of_bytes(b"probe-me"), "probe-me", 9, Format::Text)
    }

    #[test]
    fn plan_counts_nodes_and_drivers() {
        let graph = TargetGraph::new(TargetNode::new(artifact()));
        let registry = Registry::new().with(Box::new(AlwaysDriver { id: "always" }));
        let plan = plan(&graph, &registry);
        assert_eq!(plan.drivers, vec!["always".to_string()]);
        assert_eq!(plan.probes, 1);
        assert_eq!(plan.est_minutes, 1);
        assert!(plan.notes.is_empty());
        assert_eq!(collect(&graph, &registry).len(), 1);
    }

    #[test]
    fn plan_skips_missing_declared_driver() {
        let graph = Ingest::default()
            .classify("https://example.com")
            .expect("url");
        let registry = Registry::new().with(Box::new(AlwaysDriver { id: "always" }));
        let plan = plan(&graph, &registry);
        assert!(plan.drivers.is_empty());
        assert_eq!(plan.probes, 0);
        assert!(
            plan.notes
                .iter()
                .any(|n| n.contains("rc-driver-web is not installed")),
            "notes: {:?}",
            plan.notes
        );
    }
}
