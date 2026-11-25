use crate::{Claim, Domain, Hash, Ledger};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// A node in the human-readable spec. Nodes group claims by subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecNode {
    pub id: String,
    pub title: String,
    pub domain: Domain,
    pub claims: Vec<String>,
}

/// A behavioral smoke case: command line, stdin identity, observed outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Case {
    pub name: String,
    pub argv: Vec<String>,
    pub stdin_hash: String,
    pub expect_exit: i32,
    pub expect_stdout_sha256: String,
}

/// Human-readable projection of the evidence ledger. Never authoritative.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spec {
    pub nodes: Vec<SpecNode>,
    pub behaviors: Vec<Case>,
    pub assets: Vec<Hash>,
}

impl Spec {
    pub fn from_ledger(ledger: &Ledger) -> Self {
        let mut nodes: Vec<SpecNode> = Vec::new();
        let mut index: BTreeMap<String, usize> = BTreeMap::new();
        let mut assets: Vec<Hash> = Vec::new();

        for claim in ledger.claims() {
            match index.get(&claim.subject).copied() {
                Some(slot) => nodes[slot].claims.push(claim.id.clone()),
                None => {
                    index.insert(claim.subject.clone(), nodes.len());
                    nodes.push(node_for(claim));
                }
            }
            for hash in &claim.evidence {
                if !assets.contains(hash) {
                    assets.push(hash.clone());
                }
            }
        }

        Self {
            nodes,
            behaviors: Vec::new(),
            assets,
        }
    }

    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        let _ = writeln!(md, "# Spec\n");
        let _ = writeln!(
            md,
            "Projection of {} node(s), {} behavior case(s), {} asset(s).\n",
            self.nodes.len(),
            self.behaviors.len(),
            self.assets.len()
        );

        let _ = writeln!(md, "## Assets\n");
        if self.assets.is_empty() {
            let _ = writeln!(md, "_none recorded_\n");
        } else {
            for asset in &self.assets {
                let _ = writeln!(md, "- `{asset}`");
            }
            md.push('\n');
        }

        let _ = writeln!(md, "## Nodes\n");
        if self.nodes.is_empty() {
            let _ = writeln!(md, "_no claims recorded_\n");
        } else {
            for node in &self.nodes {
                let _ = writeln!(md, "### {} — {}\n", node.id, node.title);
                let _ = writeln!(md, "- domain: {}", node.domain);
                let _ = writeln!(
                    md,
                    "- claims: {}",
                    if node.claims.is_empty() {
                        "none".to_string()
                    } else {
                        node.claims.join(", ")
                    }
                );
                md.push('\n');
            }
        }

        let _ = writeln!(md, "## Behaviors\n");
        if self.behaviors.is_empty() {
            let _ = writeln!(md, "_none recorded in this build step_");
        } else {
            for case in &self.behaviors {
                let _ = writeln!(md, "### {}\n", case.name);
                let _ = writeln!(
                    md,
                    "- argv: {}",
                    if case.argv.is_empty() {
                        "[]".to_string()
                    } else {
                        format!("[{}]", case.argv.join(", "))
                    }
                );
                let _ = writeln!(md, "- stdin: `{}`", case.stdin_hash);
                let _ = writeln!(md, "- expect exit: {}", case.expect_exit);
                let _ = writeln!(md, "- expect stdout: `{}`\n", case.expect_stdout_sha256);
            }
        }

        md
    }
}

fn node_for(claim: &Claim) -> SpecNode {
    SpecNode {
        id: format!("node-{}", claim.inputs_hash.short(12)),
        title: claim.subject.clone(),
        domain: claim.domain,
        claims: vec![claim.id.clone()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Grade, Method};

    #[test]
    fn markdown_lists_nodes_and_assets() {
        let h = Hash::of_bytes(b"artifact");
        let claim = Claim::new(
            Domain::Media,
            h.to_string(),
            "format",
            serde_json::json!("mp4"),
            Grade::O,
            vec![h.clone()],
            Method::new("test", "0"),
            h,
        );
        let mut ledger = Ledger::new();
        ledger.push(claim);

        let spec = Spec::from_ledger(&ledger);
        assert_eq!(spec.nodes.len(), 1);
        assert_eq!(spec.assets.len(), 1);
        let md = spec.to_markdown();
        assert!(md.contains("# Spec"));
        assert!(md.contains("domain: media"));
        assert!(md.contains("## Behaviors"));
    }
}
