//! rc-driver-mock: accepts every artifact and emits exactly three claims.
//!
//! It exists to prove grade discipline end to end: one observed claim with
//! evidence, one derived claim with evidence, one inferred claim without.

use rc_core::{Artifact, Claim, Domain, Format, Grade, Method};
use rc_probe::Driver;
use serde_json::json;

#[derive(Debug, Default, Clone, Copy)]
pub struct MockDriver;

impl MockDriver {
    pub fn new() -> Self {
        Self
    }
}

/// Coarse size buckets, derived (not observed) from the byte count.
fn size_bucket(size: u64) -> &'static str {
    match size {
        0 => "empty",
        1..=1_024 => "tiny",
        1_025..=1_048_576 => "small",
        1_048_577..=104_857_600 => "medium",
        _ => "large",
    }
}

fn purpose(format: Format) -> &'static str {
    match format {
        Format::Elf | Format::Pe | Format::MachO => "native executable or library",
        Format::Mp4 | Format::Png | Format::Jpeg => "media asset",
        Format::Pdf => "document",
        Format::Zip | Format::Apk => "packaged archive",
        Format::Text => "text payload",
        Format::Unknown => "unknown payload",
    }
}

impl Driver for MockDriver {
    fn id(&self) -> &'static str {
        "rc-driver-mock"
    }

    fn accepts(&self, _artifact: &Artifact) -> bool {
        true
    }

    fn probe(&self, artifact: &Artifact) -> Vec<Claim> {
        let method = Method::new("rc-driver-mock", env!("CARGO_PKG_VERSION"))
            .with_params(json!({"mode": "mock"}));
        let domain = artifact.format.default_domain();

        vec![
            Claim::new(
                domain,
                artifact.hash.to_string(),
                "format.observed",
                json!({"format": artifact.format.as_str()}),
                Grade::O,
                vec![artifact.hash.clone()],
                method.clone(),
                artifact.hash.clone(),
            ),
            Claim::new(
                domain,
                artifact.hash.to_string(),
                "size.profile",
                json!({"bytes": artifact.size, "bucket": size_bucket(artifact.size)}),
                Grade::D,
                vec![artifact.hash.clone()],
                method.clone(),
                artifact.hash.clone(),
            ),
            Claim::new(
                Domain::Unknown,
                artifact.hash.to_string(),
                "purpose.guess",
                json!({
                    "purpose": purpose(artifact.format),
                    "basis": "format only",
                }),
                Grade::I,
                Vec::new(),
                method,
                artifact.hash.clone(),
            ),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::Hash;
    use rc_probe::Registry;

    #[test]
    fn emits_three_claims_with_grade_discipline() {
        let artifact = Artifact::new(Hash::of_bytes(b"mock"), "mock", 2_048, rc_core::Format::Mp4);
        let registry = Registry::new().with(Box::new(MockDriver));
        let claims = rc_probe::probe_one(&artifact, &registry);

        assert_eq!(claims.len(), 3);
        assert_eq!(
            claims.iter().filter(|c| c.grade == Grade::O).count(),
            1,
            "one observed claim"
        );
        assert_eq!(
            claims.iter().filter(|c| c.grade == Grade::D).count(),
            1,
            "one derived claim"
        );
        assert_eq!(
            claims.iter().filter(|c| c.grade == Grade::I).count(),
            1,
            "one inferred claim"
        );
        assert!(
            claims
                .iter()
                .filter(|c| c.grade.requires_evidence())
                .all(|c| !c.evidence.is_empty())
        );
        assert!(
            claims
                .iter()
                .filter(|c| c.grade == Grade::I)
                .all(|c| c.evidence.is_empty())
        );
    }

    #[test]
    fn size_buckets_are_stable() {
        assert_eq!(size_bucket(0), "empty");
        assert_eq!(size_bucket(10), "tiny");
        assert_eq!(size_bucket(4_096), "small");
        assert_eq!(size_bucket(2_000_000), "medium");
        assert_eq!(size_bucket(500_000_000), "large");
    }
}
