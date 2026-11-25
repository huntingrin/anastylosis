//! rc-driver-web: web-domain driver surface.
//!
//! Wave 0 registers the driver so the CLI can plan and list it. Probing a web
//! target arrives with the fetch layer; for now `probe` honestly returns no
//! claims.

use rc_core::{Artifact, Claim};
use rc_probe::Driver;

#[derive(Debug, Default, Clone, Copy)]
pub struct WebDriver;

impl Driver for WebDriver {
    fn id(&self) -> &'static str {
        "rc-driver-web"
    }

    fn accepts(&self, artifact: &Artifact) -> bool {
        artifact.uri.starts_with("http://") || artifact.uri.starts_with("https://")
    }

    fn probe(&self, _artifact: &Artifact) -> Vec<Claim> {
        Vec::new()
    }
}

pub fn driver() -> Box<dyn Driver> {
    Box::new(WebDriver)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::{Format, Hash};

    #[test]
    fn accepts_only_urls() {
        let web = Artifact::new(
            Hash::of_bytes(b"a"),
            "https://example.com",
            0,
            Format::Unknown,
        );
        let local = Artifact::new(Hash::of_bytes(b"b"), "/tmp/a", 1, Format::Text);
        assert!(driver().accepts(&web));
        assert!(!driver().accepts(&local));
        assert!(driver().probe(&web).is_empty());
    }
}
