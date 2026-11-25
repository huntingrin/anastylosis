//! rc-driver-game: game-domain driver surface.
//!
//! Wave 0 registers the driver. `Driver::accepts` only sees an [`Artifact`],
//! and M0 puts the `unity` profile on target-graph nodes rather than on
//! artifacts, so this stub accepts ZIP/APK containers broadly. Probe claims
//! stay empty until engine detection lands.

use rc_core::{Artifact, Claim, Format};
use rc_probe::Driver;

#[derive(Debug, Default, Clone, Copy)]
pub struct GameDriver;

impl Driver for GameDriver {
    fn id(&self) -> &'static str {
        "rc-driver-game"
    }

    fn accepts(&self, artifact: &Artifact) -> bool {
        matches!(artifact.format, Format::Zip | Format::Apk)
    }

    fn probe(&self, _artifact: &Artifact) -> Vec<Claim> {
        Vec::new()
    }
}

pub fn driver() -> Box<dyn Driver> {
    Box::new(GameDriver)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::Hash;

    #[test]
    fn accepts_zip_and_apk_only() {
        let zip = Artifact::new(Hash::of_bytes(b"z"), "z", 1, Format::Zip);
        let pdf = Artifact::new(Hash::of_bytes(b"p"), "p", 1, Format::Pdf);
        assert!(driver().accepts(&zip));
        assert!(!driver().accepts(&pdf));
        assert!(driver().probe(&zip).is_empty());
    }
}
