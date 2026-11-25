//! rc-driver-desktop: desktop-app driver surface (macOS only).
//!
//! Wave 0 registers the driver. Directories (app bundles) are not yet
//! representable as artifacts, so this stub only accepts Mach-O files. Probe
//! claims stay empty until bundle/signing inspection lands.

use rc_core::{Artifact, Claim, Format};
use rc_probe::Driver;

#[derive(Debug, Default, Clone, Copy)]
pub struct DesktopDriver;

impl Driver for DesktopDriver {
    fn id(&self) -> &'static str {
        "rc-driver-desktop"
    }

    fn accepts(&self, artifact: &Artifact) -> bool {
        artifact.format == Format::MachO
    }

    fn probe(&self, _artifact: &Artifact) -> Vec<Claim> {
        Vec::new()
    }
}

pub fn driver() -> Box<dyn Driver> {
    Box::new(DesktopDriver)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::Hash;

    #[test]
    fn accepts_macho_only() {
        let macho = Artifact::new(Hash::of_bytes(b"m"), "m", 1, Format::MachO);
        let elf = Artifact::new(Hash::of_bytes(b"e"), "e", 1, Format::Elf);
        assert!(driver().accepts(&macho));
        assert!(!driver().accepts(&elf));
        assert!(driver().probe(&macho).is_empty());
    }
}
