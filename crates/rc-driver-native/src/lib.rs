//! rc-driver-native: native-binary driver surface (ELF, PE, Mach-O).
//!
//! Wave 0 registers the driver; parsing and probe claims arrive with goblin.

use rc_core::{Artifact, Claim, Format};
use rc_probe::Driver;

#[derive(Debug, Default, Clone, Copy)]
pub struct NativeDriver;

impl Driver for NativeDriver {
    fn id(&self) -> &'static str {
        "rc-driver-native"
    }

    fn accepts(&self, artifact: &Artifact) -> bool {
        matches!(artifact.format, Format::Elf | Format::Pe | Format::MachO)
    }

    fn probe(&self, _artifact: &Artifact) -> Vec<Claim> {
        Vec::new()
    }
}

pub fn driver() -> Box<dyn Driver> {
    Box::new(NativeDriver)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::Hash;

    #[test]
    fn accepts_native_formats_only() {
        let elf = Artifact::new(Hash::of_bytes(b"e"), "e", 1, Format::Elf);
        let png = Artifact::new(Hash::of_bytes(b"p"), "p", 1, Format::Png);
        assert!(driver().accepts(&elf));
        assert!(!driver().accepts(&png));
        assert!(driver().probe(&elf).is_empty());
    }
}
