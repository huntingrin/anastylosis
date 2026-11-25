//! rc-driver-media: media driver surface (MP4, PNG, JPEG).
//!
//! Wave 0 registers the driver; container-level probe claims arrive with the
//! media parser. L2 is the ceiling for this domain by design.

use rc_core::{Artifact, Claim, Format};
use rc_probe::Driver;

#[derive(Debug, Default, Clone, Copy)]
pub struct MediaDriver;

impl Driver for MediaDriver {
    fn id(&self) -> &'static str {
        "rc-driver-media"
    }

    fn accepts(&self, artifact: &Artifact) -> bool {
        matches!(artifact.format, Format::Mp4 | Format::Png | Format::Jpeg)
    }

    fn probe(&self, _artifact: &Artifact) -> Vec<Claim> {
        Vec::new()
    }
}

pub fn driver() -> Box<dyn Driver> {
    Box::new(MediaDriver)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::Hash;

    #[test]
    fn accepts_media_formats_only() {
        let mp4 = Artifact::new(Hash::of_bytes(b"m"), "m", 1, Format::Mp4);
        let elf = Artifact::new(Hash::of_bytes(b"e"), "e", 1, Format::Elf);
        assert!(driver().accepts(&mp4));
        assert!(!driver().accepts(&elf));
        assert!(driver().probe(&mp4).is_empty());
    }
}
