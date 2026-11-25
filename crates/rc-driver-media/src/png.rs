//! Minimal, dependency-free PNG container reader.
//!
//! Only what the driver needs: the IHDR fields, a chunk census, and the
//! presence of an `acTL` chunk (APNG). Chunk CRCs are not verified; a bad CRC
//! would not change the container facts we report, and a full scan would cost
//! more than the evidence is worth at L2.

pub const SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

/// Per-chunk-kind census. `total` counts every chunk including unknown ones.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Census {
    pub total: usize,
    pub idat: usize,
    pub text: usize,
    pub itxt: usize,
    pub ztxt: usize,
    pub srgb: bool,
    pub gama: bool,
    pub iccp: bool,
    pub exif: bool,
    pub actl: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PngFacts {
    pub width: u32,
    pub height: u32,
    pub bit_depth: u8,
    pub color_type: u8,
    pub interlace: u8,
    pub census: Census,
    /// The chunk stream ended before an IEND, or a chunk was cut short.
    pub truncated: bool,
}

impl PngFacts {
    pub fn color_type_name(&self) -> &'static str {
        match self.color_type {
            0 => "grayscale",
            2 => "truecolor",
            3 => "indexed",
            4 => "grayscale-alpha",
            6 => "truecolor-alpha",
            _ => "unknown",
        }
    }

    pub fn animated(&self) -> bool {
        self.census.actl > 0
    }
}

/// Parse a PNG byte slice. Returns an error message instead of panicking on
/// malformed or truncated input.
pub fn parse(bytes: &[u8]) -> Result<PngFacts, String> {
    if bytes.len() < SIGNATURE.len() {
        return Err(format!(
            "truncated PNG: {} byte(s), need at least 8 for the signature",
            bytes.len()
        ));
    }
    if bytes[..SIGNATURE.len()] != SIGNATURE {
        return Err("bad PNG signature".to_string());
    }

    let mut pos = SIGNATURE.len();
    let mut ihdr: Option<(u32, u32, u8, u8, u8)> = None;
    let mut census = Census::default();
    let mut truncated = false;

    while pos < bytes.len() {
        if bytes.len() - pos < 8 {
            truncated = true;
            break;
        }
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        // A length with the high bit set cannot be a legal chunk.
        if len > 0x7fff_ffff {
            truncated = true;
            break;
        }
        let len = len as usize;
        let kind = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = match data_start.checked_add(len) {
            Some(end) if end <= bytes.len() => end,
            _ => {
                truncated = true;
                break;
            }
        };
        let chunk = &bytes[data_start..data_end];
        census.total += 1;

        match kind {
            b"IHDR" => {
                if chunk.len() < 13 {
                    return Err(format!("short IHDR: {} byte(s)", chunk.len()));
                }
                if ihdr.is_some() {
                    return Err("duplicate IHDR".to_string());
                }
                ihdr = Some((
                    u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                    u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
                    chunk[8],
                    chunk[9],
                    chunk[12],
                ));
            }
            b"IDAT" => census.idat += 1,
            b"tEXt" => census.text += 1,
            b"iTXt" => census.itxt += 1,
            b"zTXt" => census.ztxt += 1,
            b"sRGB" => census.srgb = true,
            b"gAMA" => census.gama = true,
            b"iCCP" => census.iccp = true,
            b"eXIf" => census.exif = true,
            b"acTL" => census.actl += 1,
            b"IEND" => {
                // CRC follows, but nothing after IEND is container data.
                truncated = false;
                break;
            }
            _ => {}
        }

        // Skip the 4-byte CRC. A missing CRC on the last chunk marks truncation.
        match data_end.checked_add(4) {
            Some(next) if next <= bytes.len() => pos = next,
            _ => {
                truncated = true;
                break;
            }
        }
    }

    let Some((width, height, bit_depth, color_type, interlace)) = ihdr else {
        return Err("no IHDR chunk before end of data".to_string());
    };

    if width == 0 || height == 0 {
        return Err(format!("IHDR declares an empty image: {width}x{height}"));
    }

    Ok(PngFacts {
        width,
        height,
        bit_depth,
        color_type,
        interlace,
        census,
        truncated,
    })
}
