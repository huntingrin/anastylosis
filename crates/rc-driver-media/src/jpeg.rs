//! Minimal, dependency-free JPEG marker reader.
//!
//! Walks the marker stream up to the first SOS, collecting the SOF dimensions,
//! APPn/COM segment sizes, and the quantization tables used for the (clearly
//! approximate) quality hint. Entropy-coded data is never parsed.

use std::fmt;

/// JPEG Annex K luminance quantization table at quality 50.
const STANDARD_LUMA: [u16; 64] = [
    16, 11, 10, 16, 24, 40, 51, 61, //
    12, 12, 14, 19, 26, 58, 60, 55, //
    14, 13, 16, 24, 40, 57, 69, 56, //
    14, 17, 22, 29, 51, 87, 80, 62, //
    18, 22, 37, 56, 68, 109, 103, 77, //
    24, 35, 55, 64, 81, 104, 113, 92, //
    49, 64, 78, 87, 103, 121, 120, 101, //
    72, 92, 95, 98, 112, 100, 103, 99,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuantTable {
    /// 0 = 8-bit values, 1 = 16-bit values.
    pub precision: u8,
    pub id: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JpegFacts {
    pub width: u16,
    pub height: u16,
    pub precision: u8,
    pub components: u8,
    /// The SOF marker, e.g. `0xC0`.
    pub sof: u8,
    pub progressive: bool,
    /// Total byte length of APP1 segments carrying an Exif payload.
    pub exif_bytes: usize,
    /// Total byte length of APP2 segments carrying an ICC profile chunk.
    pub icc_bytes: usize,
    /// Total byte length of COM segments.
    pub comment_bytes: usize,
    pub quant_tables: Vec<QuantTable>,
    /// A marker or segment was cut short before the image header was complete.
    pub truncated: bool,
    /// Approximate quality (1-100) from the first quantization table, if any.
    pub quality_hint: Option<u8>,
}

impl JpegFacts {
    pub fn sof_name(&self) -> &'static str {
        match self.sof {
            0xC0 => "SOF0",
            0xC1 => "SOF1",
            0xC2 => "SOF2",
            0xC3 => "SOF3",
            0xC5 => "SOF5",
            0xC6 => "SOF6",
            0xC7 => "SOF7",
            0xC9 => "SOF9",
            0xCA => "SOF10",
            0xCB => "SOF11",
            0xCD => "SOF13",
            0xCE => "SOF14",
            0xCF => "SOF15",
            _ => "SOF?",
        }
    }

    pub fn baseline(&self) -> bool {
        self.sof == 0xC0
    }
}

/// Parse a JPEG byte slice, returning the container facts gathered before the
/// first SOS. Never panics on truncated data.
pub fn parse(bytes: &[u8]) -> Result<JpegFacts, String> {
    if bytes.len() < 2 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err("missing JPEG SOI marker".to_string());
    }

    let mut facts = JpegFacts {
        width: 0,
        height: 0,
        precision: 0,
        components: 0,
        sof: 0,
        progressive: false,
        exif_bytes: 0,
        icc_bytes: 0,
        comment_bytes: 0,
        quant_tables: Vec::new(),
        truncated: false,
        quality_hint: None,
    };
    let mut saw_sof = false;
    let mut table0: Option<(u8, Vec<u16>)> = None;
    let mut pos = 2usize;
    let end = bytes.len();

    while pos < end {
        if bytes[pos] != 0xFF {
            // Outside a segment only fill bytes are legal; stop rather than
            // guess at entropy data.
            facts.truncated = true;
            break;
        }
        let mut marker_at = pos + 1;
        while marker_at < end && bytes[marker_at] == 0xFF {
            marker_at += 1;
        }
        if marker_at >= end {
            facts.truncated = true;
            break;
        }
        let marker = bytes[marker_at];
        // Standalone markers carry no length.
        if marker == 0xD8 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            pos = marker_at + 1;
            continue;
        }
        if marker == 0xD9 {
            break;
        }
        let len_at = marker_at + 1;
        if len_at + 2 > end {
            facts.truncated = true;
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[len_at], bytes[len_at + 1]]) as usize;
        if seg_len < 2 {
            facts.truncated = true;
            break;
        }
        let data_start = len_at + 2;
        let seg_end = match marker_at
            .checked_add(1)
            .and_then(|s| s.checked_add(seg_len))
        {
            Some(e) if e <= end => e,
            _ => {
                facts.truncated = true;
                break;
            }
        };
        let data = &bytes[data_start..seg_end];

        match marker {
            0xE0..=0xEF => {
                // APPn
                if marker == 0xE1 && data.starts_with(b"Exif\0\0") {
                    facts.exif_bytes += data.len();
                }
                if marker == 0xE2 && data.starts_with(b"ICC_PROFILE\0") {
                    facts.icc_bytes += data.len();
                }
            }
            0xFE => facts.comment_bytes += data.len(),
            0xDB => {
                if let Some((precision, id, values)) = parse_dqt(data) {
                    if id == 0 && table0.is_none() {
                        table0 = Some((precision, values));
                    }
                    facts.quant_tables.push(QuantTable { precision, id });
                }
            }
            0xC0..=0xCF if !matches!(marker, 0xC4 | 0xC8 | 0xCC) && !saw_sof => {
                if data.len() < 6 {
                    facts.truncated = true;
                    break;
                }
                facts.precision = data[0];
                facts.height = u16::from_be_bytes([data[1], data[2]]);
                facts.width = u16::from_be_bytes([data[3], data[4]]);
                facts.components = data[5];
                facts.sof = marker;
                facts.progressive = matches!(marker, 0xC2 | 0xC6 | 0xCA | 0xCE);
                saw_sof = true;
            }
            0xDA => {
                // Start of scan: entropy data follows, nothing more to read.
                break;
            }
            _ => {}
        }

        pos = seg_end;
    }

    if !saw_sof {
        return Err("no SOF marker before end of JPEG data".to_string());
    }
    if facts.width == 0 || facts.height == 0 {
        return Err(format!(
            "SOF declares an empty image: {}x{}",
            facts.width, facts.height
        ));
    }

    facts.quality_hint = table0
        .as_ref()
        .and_then(|(precision, values)| estimate_quality(*precision, values));

    Ok(facts)
}

fn parse_dqt(data: &[u8]) -> Option<(u8, u8, Vec<u16>)> {
    let spec = *data.first()?;
    let precision = spec >> 4;
    let id = spec & 0x0f;
    if precision > 1 {
        return None;
    }
    let width = if precision == 0 { 1 } else { 2 };
    let needed = 64 * width;
    if data.len() < 1 + needed {
        return None;
    }
    let mut values = Vec::with_capacity(64);
    for i in 0..64 {
        let at = 1 + i * width;
        let value = if width == 1 {
            data[at] as u16
        } else {
            u16::from_be_bytes([data[at], data[at + 1]])
        };
        values.push(value);
    }
    Some((precision, id, values))
}

/// Crude but deterministic quality estimate: compare the mean of the table
/// with the mean of the Annex K table at quality 50, then invert the standard
/// quantization scaling relationship. Marked `D` at the claim level and
/// `approx` in the value; this is not a claim about the encoder.
fn estimate_quality(precision: u8, values: &[u16]) -> Option<u8> {
    if values.len() != 64 {
        return None;
    }
    let normalize = if precision == 1 { 256.0 } else { 1.0 };
    let actual_mean = values.iter().map(|v| *v as f64 / normalize).sum::<f64>() / 64.0;
    let standard_mean = STANDARD_LUMA.iter().map(|v| *v as f64).sum::<f64>() / 64.0;
    if actual_mean <= 0.0 || standard_mean <= 0.0 {
        return None;
    }
    let scale = actual_mean / standard_mean;
    if !scale.is_finite() || scale <= 0.0 {
        return None;
    }
    // Q >= 50: scale = 2 * (100 - Q) / 100  =>  Q = 100 - 50 * scale.
    // Q <  50: scale = 5000 / Q             =>  Q = 5000 / scale.
    let quality = if scale <= 1.0 {
        100.0 - 50.0 * scale
    } else {
        5000.0 / scale
    };
    let clamped = quality.clamp(1.0, 100.0).round() as u8;
    Some(clamped)
}

impl fmt::Display for JpegFacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}x{} ({} component(s), {})",
            self.sof_name(),
            self.width,
            self.height,
            self.components,
            if self.progressive {
                "progressive"
            } else {
                "baseline"
            }
        )
    }
}
