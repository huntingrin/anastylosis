//! Minimal ISO BMFF (MP4) box walker.
//!
//! The walk is deliberately shallow: enough structure to name the brand, the
//! movie header, the tracks and their sample-entry codecs, and to tell whether
//! the file is fragmented or has its `moov` ahead of `mdat`. Every size is
//! bounds-checked against the buffer, so truncated input degrades to a partial
//! fact set instead of a panic.

/// Hard cap on container nesting. Real files sit well below this.
const MAX_DEPTH: usize = 16;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TrackFacts {
    pub handler: Option<String>,
    pub codec: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Mp4Facts {
    pub major_brand: Option<String>,
    pub minor_version: Option<u32>,
    pub compatible_brands: Vec<String>,
    pub timescale: Option<u32>,
    pub duration: Option<u64>,
    /// mvhd creation time in seconds since 1904-01-01 UTC.
    pub creation_time: Option<u64>,
    pub tracks: Vec<TrackFacts>,
    pub fragmented: bool,
    pub has_moov: bool,
    pub has_mdat: bool,
    pub moov_before_mdat: bool,
    pub box_count: usize,
    pub truncated: bool,
}

impl Mp4Facts {
    /// Movie duration in milliseconds, if both timescale and duration exist.
    pub fn duration_ms(&self) -> Option<u64> {
        match (self.timescale, self.duration) {
            (Some(timescale), Some(duration)) if timescale > 0 => {
                Some(duration.saturating_mul(1000) / u64::from(timescale))
            }
            _ => None,
        }
    }

    pub fn faststart(&self) -> Option<bool> {
        if self.has_moov && self.has_mdat {
            Some(self.moov_before_mdat)
        } else {
            None
        }
    }
}

struct Header {
    kind: [u8; 4],
    header_len: usize,
    size: usize,
}

/// Parse a box header at `pos`, bounded by `end`.
fn header(bytes: &[u8], pos: usize, end: usize) -> Option<Header> {
    if pos.checked_add(8)? > end {
        return None;
    }
    let size32 = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
    let mut kind = [0u8; 4];
    kind.copy_from_slice(&bytes[pos + 4..pos + 8]);

    let (header_len, size) = match size32 {
        0 => (8usize, end.checked_sub(pos)?),
        1 => {
            if pos.checked_add(16)? > end {
                return None;
            }
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[pos + 8..pos + 16]);
            (16usize, usize::try_from(u64::from_be_bytes(raw)).ok()?)
        }
        n => (8usize, n as usize),
    };

    if size < header_len {
        return None;
    }
    if pos.checked_add(size)? > end {
        return None;
    }
    Some(Header {
        kind,
        header_len,
        size,
    })
}

/// A box header whose declared size runs past the end of what we read. The
/// header itself is intact, so the box's presence and position are still
/// observable even though its body is not.
fn overflowing_box(bytes: &[u8], pos: usize, end: usize) -> Option<[u8; 4]> {
    if pos.checked_add(8)? > end {
        return None;
    }
    let size32 = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
    let mut kind = [0u8; 4];
    kind.copy_from_slice(&bytes[pos + 4..pos + 8]);
    let (header_len, size) = match size32 {
        0 => (8usize, end.checked_sub(pos)?),
        1 => {
            if pos.checked_add(16)? > end {
                return None;
            }
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[pos + 8..pos + 16]);
            (16usize, usize::try_from(u64::from_be_bytes(raw)).ok()?)
        }
        n => (8usize, n as usize),
    };
    if size < header_len {
        return None;
    }
    if pos.checked_add(size)? <= end {
        return None;
    }
    Some(kind)
}

fn label(kind: [u8; 4]) -> String {
    String::from_utf8_lossy(&kind)
        .trim_end_matches(['\0', ' '])
        .to_string()
}

/// Parse an MP4 byte slice. Errors only when no box at all could be read.
pub fn parse(bytes: &[u8]) -> Result<Mp4Facts, String> {
    let mut facts = Mp4Facts::default();
    let end = bytes.len();
    let mut pos = 0usize;
    let mut moov_at: Option<usize> = None;
    let mut mdat_at: Option<usize> = None;

    while pos < end {
        let Some(h) = header(bytes, pos, end) else {
            // A box cut off by the read cap still tells us it exists at this
            // offset, which is enough for `faststart` and `fragmented`.
            if let Some(kind) = overflowing_box(bytes, pos, end) {
                match &kind {
                    b"mdat" => {
                        facts.has_mdat = true;
                        mdat_at = Some(pos);
                    }
                    b"moof" => facts.fragmented = true,
                    _ => {}
                }
            }
            facts.truncated = true;
            break;
        };
        facts.box_count += 1;
        let body = pos + h.header_len;
        let body_end = pos + h.size;
        match &h.kind {
            b"ftyp" => parse_ftyp(bytes, body, body_end, &mut facts),
            b"moov" => {
                facts.has_moov = true;
                moov_at = Some(pos);
                walk_moov(bytes, body, body_end, 1, &mut facts);
            }
            b"mdat" => {
                facts.has_mdat = true;
                mdat_at = Some(pos);
            }
            b"moof" => facts.fragmented = true,
            _ => {}
        }
        pos = body_end;
    }

    if facts.box_count == 0 {
        return Err("no MP4 boxes found in the first bytes".to_string());
    }

    facts.moov_before_mdat = match (moov_at, mdat_at) {
        (Some(moov), Some(mdat)) => moov < mdat,
        _ => false,
    };
    Ok(facts)
}

fn parse_ftyp(bytes: &[u8], start: usize, end: usize, facts: &mut Mp4Facts) {
    if end.saturating_sub(start) < 8 {
        facts.truncated = true;
        return;
    }
    let mut brand = [0u8; 4];
    brand.copy_from_slice(&bytes[start..start + 4]);
    facts.major_brand = Some(label(brand));
    facts.minor_version = Some(u32::from_be_bytes([
        bytes[start + 4],
        bytes[start + 5],
        bytes[start + 6],
        bytes[start + 7],
    ]));
    let mut at = start + 8;
    while at + 4 <= end {
        let mut compat = [0u8; 4];
        compat.copy_from_slice(&bytes[at..at + 4]);
        let brand = label(compat);
        if !brand.is_empty() {
            facts.compatible_brands.push(brand);
        }
        at += 4;
    }
}

fn walk_moov(bytes: &[u8], start: usize, end: usize, depth: usize, facts: &mut Mp4Facts) {
    if depth > MAX_DEPTH {
        return;
    }
    let mut pos = start;
    while pos < end {
        let Some(h) = header(bytes, pos, end) else {
            facts.truncated = true;
            return;
        };
        let body = pos + h.header_len;
        let body_end = pos + h.size;
        match &h.kind {
            b"mvhd" => parse_mvhd(bytes, body, body_end, facts),
            b"trak" => {
                let mut track = TrackFacts::default();
                walk_track(bytes, body, body_end, depth + 1, &mut track, facts);
                facts.tracks.push(track);
            }
            b"mvex" => {
                // Fragmented files keep sample tables in traf; nothing here.
            }
            _ => {}
        }
        pos = body_end;
    }
}

fn walk_track(
    bytes: &[u8],
    start: usize,
    end: usize,
    depth: usize,
    track: &mut TrackFacts,
    facts: &mut Mp4Facts,
) {
    if depth > MAX_DEPTH {
        return;
    }
    let mut pos = start;
    while pos < end {
        let Some(h) = header(bytes, pos, end) else {
            facts.truncated = true;
            return;
        };
        let body = pos + h.header_len;
        let body_end = pos + h.size;
        match &h.kind {
            b"hdlr" if track.handler.is_none() => {
                track.handler = parse_hdlr(bytes, body, body_end);
            }
            b"stsd" if track.codec.is_none() => {
                track.codec = parse_stsd(bytes, body, body_end);
            }
            b"mdia" | b"minf" | b"stbl" | b"edts" | b"udta" => {
                walk_track(bytes, body, body_end, depth + 1, track, facts);
            }
            _ => {}
        }
        pos = body_end;
    }
}

fn parse_mvhd(bytes: &[u8], start: usize, end: usize, facts: &mut Mp4Facts) {
    if end <= start {
        return;
    }
    let version = bytes[start];
    match version {
        0 => {
            if end - start < 20 {
                facts.truncated = true;
                return;
            }
            let creation = u32::from_be_bytes([
                bytes[start + 4],
                bytes[start + 5],
                bytes[start + 6],
                bytes[start + 7],
            ]);
            if creation > 0 {
                facts.creation_time = Some(u64::from(creation));
            }
            facts.timescale = Some(u32::from_be_bytes([
                bytes[start + 12],
                bytes[start + 13],
                bytes[start + 14],
                bytes[start + 15],
            ]));
            facts.duration = Some(u64::from(u32::from_be_bytes([
                bytes[start + 16],
                bytes[start + 17],
                bytes[start + 18],
                bytes[start + 19],
            ])));
        }
        1 => {
            if end - start < 32 {
                facts.truncated = true;
                return;
            }
            let mut creation = [0u8; 8];
            creation.copy_from_slice(&bytes[start + 4..start + 12]);
            let creation = u64::from_be_bytes(creation);
            if creation > 0 {
                facts.creation_time = Some(creation);
            }
            facts.timescale = Some(u32::from_be_bytes([
                bytes[start + 20],
                bytes[start + 21],
                bytes[start + 22],
                bytes[start + 23],
            ]));
            let mut duration = [0u8; 8];
            duration.copy_from_slice(&bytes[start + 24..start + 32]);
            facts.duration = Some(u64::from_be_bytes(duration));
        }
        _ => {}
    }
}

fn parse_hdlr(bytes: &[u8], start: usize, end: usize) -> Option<String> {
    // version/flags (4) + pre_defined (4) + handler_type (4)
    if end.saturating_sub(start) < 12 {
        return None;
    }
    let mut handler = [0u8; 4];
    handler.copy_from_slice(&bytes[start + 8..start + 12]);
    let handler = label(handler);
    if handler.is_empty() {
        None
    } else {
        Some(handler)
    }
}

fn parse_stsd(bytes: &[u8], start: usize, end: usize) -> Option<String> {
    // version/flags (4) + entry_count (4) + entry_size (4) + format (4)
    if end.saturating_sub(start) < 16 {
        return None;
    }
    let entry_count = u32::from_be_bytes([
        bytes[start + 4],
        bytes[start + 5],
        bytes[start + 6],
        bytes[start + 7],
    ]);
    if entry_count == 0 {
        return None;
    }
    let mut format = [0u8; 4];
    format.copy_from_slice(&bytes[start + 12..start + 16]);
    let format = label(format);
    if format.is_empty() {
        None
    } else {
        Some(format)
    }
}
