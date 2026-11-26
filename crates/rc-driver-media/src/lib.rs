//! rc-driver-media: L2 media driver for PNG, JPEG and MP4.
//!
//! Media is a **hard L2 ceiling** in this product: the driver observes the
//! container and track layout and refuses to reconstruct content. Every
//! container fact comes from our own byte-level parsers; `ffprobe` and
//! `ffmpeg` are optional enrichments that only run when the caller passed
//! `allow_exec` in the driver config (and, for frame extraction, only for MP4).
//!
//! Claims are graded honestly: container bytes are `O`, arithmetic on them is
//! `D`, and anything a heuristic guesses is `D` with the basis in the value.

mod jpeg;
mod mp4;
mod png;
mod proc;

use rc_core::{Artifact, Claim, Domain, Format, Grade, Hash, Method};
use rc_probe::{Driver, DriverConfig};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

/// Hard cap on how many bytes this driver will read from one artifact.
pub const MAX_READ_BYTES: u64 = 64 * 1024 * 1024;

const TOOL: &str = "rc-driver-media";

#[derive(Debug, Default, Clone, Copy)]
pub struct MediaDriver {
    allow_exec: bool,
}

impl MediaDriver {
    pub fn new(allow_exec: bool) -> Self {
        Self { allow_exec }
    }
}

impl Driver for MediaDriver {
    fn id(&self) -> &'static str {
        TOOL
    }

    fn accepts(&self, artifact: &Artifact) -> bool {
        matches!(artifact.format, Format::Mp4 | Format::Png | Format::Jpeg)
    }

    fn probe(&self, artifact: &Artifact) -> Vec<Claim> {
        self.probe_with(artifact, None)
    }
}

impl MediaDriver {
    /// Probe with an optional ffprobe path override (tests inject a stub).
    fn probe_with(&self, artifact: &Artifact, ffprobe: Option<&Path>) -> Vec<Claim> {
        if !self.accepts(artifact) {
            return vec![error_claim(
                artifact,
                format!("format {} is not handled by this driver", artifact.format),
            )];
        }

        let (bytes, read_truncated) = match read_limited(&artifact.uri) {
            Ok(read) => read,
            Err(err) => return vec![error_claim(artifact, err)],
        };

        let kind = sniff(&bytes, artifact.format);
        let read_bytes = bytes.len() as u64;
        let truncated_read = read_truncated || artifact.size > read_bytes;
        let mut claims = Vec::new();

        match kind {
            Format::Png => match png::parse(&bytes) {
                Ok(facts) => emit_png(artifact, &facts, read_bytes, truncated_read, &mut claims),
                Err(err) => claims.push(error_claim(artifact, format!("png: {err}"))),
            },
            Format::Jpeg => match jpeg::parse(&bytes) {
                Ok(facts) => emit_jpeg(artifact, &facts, read_bytes, truncated_read, &mut claims),
                Err(err) => claims.push(error_claim(artifact, format!("jpeg: {err}"))),
            },
            Format::Mp4 => match mp4::parse(&bytes) {
                Ok(facts) => emit_mp4(artifact, &facts, read_bytes, truncated_read, &mut claims),
                Err(err) => claims.push(error_claim(artifact, format!("mp4: {err}"))),
            },
            other => claims.push(error_claim(
                artifact,
                format!("bytes do not look like PNG/JPEG/MP4 (sniffed {other})"),
            )),
        }

        enrich(artifact, kind, self.allow_exec, ffprobe, &mut claims);
        claims
    }
}

pub fn driver(config: &DriverConfig) -> Box<dyn Driver> {
    Box::new(MediaDriver::new(config.allow_exec))
}

/// Read at most [`MAX_READ_BYTES`], reporting whether the file was longer.
fn read_limited(uri: &str) -> Result<(Vec<u8>, bool), String> {
    let file = File::open(uri).map_err(|err| format!("cannot open {uri}: {err}"))?;
    let mut buf = Vec::new();
    file.take(MAX_READ_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|err| format!("cannot read {uri}: {err}"))?;
    let truncated = buf.len() as u64 > MAX_READ_BYTES;
    if truncated {
        buf.truncate(MAX_READ_BYTES as usize);
    }
    Ok((buf, truncated))
}

/// Trust magic bytes over the L0 label when they agree on a media format.
fn sniff(bytes: &[u8], declared: Format) -> Format {
    if bytes.starts_with(&png::SIGNATURE) {
        return Format::Png;
    }
    if bytes.len() >= 3 && bytes[..3] == [0xFF, 0xD8, 0xFF] {
        return Format::Jpeg;
    }
    if bytes.len() >= 8 && &bytes[4..8] == b"ftyp" {
        return Format::Mp4;
    }
    declared
}

fn emit_png(
    artifact: &Artifact,
    facts: &png::PngFacts,
    read_bytes: u64,
    read_truncated: bool,
    claims: &mut Vec<Claim>,
) {
    let container = json!({
        "format": "png",
        "width": facts.width,
        "height": facts.height,
        "bit_depth": facts.bit_depth,
        "color_type": facts.color_type,
        "color_type_name": facts.color_type_name(),
        "interlace": facts.interlace,
        "read_bytes": read_bytes,
        "truncated": facts.truncated || read_truncated,
    });
    claims.push(claim(artifact, "media.container", container, Grade::O));

    let census = &facts.census;
    claims.push(claim(
        artifact,
        "image.chunks",
        json!({
            "total": census.total,
            "idat": census.idat,
            "text": census.text,
            "itxt": census.itxt,
            "ztxt": census.ztxt,
            "srgb": census.srgb,
            "gama": census.gama,
            "iccp": census.iccp,
            "exif": census.exif,
            "actl": census.actl,
        }),
        Grade::O,
    ));

    claims.push(claim(
        artifact,
        "image.animated",
        json!(facts.animated()),
        Grade::D,
    ));
}

fn emit_jpeg(
    artifact: &Artifact,
    facts: &jpeg::JpegFacts,
    read_bytes: u64,
    read_truncated: bool,
    claims: &mut Vec<Claim>,
) {
    claims.push(claim(
        artifact,
        "media.container",
        json!({
            "format": "jpeg",
            "width": facts.width,
            "height": facts.height,
            "precision": facts.precision,
            "components": facts.components,
            "sof": facts.sof_name(),
            "read_bytes": read_bytes,
            "truncated": facts.truncated || read_truncated,
        }),
        Grade::O,
    ));

    claims.push(claim(
        artifact,
        "image.dimensions",
        json!({
            "width": facts.width,
            "height": facts.height,
            "precision": facts.precision,
            "components": facts.components,
            "sof": facts.sof_name(),
            "baseline": facts.baseline(),
            "encoding": if facts.progressive { "progressive" } else { "baseline" },
        }),
        Grade::O,
    ));

    claims.push(claim(
        artifact,
        "image.progressive",
        json!(facts.progressive),
        Grade::D,
    ));

    claims.push(claim(
        artifact,
        "image.exif",
        json!({"present": facts.exif_bytes > 0, "bytes": facts.exif_bytes}),
        Grade::O,
    ));
    claims.push(claim(
        artifact,
        "image.icc",
        json!({"present": facts.icc_bytes > 0, "bytes": facts.icc_bytes}),
        Grade::O,
    ));
    claims.push(claim(
        artifact,
        "image.comment",
        json!({"present": facts.comment_bytes > 0, "bytes": facts.comment_bytes}),
        Grade::O,
    ));

    if let Some(quality) = facts.quality_hint {
        claims.push(claim(
            artifact,
            "image.quality_hint",
            json!({
                "quality": quality,
                "approx": true,
                "basis": "quant-table-heuristic",
            }),
            Grade::D,
        ));
    }
}

fn emit_mp4(
    artifact: &Artifact,
    facts: &mp4::Mp4Facts,
    read_bytes: u64,
    read_truncated: bool,
    claims: &mut Vec<Claim>,
) {
    claims.push(claim(
        artifact,
        "media.container",
        json!({
            "format": "mp4",
            "top_level_boxes": facts.box_count,
            "read_bytes": read_bytes,
            "truncated": facts.truncated || read_truncated,
        }),
        Grade::O,
    ));

    if let Some(brand) = &facts.major_brand {
        claims.push(claim(artifact, "video.major_brand", json!(brand), Grade::O));
        claims.push(claim(
            artifact,
            "video.compatible_brands",
            json!(facts.compatible_brands),
            Grade::O,
        ));
    }

    if let Some(duration_ms) = facts.duration_ms() {
        claims.push(claim(
            artifact,
            "video.duration_ms",
            json!(duration_ms),
            Grade::D,
        ));
    }

    if let Some(created) = facts.creation_time.and_then(mp4_creation_iso) {
        claims.push(claim(artifact, "video.created", json!(created), Grade::O));
    }

    claims.push(claim(
        artifact,
        "video.tracks",
        json!({
            "count": facts.tracks.len(),
            "tracks": facts.tracks.iter().map(|track| json!({
                "handler": track.handler,
                "codec": track.codec,
            })).collect::<Vec<_>>(),
        }),
        Grade::O,
    ));

    claims.push(claim(
        artifact,
        "video.fragmented",
        json!(facts.fragmented),
        Grade::O,
    ));

    if let Some(faststart) = facts.faststart() {
        claims.push(claim(
            artifact,
            "video.faststart",
            json!(faststart),
            Grade::O,
        ));
    }
}

/// ISO BMFF counts seconds from 1904-01-01; Unix from 1970. Convert, and drop
/// values that predate the Unix epoch rather than emit a nonsense timestamp.
fn mp4_creation_iso(seconds_since_1904: u64) -> Option<String> {
    const MP4_TO_UNIX: u64 = 2_082_844_800;
    let unix = seconds_since_1904.checked_sub(MP4_TO_UNIX)?;
    if unix == 0 {
        return None;
    }
    Some(rc_core::rfc3339_from_unix(unix))
}

fn enrich(
    artifact: &Artifact,
    kind: Format,
    allow_exec: bool,
    ffprobe_override: Option<&Path>,
    claims: &mut Vec<Claim>,
) {
    if !allow_exec {
        claims.push(claim(
            artifact,
            "media.ffprobe.skipped",
            json!({"binary": "ffprobe", "reason": "allow_exec=false"}),
            Grade::I,
        ));
        return;
    }

    let binary = ffprobe_override
        .map(Path::to_path_buf)
        .or_else(|| proc::find_on_path("ffprobe"));
    if let Some(binary) = binary {
        match proc::ffprobe(&binary, Path::new(&artifact.uri)) {
            Ok(facts) => claims.push(claim(artifact, "media.ffprobe", facts.to_value(), Grade::O)),
            Err(err) => claims.push(claim(
                artifact,
                "media.ffprobe.error",
                json!({"message": err}),
                Grade::I,
            )),
        }
    } else {
        claims.push(claim(
            artifact,
            "media.ffprobe.unavailable",
            json!({"binary": "ffprobe", "searched": "PATH"}),
            Grade::I,
        ));
    }

    if !matches!(kind, Format::Mp4) {
        return;
    }
    let Some(binary) = proc::find_on_path("ffmpeg") else {
        claims.push(claim(
            artifact,
            "media.keyframe.unavailable",
            json!({"binary": "ffmpeg", "searched": "PATH"}),
            Grade::I,
        ));
        return;
    };

    let frame_path = proc::scratch_path("keyframe.png");
    let result = proc::extract_frame(&binary, Path::new(&artifact.uri), 1, &frame_path)
        .and_then(|()| fs::read(&frame_path).map_err(|err| format!("cannot read frame: {err}")));
    let _ = fs::remove_file(&frame_path);

    match result {
        Ok(frame) => {
            let dims = png::parse(&frame).ok();
            claims.push(claim(
                artifact,
                "media.keyframe",
                json!({
                    "sha256": Hash::of_bytes(&frame).to_string(),
                    "width": dims.as_ref().map(|d| d.width),
                    "height": dims.as_ref().map(|d| d.height),
                    "at_seconds": 1,
                }),
                Grade::O,
            ));
        }
        Err(err) => claims.push(claim(
            artifact,
            "media.keyframe.unavailable",
            json!({"binary": "ffmpeg", "reason": err}),
            Grade::I,
        )),
    }
}

fn claim(artifact: &Artifact, predicate: &str, value: Value, grade: Grade) -> Claim {
    let method =
        Method::new(TOOL, env!("CARGO_PKG_VERSION")).with_params(json!({"uri": artifact.uri}));
    let evidence = if grade.requires_evidence() {
        vec![artifact.hash.clone()]
    } else {
        Vec::new()
    };
    Claim::new(
        Domain::Media,
        artifact.hash.to_string(),
        predicate,
        value,
        grade,
        evidence,
        method,
        artifact.hash.clone(),
    )
}

fn error_claim(artifact: &Artifact, message: impl Into<String>) -> Claim {
    claim(
        artifact,
        "probe.error",
        json!({"message": message.into()}),
        Grade::I,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::path::PathBuf;
    use tempfile::TempDir;

    struct Fixture {
        _dir: TempDir,
        artifact: Artifact,
    }

    fn fixture(bytes: &[u8], format: Format) -> Fixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("artifact.bin");
        let mut file = File::create(&path).expect("create fixture");
        file.write_all(bytes).expect("write fixture");
        drop(file);
        let uri = path.to_string_lossy().into_owned();
        let artifact = Artifact::new(Hash::of_bytes(bytes), uri, bytes.len() as u64, format);
        Fixture {
            _dir: dir,
            artifact,
        }
    }

    fn claims_for(fixture: &Fixture) -> Vec<Claim> {
        let claims = MediaDriver::default().probe(&fixture.artifact);
        assert!(!claims.is_empty(), "probe must never return an empty vec");
        claims
    }

    fn find<'a>(claims: &'a [Claim], predicate: &str) -> Option<&'a Claim> {
        claims.iter().find(|claim| claim.predicate == predicate)
    }

    fn value<'a>(claims: &'a [Claim], predicate: &str) -> Option<&'a Value> {
        find(claims, predicate).map(|claim| &claim.value)
    }

    fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(data.len() as u32).to_be_bytes());
        bytes.extend_from_slice(kind);
        bytes.extend_from_slice(data);
        bytes.extend_from_slice(&[0u8; 4]); // CRC placeholder; not verified
        bytes
    }

    fn png_bytes(width: u32, height: u32, depth: u8, color: u8) -> Vec<u8> {
        let mut bytes = png::SIGNATURE.to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[depth, color, 0, 0, 0]);
        bytes.extend_from_slice(&chunk(b"IHDR", &ihdr));
        bytes.extend_from_slice(&chunk(b"IDAT", &[0x78, 0x9c, 0x00]));
        bytes.extend_from_slice(&chunk(b"IEND", &[]));
        bytes
    }

    fn segment(bytes: &mut Vec<u8>, marker: u8, data: &[u8]) {
        bytes.extend_from_slice(&[0xFF, marker]);
        bytes.extend_from_slice(&((data.len() + 2) as u16).to_be_bytes());
        bytes.extend_from_slice(data);
    }

    fn jpeg_bytes(width: u16, height: u16, sof: u8) -> Vec<u8> {
        let mut bytes = vec![0xFF, 0xD8];
        let app0 = b"JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00";
        segment(&mut bytes, 0xE0, app0);

        let mut dqt = vec![0u8];
        dqt.extend_from_slice(&[16u8; 64]);
        segment(&mut bytes, 0xDB, &dqt);

        let mut sof_data = vec![8u8];
        sof_data.extend_from_slice(&height.to_be_bytes());
        sof_data.extend_from_slice(&width.to_be_bytes());
        sof_data.push(3);
        for component in 1..=3u8 {
            sof_data.extend_from_slice(&[component, 0x11, 0]);
        }
        segment(&mut bytes, sof, &sof_data);

        // Start of scan; the driver must stop here.
        segment(&mut bytes, 0xDA, &[3, 1, 0, 2, 0x11, 3, 0x11, 0, 0x3F, 0]);
        bytes.extend_from_slice(&[0x12, 0x34, 0xFF, 0xD9]);
        bytes
    }

    fn bx(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&((body.len() + 8) as u32).to_be_bytes());
        bytes.extend_from_slice(kind);
        bytes.extend_from_slice(body);
        bytes
    }

    fn mvhd(timescale: u32, duration: u32, created: u32) -> Vec<u8> {
        let mut body = vec![0u8; 4]; // version + flags
        body.extend_from_slice(&created.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes()); // modification
        body.extend_from_slice(&timescale.to_be_bytes());
        body.extend_from_slice(&duration.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes()); // rate
        bx(b"mvhd", &body)
    }

    fn mp4_minimal() -> Vec<u8> {
        let mut ftyp = Vec::new();
        ftyp.extend_from_slice(b"isom");
        ftyp.extend_from_slice(&0u32.to_be_bytes());
        ftyp.extend_from_slice(b"isom");
        ftyp.extend_from_slice(b"mp42");

        let moov = mvhd(1000, 5000, 3_600_000_000);

        let mut bytes = bx(b"ftyp", &ftyp);
        bytes.extend_from_slice(&bx(b"moov", &moov));
        bytes.extend_from_slice(&bx(b"mdat", &[0u8; 16]));
        bytes
    }

    #[test]
    fn accepts_media_formats_only() {
        let mp4 = Artifact::new(Hash::of_bytes(b"m"), "m", 1, Format::Mp4);
        let png_artifact = Artifact::new(Hash::of_bytes(b"p"), "p", 1, Format::Png);
        let jpeg_artifact = Artifact::new(Hash::of_bytes(b"j"), "j", 1, Format::Jpeg);
        let elf = Artifact::new(Hash::of_bytes(b"e"), "e", 1, Format::Elf);
        assert!(MediaDriver::default().accepts(&mp4));
        assert!(MediaDriver::default().accepts(&png_artifact));
        assert!(MediaDriver::default().accepts(&jpeg_artifact));
        assert!(!MediaDriver::default().accepts(&elf));
    }

    #[test]
    fn png_minimal_reports_ihdr() {
        let fixture = fixture(&png_bytes(2, 3, 8, 6), Format::Png);
        let claims = claims_for(&fixture);
        assert!(find(&claims, "probe.error").is_none());
        let container = value(&claims, "media.container").expect("container claim");
        assert_eq!(container["width"], 2);
        assert_eq!(container["height"], 3);
        assert_eq!(container["bit_depth"], 8);
        assert_eq!(container["color_type"], 6);
        assert_eq!(container["color_type_name"], "truecolor-alpha");
        assert_eq!(container["interlace"], 0);
        assert_eq!(value(&claims, "image.animated"), Some(&json!(false)));
    }

    #[test]
    fn png_chunk_census_marks_apng() {
        let mut bytes = png::SIGNATURE.to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&4u32.to_be_bytes());
        ihdr.extend_from_slice(&4u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        bytes.extend_from_slice(&chunk(b"IHDR", &ihdr));
        bytes.extend_from_slice(&chunk(b"sRGB", &[0]));
        bytes.extend_from_slice(&chunk(b"tEXt", b"Comment\0hi"));
        bytes.extend_from_slice(&chunk(b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0]));
        bytes.extend_from_slice(&chunk(b"IDAT", &[1, 2, 3]));
        bytes.extend_from_slice(&chunk(b"IEND", &[]));

        let fixture = fixture(&bytes, Format::Png);
        let claims = claims_for(&fixture);
        let census = value(&claims, "image.chunks").expect("census claim");
        assert_eq!(census["text"], 1);
        assert_eq!(census["actl"], 1);
        assert_eq!(census["srgb"], true);
        assert_eq!(value(&claims, "image.animated"), Some(&json!(true)));
    }

    #[test]
    fn png_truncated_header_is_an_error_claim() {
        let fixture = fixture(&png::SIGNATURE, Format::Png);
        let claims = claims_for(&fixture);
        assert!(find(&claims, "probe.error").is_some(), "{claims:?}");
        assert!(find(&claims, "media.container").is_none());
    }

    #[test]
    fn jpeg_minimal_reports_sof_dims() {
        let fixture = fixture(&jpeg_bytes(4, 4, 0xC0), Format::Jpeg);
        let claims = claims_for(&fixture);
        assert!(find(&claims, "probe.error").is_none());
        let dims = value(&claims, "image.dimensions").expect("dimensions claim");
        assert_eq!(dims["width"], 4);
        assert_eq!(dims["height"], 4);
        assert_eq!(dims["baseline"], true);
        assert_eq!(dims["encoding"], "baseline");
        assert_eq!(value(&claims, "image.progressive"), Some(&json!(false)));
        let exif = value(&claims, "image.exif").expect("exif claim");
        assert_eq!(exif["present"], false);
        let icc = value(&claims, "image.icc").expect("icc claim");
        assert_eq!(icc["present"], false);
    }

    #[test]
    fn jpeg_progressive_and_quality_hint() {
        let fixture = fixture(&jpeg_bytes(8, 6, 0xC2), Format::Jpeg);
        let claims = claims_for(&fixture);
        assert_eq!(value(&claims, "image.progressive"), Some(&json!(true)));
        let hint = value(&claims, "image.quality_hint").expect("quality hint");
        let quality = hint["quality"].as_u64().expect("numeric quality");
        assert!((1..=100).contains(&quality), "{hint}");
        assert_eq!(hint["approx"], true);
    }

    #[test]
    fn mp4_minimal_reports_brand_duration_and_faststart() {
        let fixture = fixture(&mp4_minimal(), Format::Mp4);
        let claims = claims_for(&fixture);
        assert!(find(&claims, "probe.error").is_none(), "{claims:?}");
        assert_eq!(value(&claims, "video.major_brand"), Some(&json!("isom")));
        assert_eq!(
            value(&claims, "video.compatible_brands"),
            Some(&json!(["isom", "mp42"]))
        );
        assert_eq!(value(&claims, "video.duration_ms"), Some(&json!(5000)));
        let tracks = value(&claims, "video.tracks").expect("tracks claim");
        assert_eq!(tracks["count"], 0);
        assert_eq!(value(&claims, "video.faststart"), Some(&json!(true)));
        assert_eq!(value(&claims, "video.fragmented"), Some(&json!(false)));
        assert_eq!(
            value(&claims, "video.created"),
            Some(&json!(rc_core::rfc3339_from_unix(
                3_600_000_000 - 2_082_844_800
            )))
        );
    }

    #[test]
    fn mp4_track_reports_handler_and_codec() {
        let mut hdlr = vec![0u8; 8]; // version/flags + pre_defined
        hdlr.extend_from_slice(b"vide");
        hdlr.extend_from_slice(&[0u8; 8]); // reserved + name

        let mut stsd = vec![0u8; 4]; // version/flags
        stsd.extend_from_slice(&1u32.to_be_bytes()); // entry_count
        stsd.extend_from_slice(&0u32.to_be_bytes()); // entry size
        stsd.extend_from_slice(b"avc1");

        let stbl = bx(b"stbl", &bx(b"stsd", &stsd));
        let minf = bx(b"minf", &stbl);
        let mut mdia_body = bx(b"hdlr", &hdlr);
        mdia_body.extend_from_slice(&minf);
        let trak = bx(b"trak", &bx(b"mdia", &mdia_body));

        let mut moov = mvhd(600, 1200, 0);
        moov.extend_from_slice(&trak);

        let mut bytes = bx(b"ftyp", b"isom\0\0\0\0isom");
        bytes.extend_from_slice(&bx(b"moov", &moov));
        bytes.extend_from_slice(&bx(b"mdat", &[0u8; 8]));

        let fixture = fixture(&bytes, Format::Mp4);
        let claims = claims_for(&fixture);
        let tracks = value(&claims, "video.tracks").expect("tracks claim");
        assert_eq!(tracks["count"], 1);
        assert_eq!(tracks["tracks"][0]["handler"], "vide");
        assert_eq!(tracks["tracks"][0]["codec"], "avc1");
        assert_eq!(value(&claims, "video.duration_ms"), Some(&json!(2000)));
    }

    #[test]
    fn mp4_truncated_mdat_still_marks_faststart() {
        let mut ftyp = Vec::new();
        ftyp.extend_from_slice(b"isom");
        ftyp.extend_from_slice(&0u32.to_be_bytes());

        let mut bytes = bx(b"ftyp", &ftyp);
        bytes.extend_from_slice(&bx(b"moov", &mvhd(1000, 2000, 0)));
        // Declared mdat size runs past the buffer: only the header was read.
        let mut mdat_header = Vec::new();
        mdat_header.extend_from_slice(&4096u32.to_be_bytes());
        mdat_header.extend_from_slice(b"mdat");
        bytes.extend_from_slice(&mdat_header);

        let fixture = fixture(&bytes, Format::Mp4);
        let claims = claims_for(&fixture);
        assert!(find(&claims, "probe.error").is_none(), "{claims:?}");
        assert_eq!(value(&claims, "video.faststart"), Some(&json!(true)));
        let container = value(&claims, "media.container").expect("container claim");
        assert_eq!(container["truncated"], true);
    }

    #[test]
    fn random_bytes_produce_an_error_claim() {
        let bytes: Vec<u8> = (0..100u16).map(|i| ((i * 37 + 11) % 256) as u8).collect();
        let fixture = fixture(&bytes, Format::Mp4);
        let claims = claims_for(&fixture);
        assert!(find(&claims, "probe.error").is_some(), "{claims:?}");
        assert!(find(&claims, "media.container").is_none());
    }

    #[cfg(unix)]
    fn ffprobe_stub(dir: &Path, marker: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let script = dir.join("ffprobe");
        fs::write(
            &script,
            format!("#!/bin/sh\n: > '{}'\nexit 1\n", marker.to_string_lossy()),
        )
        .expect("write stub");
        let mut permissions = fs::metadata(&script).expect("stub metadata").permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script, permissions).expect("chmod stub");
        script
    }

    #[cfg(unix)]
    #[test]
    fn without_allow_exec_ffprobe_is_never_spawned() {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("spawned");
        let stub = ffprobe_stub(dir.path(), &marker);

        let fixture = fixture(&mp4_minimal(), Format::Mp4);
        let claims = MediaDriver::new(false).probe_with(&fixture.artifact, Some(&stub));

        assert!(!marker.exists(), "ffprobe must not run without allow_exec");
        assert!(
            find(&claims, "media.ffprobe.skipped").is_some(),
            "{claims:?}"
        );
        assert!(find(&claims, "media.ffprobe").is_none(), "{claims:?}");
        assert!(find(&claims, "media.container").is_some(), "{claims:?}");
    }

    #[cfg(unix)]
    #[test]
    fn with_allow_exec_ffprobe_is_spawned() {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("spawned");
        let stub = ffprobe_stub(dir.path(), &marker);

        let fixture = fixture(&mp4_minimal(), Format::Mp4);
        let claims = MediaDriver::new(true).probe_with(&fixture.artifact, Some(&stub));

        assert!(
            marker.exists(),
            "ffprobe should run when allow_exec is true"
        );
        assert!(find(&claims, "media.ffprobe.error").is_some(), "{claims:?}");
        assert!(find(&claims, "media.container").is_some(), "{claims:?}");
    }

    #[test]
    fn sample_mp4_with_allow_exec_emits_container_claims() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../rc-cli/tests/fixtures/sample.mp4");
        let Ok(bytes) = fs::read(&path) else {
            eprintln!("sample.mp4 fixture missing; skipping");
            return;
        };
        let artifact = Artifact::new(
            Hash::of_bytes(&bytes),
            path.to_string_lossy().into_owned(),
            bytes.len() as u64,
            Format::Mp4,
        );
        let claims = MediaDriver::new(true).probe(&artifact);
        assert!(find(&claims, "media.container").is_some(), "{claims:?}");
        assert!(find(&claims, "video.major_brand").is_some(), "{claims:?}");
    }
}
