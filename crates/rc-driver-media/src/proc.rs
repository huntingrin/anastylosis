//! Optional external tools: PATH lookup, a hard watchdog, and the ffprobe /
//! ffmpeg enrichment used by the media driver.
//!
//! Nothing here is required. If a binary is absent the driver emits an
//! inferred "unavailable" claim and moves on; if a binary hangs it is killed
//! after ten seconds and the probe still returns.

use serde_json::{Value, json};
use std::env;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A binary is killed if it has not exited within this window.
pub const TIMEOUT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(50);
const MAX_OUTPUT: u64 = 4 * 1024 * 1024;

pub struct Finished {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

/// Find an executable on `PATH`. Absolute paths and explicit relative paths
/// are returned as-is when the file exists.
pub fn find_on_path(name: &str) -> Option<PathBuf> {
    let direct = Path::new(name);
    if direct.components().count() > 1 {
        return direct.is_file().then(|| direct.to_path_buf());
    }
    let path = env::var_os("PATH")?;
    env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// Run a command with stdout/stderr piped, polling `try_wait` every 50 ms.
/// On timeout the child is killed and reaped before returning.
pub fn run(cmd: &mut Command) -> std::io::Result<Finished> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;

    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let out_reader = thread::spawn(move || drain(&mut stdout));
    let err_reader = thread::spawn(move || drain(&mut stderr));

    let started = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if started.elapsed() >= TIMEOUT {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().ok();
                }
                thread::sleep(POLL);
            }
            Err(_) => {
                let _ = child.kill();
                break child.wait().ok();
            }
        }
    };

    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();

    Ok(Finished {
        success: status.is_some_and(|s| s.success()) && !timed_out,
        code: status.and_then(|s| s.code()),
        stdout,
        stderr,
        timed_out,
    })
}

fn drain<R: Read>(reader: &mut Option<R>) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Some(reader) = reader.as_mut() {
        let _ = reader.take(MAX_OUTPUT).read_to_end(&mut buf);
    }
    buf
}

/// ffprobe's JSON view, reduced to the fields the driver reports.
#[derive(Debug, Clone, PartialEq)]
pub struct FfprobeFacts {
    pub format_name: Option<Value>,
    pub duration: Option<Value>,
    pub bit_rate: Option<Value>,
    pub nb_streams: Option<Value>,
    pub streams: Vec<Value>,
}

pub fn ffprobe(binary: &Path, input: &Path) -> Result<FfprobeFacts, String> {
    let mut cmd = Command::new(binary);
    cmd.args([
        "-v",
        "error",
        "-print_format",
        "json",
        "-show_format",
        "-show_streams",
    ])
    .arg(input);
    let out = run(&mut cmd).map_err(|err| format!("failed to spawn ffprobe: {err}"))?;
    if !out.success {
        let detail = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "ffprobe exited with {:?}{}{}",
            out.code,
            if out.timed_out { " (timed out)" } else { "" },
            if detail.trim().is_empty() {
                String::new()
            } else {
                format!(": {}", detail.trim())
            }
        ));
    }
    let parsed: Value = serde_json::from_slice(&out.stdout)
        .map_err(|err| format!("ffprobe emitted invalid JSON: {err}"))?;

    let format = parsed.get("format");
    let pick = |key: &str| format.and_then(|f| f.get(key)).cloned();

    let streams = parsed
        .get("streams")
        .and_then(Value::as_array)
        .map(|streams| {
            streams
                .iter()
                .map(|s| {
                    let mut reduced = serde_json::Map::new();
                    for key in [
                        "index",
                        "codec_type",
                        "codec_name",
                        "width",
                        "height",
                        "r_frame_rate",
                    ] {
                        if let Some(value) = s.get(key) {
                            reduced.insert(key.to_string(), value.clone());
                        }
                    }
                    Value::Object(reduced)
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(FfprobeFacts {
        format_name: pick("format_name"),
        duration: pick("duration"),
        bit_rate: pick("bit_rate"),
        nb_streams: pick("nb_streams"),
        streams,
    })
}

impl FfprobeFacts {
    pub fn to_value(&self) -> Value {
        json!({
            "format_name": self.format_name,
            "duration": self.duration,
            "bit_rate": self.bit_rate,
            "nb_streams": self.nb_streams,
            "streams": self.streams,
        })
    }
}

/// Unique-enough scratch path; the driver removes it afterwards.
pub fn scratch_path(suffix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    env::temp_dir().join(format!(
        "rc-driver-media-{}-{nanos}-{suffix}",
        std::process::id()
    ))
}

/// Extract one frame at `at_secs` to `out` (PNG). The caller owns `out`.
pub fn extract_frame(binary: &Path, input: &Path, at_secs: u64, out: &Path) -> Result<(), String> {
    let mut cmd = Command::new(binary);
    cmd.args(["-v", "error", "-y"])
        .arg("-ss")
        .arg(at_secs.to_string())
        .arg("-i")
        .arg(input)
        .args(["-frames:v", "1"])
        .arg(out);
    let finished = run(&mut cmd).map_err(|err| format!("failed to spawn ffmpeg: {err}"))?;
    if !finished.success {
        let detail = String::from_utf8_lossy(&finished.stderr);
        return Err(format!(
            "ffmpeg exited with {:?}{}{}",
            finished.code,
            if finished.timed_out {
                " (timed out)"
            } else {
                ""
            },
            if detail.trim().is_empty() {
                String::new()
            } else {
                format!(": {}", detail.trim())
            }
        ));
    }
    if !out.is_file() {
        return Err("ffmpeg reported success but wrote no frame".to_string());
    }
    Ok(())
}
