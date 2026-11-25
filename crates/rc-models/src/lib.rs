//! rc-models: synchronous OpenAI-compatible gateway with budget enforcement,
//! usage accounting and an append-only call recorder.
//!
//! Every call is charged against `ModelConfig::per_target_usd` using a
//! conservative estimate before the request leaves the process, then
//! reconciled to the actual token usage. When a recorder path is set, every
//! attempt appends one JSON line so any VLM claim can be reproduced from the
//! recorded call.
//!
//! The client is deliberately synchronous ([`ureq`]) and every request carries
//! a 20 second timeout. No async runtime is required.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Request timeout applied to every call.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// Maximum number of response-body characters kept in an [`ModelError::Http`].
const BODY_PREFIX_LEN: usize = 200;

/// Output-token allowance used for the pre-call budget estimate.
const ESTIMATED_OUTPUT_TOKENS: u32 = 512;

/// Default endpoint when `RC_MODEL_BASE_URL` is unset.
const DEFAULT_BASE_URL: &str = "https://api.openai.com/v1";

/// Default model when `RC_MODEL_DEFAULT` is unset.
const DEFAULT_MODEL: &str = "gpt-4o-mini";

/// Default budget when `RC_MODEL_BUDGET_USD` is unset.
const DEFAULT_BUDGET_USD: f64 = 2.0;

/// Configuration for a model endpoint.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelConfig {
    pub base_url: String,
    pub api_key: Option<String>,
    pub default_model: String,
    pub cheap_model: String,
    pub per_target_usd: f64,
}

impl ModelConfig {
    /// Build a configuration from the process environment.
    ///
    /// * `RC_MODEL_BASE_URL` (default `https://api.openai.com/v1`)
    /// * `RC_MODEL_API_KEY`
    /// * `RC_MODEL_DEFAULT` (default `gpt-4o-mini`)
    /// * `RC_MODEL_CHEAP` (defaults to `RC_MODEL_DEFAULT`)
    /// * `RC_MODEL_BUDGET_USD` (default `2.0`)
    pub fn from_env() -> Self {
        let base_url = env_non_empty("RC_MODEL_BASE_URL")
            .unwrap_or_else(|| DEFAULT_BASE_URL.to_string())
            .trim_end_matches('/')
            .to_string();
        let default_model =
            env_non_empty("RC_MODEL_DEFAULT").unwrap_or_else(|| DEFAULT_MODEL.to_string());
        let cheap_model = env_non_empty("RC_MODEL_CHEAP").unwrap_or_else(|| default_model.clone());
        let per_target_usd = env_non_empty("RC_MODEL_BUDGET_USD")
            .and_then(|raw| raw.parse::<f64>().ok())
            .filter(|usd| usd.is_finite() && *usd >= 0.0)
            .unwrap_or(DEFAULT_BUDGET_USD);

        Self {
            base_url,
            api_key: env_non_empty("RC_MODEL_API_KEY"),
            default_model,
            cheap_model,
            per_target_usd,
        }
    }

    /// True when an API key is present and non-empty.
    pub fn is_configured(&self) -> bool {
        self.api_key
            .as_deref()
            .is_some_and(|key| !key.trim().is_empty())
    }
}

/// Token/cost accounting for one model call.
#[derive(Debug, Clone, PartialEq)]
pub struct Usage {
    pub model: String,
    pub prompt_hash: String,
    pub input_tokens: u32,
    pub output_tokens: u32,
    pub usd: f64,
}

/// Errors surfaced by the model client.
#[derive(Debug, thiserror::Error)]
pub enum ModelError {
    #[error("model client is not configured: set RC_MODEL_API_KEY")]
    NotConfigured,

    #[error("budget exceeded: estimated ${estimate_usd:.6} > remaining ${remaining_usd:.6}")]
    BudgetExceeded {
        estimate_usd: f64,
        remaining_usd: f64,
    },

    #[error("http {status}: {body_prefix}")]
    Http { status: u16, body_prefix: String },

    #[error("could not decode model response: {0}")]
    Decode(String),
}

/// One image + prompt -> a description plus usage accounting.
pub trait Vision {
    fn describe(&self, image_png: &[u8], prompt: &str) -> Result<(String, Usage)>;
}

/// Synchronous model client with in-memory budget accounting.
pub struct ModelClient {
    config: ModelConfig,
    recorder: Option<PathBuf>,
    spent_usd: Mutex<f64>,
    agent: ureq::Agent,
}

impl ModelClient {
    pub fn new(config: ModelConfig) -> Self {
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_global(Some(REQUEST_TIMEOUT))
                // Status codes are handled here so error bodies can be recorded
                // instead of being collapsed into `ureq::Error::StatusCode`.
                .http_status_as_error(false)
                .build(),
        );
        Self {
            config,
            recorder: None,
            spent_usd: Mutex::new(0.0),
            agent,
        }
    }

    /// Append one JSON line per call to `path` (parent directories created).
    pub fn with_recorder(mut self, path: PathBuf) -> Self {
        self.recorder = Some(path);
        self
    }

    /// True when an API key is present.
    pub fn configured(&self) -> bool {
        self.config.is_configured()
    }

    /// USD charged so far (estimate reconciled to actual after each call).
    pub fn spent_usd(&self) -> f64 {
        *self.spent_usd.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `per_target_usd` minus [`Self::spent_usd`], never negative.
    pub fn remaining_usd(&self) -> f64 {
        (self.config.per_target_usd - self.spent_usd()).max(0.0)
    }

    /// Configured budget cap in USD.
    pub fn budget_usd(&self) -> f64 {
        self.config.per_target_usd
    }

    /// Borrow the configuration.
    pub fn config(&self) -> &ModelConfig {
        &self.config
    }

    /// Run one chat completion.
    ///
    /// The prompt and images are hashed (SHA-256) before anything else, so a
    /// failed attempt still records a verifiable prompt identity. If the
    /// pre-call estimate exceeds the remaining budget the request is never
    /// sent and [`ModelError::BudgetExceeded`] is returned.
    pub fn complete(
        &mut self,
        model: &str,
        prompt: &str,
        images_png: &[Vec<u8>],
    ) -> Result<(String, Usage)> {
        self.run(model, prompt, images_png)
    }

    fn run(&self, model: &str, prompt: &str, images_png: &[Vec<u8>]) -> Result<(String, Usage)> {
        let prompt_hash = prompt_hash(model, prompt, images_png);
        let warning = price_per_million(model).is_none().then(|| {
            json!({
                "warning": format!("unknown model pricing for '{model}'; usd recorded as 0"),
            })
        });

        if !self.configured() {
            let err = ModelError::NotConfigured;
            self.record_failure(model, &prompt_hash, &err, warning);
            return Err(err.into());
        }

        let estimate = estimate_usd(model, prompt);
        let remaining = self.remaining_usd();
        if estimate > remaining {
            let err = ModelError::BudgetExceeded {
                estimate_usd: estimate,
                remaining_usd: remaining,
            };
            self.record_failure(model, &prompt_hash, &err, warning);
            return Err(err.into());
        }

        // Charge the estimate up front; reconcile below.
        self.add_spent(estimate);

        match self.http_complete(model, prompt, images_png) {
            Ok((content, input_tokens, output_tokens)) => {
                let usd = actual_usd(model, input_tokens, output_tokens);
                self.add_spent(usd - estimate);
                let usage = Usage {
                    model: model.to_string(),
                    prompt_hash: prompt_hash.clone(),
                    input_tokens,
                    output_tokens,
                    usd,
                };
                self.record(RecordLine {
                    model,
                    prompt_hash: &prompt_hash,
                    input_tokens,
                    output_tokens,
                    usd,
                    ok: true,
                    error: None,
                    ts: now_secs(),
                    params: warning,
                });
                Ok((content, usage))
            }
            Err(err) => {
                // The request failed: release the estimate, nothing was spent.
                self.add_spent(-estimate);
                self.record_failure(model, &prompt_hash, &err, warning);
                Err(err.into())
            }
        }
    }

    fn http_complete(
        &self,
        model: &str,
        prompt: &str,
        images_png: &[Vec<u8>],
    ) -> Result<(String, u32, u32), ModelError> {
        let api_key = self
            .config
            .api_key
            .as_deref()
            .filter(|key| !key.trim().is_empty())
            .ok_or(ModelError::NotConfigured)?;

        let mut content_parts = vec![json!({"type": "text", "text": prompt})];
        for image in images_png {
            content_parts.push(json!({
                "type": "image_url",
                "image_url": {
                    "url": format!(
                        "data:{};base64,{}",
                        image_mime(image),
                        base64_encode(image)
                    ),
                },
            }));
        }

        let body = json!({
            "model": model,
            "messages": [{"role": "user", "content": content_parts}],
            "max_tokens": 512,
        });

        let url = format!(
            "{}/chat/completions",
            self.config.base_url.trim_end_matches('/')
        );

        let mut response = self
            .agent
            .post(&url)
            .header("Authorization", format!("Bearer {api_key}"))
            .send_json(&body)
            .map_err(|err| ModelError::Http {
                status: 0,
                body_prefix: err.to_string(),
            })?;

        let status = response.status().as_u16();
        let text = response
            .body_mut()
            .read_to_string()
            .map_err(|err| ModelError::Decode(err.to_string()))?;

        if !(200..300).contains(&status) {
            return Err(ModelError::Http {
                status,
                body_prefix: truncate_chars(&text, BODY_PREFIX_LEN),
            });
        }

        let value: Value =
            serde_json::from_str(&text).map_err(|err| ModelError::Decode(err.to_string()))?;

        let content = value
            .get("choices")
            .and_then(|choices| choices.get(0))
            .and_then(|choice| choice.get("message"))
            .and_then(|message| message.get("content"))
            .and_then(Value::as_str)
            .ok_or_else(|| ModelError::Decode("missing choices[0].message.content".to_string()))?
            .to_string();

        let input_tokens = token_count(&value, "prompt_tokens");
        let output_tokens = token_count(&value, "completion_tokens");

        Ok((content, input_tokens, output_tokens))
    }

    fn add_spent(&self, delta: f64) {
        let mut spent = self.spent_usd.lock().unwrap_or_else(|e| e.into_inner());
        *spent += delta;
    }

    fn record_failure(
        &self,
        model: &str,
        prompt_hash: &str,
        err: &ModelError,
        params: Option<Value>,
    ) {
        self.record(RecordLine {
            model,
            prompt_hash,
            input_tokens: 0,
            output_tokens: 0,
            usd: 0.0,
            ok: false,
            error: Some(err.to_string()),
            ts: now_secs(),
            params,
        });
    }

    fn record(&self, line: RecordLine<'_>) {
        let Some(path) = self.recorder.as_deref() else {
            return;
        };
        if let Err(err) = append_line(path, &line) {
            // Never surface recorder I/O as a model failure; the call already
            // happened. Do not print prompt bodies or the API key.
            eprintln!("rc-models: could not append call record: {err}");
        }
    }
}

impl std::fmt::Debug for ModelClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelClient")
            .field("base_url", &self.config.base_url)
            .field("default_model", &self.config.default_model)
            .field("cheap_model", &self.config.cheap_model)
            .field("per_target_usd", &self.config.per_target_usd)
            .field("configured", &self.configured())
            .field("recorder", &self.recorder)
            .finish_non_exhaustive()
    }
}

impl Vision for ModelClient {
    fn describe(&self, image_png: &[u8], prompt: &str) -> Result<(String, Usage)> {
        let model = self.config.cheap_model.clone();
        self.run(&model, prompt, std::slice::from_ref(&image_png.to_vec()))
    }
}

#[derive(Serialize)]
struct RecordLine<'a> {
    model: &'a str,
    prompt_hash: &'a str,
    input_tokens: u32,
    output_tokens: u32,
    usd: f64,
    ok: bool,
    error: Option<String>,
    ts: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<Value>,
}

fn append_line(path: &Path, line: &RecordLine<'_>) -> std::io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string(line).map_err(std::io::Error::other)?;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    file.write_all(json.as_bytes())?;
    file.write_all(b"\n")?;
    file.flush()
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn token_count(value: &Value, key: &str) -> u32 {
    value
        .get("usage")
        .and_then(|usage| usage.get(key))
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(u64::from(u32::MAX)) as u32
}

/// SHA-256 over model, prompt and every image. Lengths are folded in so
/// concatenations cannot collide; the hex digest is prefixed with `sha256:`.
fn prompt_hash(model: &str, prompt: &str, images_png: &[Vec<u8>]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"rc-models/v1\0");
    hasher.update(model.as_bytes());
    hasher.update([0u8]);
    hasher.update(prompt.as_bytes());
    hasher.update([0u8]);
    for image in images_png {
        hasher.update((image.len() as u64).to_be_bytes());
        hasher.update(image);
    }
    format!("sha256:{}", hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Input/output USD per million tokens for the models this build knows about.
fn price_per_million(model: &str) -> Option<(f64, f64)> {
    let normalized = model
        .rsplit('/')
        .next()
        .unwrap_or(model)
        .trim()
        .to_ascii_lowercase();
    let price = match normalized.as_str() {
        "gpt-4o-mini" => (0.15, 0.60),
        "gpt-4o" => (2.50, 10.00),
        "gpt-4.1" => (2.00, 8.00),
        "gpt-4.1-mini" => (0.40, 1.60),
        "gpt-4.1-nano" => (0.10, 0.40),
        "o4-mini" => (1.10, 4.40),
        _ => return None,
    };
    Some(price)
}

fn estimate_usd(model: &str, prompt: &str) -> f64 {
    let Some((input_price, output_price)) = price_per_million(model) else {
        return 0.0;
    };
    // Rough tokenizer stand-in: ~4 characters per token.
    let input_tokens = (prompt.chars().count() / 4).max(1) as f64;
    let output_tokens = f64::from(ESTIMATED_OUTPUT_TOKENS);
    (input_tokens * input_price + output_tokens * output_price) / 1_000_000.0
}

fn actual_usd(model: &str, input_tokens: u32, output_tokens: u32) -> f64 {
    let Some((input_price, output_price)) = price_per_million(model) else {
        return 0.0;
    };
    (f64::from(input_tokens) * input_price + f64::from(output_tokens) * output_price) / 1_000_000.0
}

fn truncate_chars(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn image_mime(input: &[u8]) -> &'static str {
    if input.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if input.starts_with(&[0xff, 0xd8, 0xff]) {
        "image/jpeg"
    } else if input.len() >= 12 && &input[0..4] == b"RIFF" && &input[8..12] == b"WEBP" {
        "image/webp"
    } else if input.starts_with(b"GIF87a") || input.starts_with(b"GIF89a") {
        "image/gif"
    } else {
        // Unknown bytes keep the historical default rather than inventing a
        // type the gateway will reject.
        "image/png"
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    const OK_BODY: &str = r#"{"id":"chatcmpl-1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"A small red square."},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":7,"total_tokens":19}}"#;
    const UNAUTHORIZED_BODY: &str =
        r#"{"error":{"message":"invalid api key","type":"invalid_request_error"}}"#;

    /// Minimal canned HTTP/1.1 server. One connection per request; the thread
    /// is detached and dies with the test process.
    fn spawn_server(status: u16, body: &'static str) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind canned server");
        let addr = format!("http://{}", listener.local_addr().expect("addr"));
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                read_request(&mut stream);
                let response = format!(
                    "HTTP/1.1 {status} Canned\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        (addr, hits)
    }

    fn read_request(stream: &mut std::net::TcpStream) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = stream.read(&mut chunk).unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..end]);
                let length = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                if buf.len() >= end + 4 + length {
                    break;
                }
            }
        }
    }

    fn config(base_url: &str) -> ModelConfig {
        ModelConfig {
            base_url: base_url.to_string(),
            api_key: Some("test-key-never-logged".to_string()),
            default_model: "gpt-4o-mini".to_string(),
            cheap_model: "gpt-4o-mini".to_string(),
            per_target_usd: 2.0,
        }
    }

    fn assert_error<T: std::fmt::Debug>(
        result: Result<T>,
        predicate: impl FnOnce(&ModelError) -> bool,
    ) {
        let err = result.expect_err("expected an error");
        let model_err = err
            .downcast_ref::<ModelError>()
            .expect("error should be ModelError");
        assert!(predicate(model_err), "unexpected error: {model_err}");
    }

    #[test]
    fn parses_canned_completion_and_prices_it() {
        let (base_url, hits) = spawn_server(200, OK_BODY);
        let mut client = ModelClient::new(config(&base_url));

        let (content, usage) = client
            .complete("gpt-4o-mini", "describe this", &[])
            .expect("canned 200");

        assert_eq!(content, "A small red square.");
        assert_eq!(usage.model, "gpt-4o-mini");
        assert_eq!(usage.input_tokens, 12);
        assert_eq!(usage.output_tokens, 7);
        assert!(usage.usd > 0.0, "known model must price usage");
        assert!(usage.prompt_hash.starts_with("sha256:"));
        assert!(client.spent_usd() > 0.0);
        assert!(client.remaining_usd() < 2.0);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn http_401_is_reported_and_recorded_as_failure() {
        let (base_url, _hits) = spawn_server(401, UNAUTHORIZED_BODY);
        let dir = tempfile::tempdir().expect("tempdir");
        let record_path = dir.path().join("nested/calls.jsonl");
        let mut client = ModelClient::new(config(&base_url)).with_recorder(record_path.clone());

        assert_error(
            client.complete("gpt-4o-mini", "secret prompt", &[]),
            |err| matches!(err, ModelError::Http { status: 401, .. }),
        );

        let raw = std::fs::read_to_string(&record_path).expect("recorder line");
        let line: Value = serde_json::from_str(raw.trim()).expect("json line");
        assert_eq!(line["ok"], Value::Bool(false));
        assert_eq!(line["model"], "gpt-4o-mini");
        assert!(line["error"].as_str().is_some_and(|e| e.contains("401")));
        assert_eq!(line["input_tokens"], 0);
        assert_eq!(client.spent_usd(), 0.0);
    }

    #[test]
    fn exhausted_budget_never_touches_the_server() {
        let (base_url, hits) = spawn_server(200, OK_BODY);
        let mut cfg = config(&base_url);
        cfg.per_target_usd = 0.0001;
        let mut client = ModelClient::new(cfg);

        assert_error(client.complete("gpt-4o-mini", "hello", &[]), |err| {
            matches!(err, ModelError::BudgetExceeded { .. })
        });

        thread::sleep(Duration::from_millis(50));
        assert_eq!(hits.load(Ordering::SeqCst), 0, "no request may be sent");
        assert_eq!(client.spent_usd(), 0.0);
    }

    #[test]
    fn from_env_without_key_is_not_configured() {
        static ENV_LOCK: Mutex<()> = Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: tests in this crate are the only users of this variable and
        // are serialized by ENV_LOCK.
        unsafe { std::env::remove_var("RC_MODEL_API_KEY") };

        let cfg = ModelConfig::from_env();
        assert!(!cfg.is_configured());
        assert_eq!(cfg.base_url, DEFAULT_BASE_URL);
        assert_eq!(cfg.default_model, DEFAULT_MODEL);
        assert_eq!(cfg.per_target_usd, DEFAULT_BUDGET_USD);

        let mut client = ModelClient::new(cfg);
        assert!(!client.configured());
        assert_error(client.complete("gpt-4o-mini", "hello", &[]), |err| {
            matches!(err, ModelError::NotConfigured)
        });
    }

    #[test]
    fn image_mime_sniffs_magic() {
        assert_eq!(image_mime(b"\x89PNG\r\n\x1a\nrest"), "image/png");
        let jpeg = [0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, b'J', b'F'];
        assert_eq!(image_mime(&jpeg), "image/jpeg");
        let mut webp = b"RIFF".to_vec();
        webp.extend_from_slice(&[0, 0, 0, 0]);
        webp.extend_from_slice(b"WEBP");
        assert_eq!(image_mime(&webp), "image/webp");
        assert_eq!(image_mime(b"GIF89a...."), "image/gif");
        assert_eq!(image_mime(b"not-an-image"), "image/png");
    }

    #[test]
    fn prompt_hash_is_stable_and_image_sensitive() {
        let (base_url, _hits) = spawn_server(200, OK_BODY);
        let mut client = ModelClient::new(config(&base_url));
        let image_a = vec![1u8, 2, 3, 4];
        let image_b = vec![1u8, 2, 3, 5];

        let (_, first) = client
            .complete("gpt-4o-mini", "same prompt", std::slice::from_ref(&image_a))
            .expect("first call");
        let (_, second) = client
            .complete("gpt-4o-mini", "same prompt", std::slice::from_ref(&image_a))
            .expect("second call");
        let (_, third) = client
            .complete("gpt-4o-mini", "same prompt", std::slice::from_ref(&image_b))
            .expect("third call");

        assert_eq!(first.prompt_hash, second.prompt_hash);
        assert_ne!(first.prompt_hash, third.prompt_hash);
    }

    #[test]
    fn unknown_model_prices_at_zero_and_records_a_warning() {
        let (base_url, _hits) = spawn_server(200, OK_BODY);
        let dir = tempfile::tempdir().expect("tempdir");
        let record_path = dir.path().join("calls.jsonl");
        let mut client = ModelClient::new(config(&base_url)).with_recorder(record_path.clone());

        let (_, usage) = client
            .complete("mystery-model", "hello", &[])
            .expect("unknown model still completes");

        assert_eq!(usage.usd, 0.0);
        let raw = std::fs::read_to_string(&record_path).expect("recorder line");
        let line: Value = serde_json::from_str(raw.trim()).expect("json line");
        assert_eq!(line["ok"], Value::Bool(true));
        assert!(
            line["params"]["warning"]
                .as_str()
                .is_some_and(|w| w.contains("unknown model pricing"))
        );
    }

    #[test]
    fn records_a_successful_call_as_json_line() {
        let (base_url, _hits) = spawn_server(200, OK_BODY);
        let dir = tempfile::tempdir().expect("tempdir");
        let record_path = dir.path().join("deep/dir/calls.jsonl");
        let mut client = ModelClient::new(config(&base_url)).with_recorder(record_path.clone());

        let (_, usage) = client
            .complete("gpt-4o-mini", "record me", &[])
            .expect("canned 200");

        let raw = std::fs::read_to_string(&record_path).expect("recorder line");
        let line: Value = serde_json::from_str(raw.trim()).expect("json line");
        assert_eq!(line["ok"], Value::Bool(true));
        assert_eq!(line["prompt_hash"], usage.prompt_hash);
        assert_eq!(line["input_tokens"], 12);
        assert_eq!(line["output_tokens"], 7);
        assert!(line["ts"].as_u64().unwrap_or(0) > 0);
    }

    #[test]
    fn base64_and_price_table_stay_sane() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(price_per_million("openai/gpt-4o-mini"), Some((0.15, 0.60)));
        assert_eq!(price_per_million("unknown"), None);
    }
}
