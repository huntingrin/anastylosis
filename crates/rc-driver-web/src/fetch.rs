//! Bounded synchronous HTTP fetching.
//!
//! Every fetch takes its budget from a probe-wide [`Deadline`] and reads at
//! most `cap` bytes, so a hostile or slow server cannot stall or exhaust the
//! driver.

use std::io::Read;
use std::time::{Duration, Instant};

use ureq::ResponseExt;
use url::Url;

/// User agent the driver identifies itself with.
pub const USER_AGENT: &str = "rc/0.1";

/// Wall-clock budget for one probe. Every stage draws from the same pot.
pub struct Deadline {
    budget: Duration,
    start: Instant,
}

impl Deadline {
    pub fn new(budget: Duration) -> Self {
        Self {
            budget,
            start: Instant::now(),
        }
    }

    /// Remaining time, capped at `cap`. `None` once the probe is out of time.
    pub fn budget(&self, cap: Duration) -> Option<Duration> {
        let remaining = self.budget.saturating_sub(self.start.elapsed());
        if remaining.is_zero() {
            None
        } else {
            Some(remaining.min(cap))
        }
    }
}

/// One bounded response.
pub struct Fetched {
    pub status: u16,
    pub content_type: String,
    pub final_url: String,
    pub headers: ureq::http::HeaderMap,
    pub body: Vec<u8>,
    /// True when the body was larger than the cap and got cut.
    pub truncated: bool,
}

/// GET `url` with a hard timeout and a body cap.
///
/// Status codes are observations, not errors: a 404 returns `Ok`.
pub fn get(
    deadline: &Deadline,
    url: &str,
    cap: u64,
    stage: Duration,
    label: &str,
) -> Result<Fetched, String> {
    let timeout = deadline
        .budget(stage)
        .ok_or_else(|| "probe deadline exceeded".to_string())?;

    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(5)
        .user_agent(USER_AGENT)
        .timeout_global(Some(timeout))
        .build()
        .new_agent();

    let response = agent
        .get(url)
        .call()
        .map_err(|err| format!("{label} request failed: {err}"))?;

    let status = response.status().as_u16();
    let final_url = response.get_uri().to_string();
    let headers = response.headers().clone();
    let content_type = headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();

    let (body, truncated) = read_capped(response.into_body().into_reader(), cap)
        .map_err(|err| format!("{label} body read failed: {err}"))?;

    Ok(Fetched {
        status,
        content_type,
        final_url,
        headers,
        body,
        truncated,
    })
}

fn read_capped(mut reader: impl Read, cap: u64) -> std::io::Result<(Vec<u8>, bool)> {
    let mut out: Vec<u8> = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let read = reader.read(&mut buf)?;
        if read == 0 {
            return Ok((out, false));
        }
        let room = cap.saturating_sub(out.len() as u64) as usize;
        if read > room {
            out.extend_from_slice(&buf[..room]);
            return Ok((out, true));
        }
        out.extend_from_slice(&buf[..read]);
    }
}

/// Scheme, host and effective port must all match.
pub fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

pub fn header<'a>(headers: &'a ureq::http::HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_capped_truncates_and_reports() {
        let data = vec![b'x'; 100];
        let (body, truncated) = read_capped(data.as_slice(), 10).expect("read");
        assert_eq!(body.len(), 10);
        assert!(truncated);

        let (body, truncated) = read_capped(data.as_slice(), 100).expect("read");
        assert_eq!(body.len(), 100);
        assert!(!truncated);
    }

    #[test]
    fn same_origin_compares_effective_ports() {
        let a = Url::parse("http://127.0.0.1:8080/a").expect("url");
        let b = Url::parse("http://127.0.0.1:8080/b").expect("url");
        let c = Url::parse("http://127.0.0.1:8081/b").expect("url");
        assert!(same_origin(&a, &b));
        assert!(!same_origin(&a, &c));
    }
}
