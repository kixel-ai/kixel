//! Authenticated, bounded CSR and snapshot transport.
use std::{net::IpAddr, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, Response, StatusCode, Url, header};
use tokio::time::Instant;

use super::{
    identity::{Csr, Identity},
    snapshot::{Plan, Snapshot},
};

// Two missed 25s heartbeats distinguish a stalled stream from an idle mesh.
const HEARTBEAT: Duration = Duration::from_secs(25);
const STALL: Duration = Duration::from_secs(2 * HEARTBEAT.as_secs());
// Use the same JSON envelope as moq-auth's HTTP service (2 MiB, including JWTs).
pub(super) const MAX_DOCUMENT: usize = 2 * 1024 * 1024;

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(segment: &str) -> Result<String> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            ensure!(
                i + 2 < bytes.len(),
                "incomplete percent-encoding in control node id"
            );
            let hi =
                hex_nibble(bytes[i + 1]).context("invalid percent-encoding in control node id")?;
            let lo =
                hex_nibble(bytes[i + 2]).context("invalid percent-encoding in control node id")?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).context("control node id is not valid UTF-8")
}

pub(super) fn is_event_stream_content_type(header: &str) -> bool {
    header
        .split(';')
        .next()
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("text/event-stream"))
}

pub(super) enum Wait {
    Renewal(kio::clock::Wall),
    EnrollmentRetry(Duration),
    Reconnect(Instant, Duration),
}

pub(super) struct Api {
    #[cfg(test)]
    pub timers: Option<super::test::Timers>,
    http: Client,
    base: Url,
    token: String,
    pub id: String,
    #[cfg(test)]
    pub observed: Option<tokio::sync::mpsc::UnboundedSender<super::test::Observed>>,
}

impl Api {
    pub fn new(url: &str, token: String) -> Result<Self> {
        let base = Url::parse(url)?;
        ensure!(
            base.scheme() == "https"
                || (base.scheme() == "http"
                    && base
                        .host_str()
                        .and_then(|s| s.trim_matches(['[', ']']).parse::<IpAddr>().ok())
                        .is_some_and(|ip| ip.is_loopback())),
            "--control needs HTTPS or loopback HTTP"
        );
        ensure!(
            base.username().is_empty()
                && base.password().is_none()
                && base.query().is_none()
                && base.fragment().is_none(),
            "--control cannot carry credentials, a query or a fragment"
        );
        let parts: Vec<_> = base
            .path_segments()
            .context("missing control URL path")?
            .collect();
        let [.., "v1", "projects", project, "sites", site, "nodes", node] = parts.as_slice() else {
            bail!("--control must end in /v1/projects/<project>/sites/<site>/nodes/<node>");
        };
        ensure!(
            [project, site, node].iter().all(|id| !id.is_empty()),
            "empty control URL identifier"
        );
        let id = percent_decode(node)?;
        ensure!(!id.is_empty(), "empty control URL identifier");
        ensure!(
            !token.is_empty() && header::HeaderValue::from_str(&token).is_ok(),
            "invalid control token"
        );
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(STALL)
            .read_timeout(STALL)
            .build()?;
        Ok(Self {
            #[cfg(test)]
            observed: None,
            #[cfg(test)]
            timers: None,
            http,
            base,
            token,
            id,
        })
    }

    pub async fn wait(&self, wait: Wait) {
        #[cfg(test)]
        if let Some(timers) = &self.timers {
            return timers.wait(wait).await;
        }
        match wait {
            Wait::Renewal(at) => super::lan::watch::sleep_until_wall(at).await,
            Wait::EnrollmentRetry(delay) => tokio::time::sleep(delay).await,
            Wait::Reconnect(start, delay) => tokio::time::sleep_until(start + delay).await,
        }
    }

    fn endpoint(&self, path: &str) -> Url {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .expect("validated control URL")
            .push(path);
        url
    }

    pub async fn enroll(&self, csr: &Csr) -> Result<Identity> {
        let mut response = checked(
            self.http
                .post(self.endpoint("csr"))
                .bearer_auth(&self.token)
                .timeout(STALL)
                .json(csr)
                .send()
                .await?,
        )?;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if bytes.len() + chunk.len() > MAX_DOCUMENT {
                return Err(anyhow::Error::new(OversizeResponse));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    async fn connect(&self) -> Result<Stream> {
        let response = checked(
            self.http
                .get(self.endpoint("stream"))
                .bearer_auth(&self.token)
                .header(header::ACCEPT, "text/event-stream")
                .send()
                .await?,
        )?;
        if !response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(is_event_stream_content_type)
        {
            return Err(anyhow::anyhow!("expected control event stream").context(InvalidSnapshot));
        }
        Ok(Stream {
            response,
            parser: SseParser::default(),
            pending: Vec::new(),
            offset: 0,
        })
    }
}

fn checked(response: Response) -> Result<Response> {
    let status = response.status();
    if !status.is_success() {
        // Preserve redirects too, without retaining a body, URL or headers.
        return Err(anyhow::Error::msg(status));
    }
    Ok(response)
}

#[derive(Clone, Copy)]
pub(super) enum Phase {
    Startup,
    Running,
}

impl Phase {
    fn retry_status(self, status: StatusCode) -> bool {
        match self {
            Self::Startup => {
                status.is_server_error()
                    || matches!(
                        status,
                        StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
                    )
            }
            Self::Running => !matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
        }
    }

    pub fn retry(
        self,
        error: anyhow::Error,
        delay: Duration,
        operation: &'static str,
    ) -> Result<()> {
        if let Some(&status) = error.downcast_ref::<StatusCode>() {
            if !self.retry_status(status) {
                return Err(error.context(format!("{operation} refused with HTTP {status}")));
            }
            tracing::error!(operation, %status, ?delay, "control request refused, retrying");
        } else {
            // Parser and transport errors may contain raw credentials.
            let cause = match error.downcast_ref::<reqwest::Error>() {
                Some(e) if e.is_timeout() => "request timed out",
                Some(e) if e.is_connect() => "connection failed",
                Some(_) => "HTTP transport failure",
                None if error.is::<OversizeResponse>() => "oversize CSR response",
                None if error.is::<std::io::Error>() => "control stream closed",
                None if error.is::<InvalidSnapshot>() => "invalid control snapshot",
                None if error.is::<serde_json::Error>() => "invalid CSR response",
                None => "certificate verification failed",
            };
            tracing::error!(operation, cause, ?delay, "control request failed, retrying");
        }
        Ok(())
    }
}

#[derive(Default)]
struct Event {
    snapshot: bool,
    has_data: bool,
    data: String,
}

impl Event {
    fn line(&mut self, line: &str) -> Result<Option<Snapshot>> {
        if line.is_empty() {
            let event = std::mem::take(self);
            return if event.snapshot {
                Ok(Some(
                    serde_json::from_str(&event.data).context("invalid control snapshot")?,
                ))
            } else {
                Ok(None)
            };
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => self.snapshot = value == "snapshot",
            "data" => {
                let sep = usize::from(self.has_data);
                ensure!(
                    self.data.len() + sep + value.len() <= MAX_DOCUMENT,
                    "oversize snapshot"
                );
                if self.has_data {
                    self.data.push('\n');
                }
                self.data.push_str(value);
                self.has_data = true;
            }
            _ => {}
        }
        Ok(None)
    }
}

/// Incremental SSE line/event parser that bounds each unfinished line and
/// accumulated `data:` payload to `MAX_DOCUMENT` without rejecting valid events
/// sharing one transport chunk across newline boundaries.
#[derive(Default)]
pub(super) struct SseParser {
    line: Vec<u8>,
    event: Event,
}

impl SseParser {
    /// Consume bytes from `chunk[*offset..]`, advancing `*offset`, until a
    /// complete snapshot event is decoded or `chunk` is exhausted.
    pub(super) fn next_in_chunk(
        &mut self,
        chunk: &[u8],
        offset: &mut usize,
    ) -> Result<Option<Snapshot>> {
        while *offset < chunk.len() {
            let rest = &chunk[*offset..];
            if let Some(pos) = rest.iter().position(|&b| b == b'\n') {
                let segment = &rest[..pos];
                *offset += pos + 1;
                let raw = if self.line.is_empty() {
                    segment
                } else {
                    ensure!(
                        self.line.len() + segment.len() <= MAX_DOCUMENT + 1,
                        "oversize SSE line"
                    );
                    self.line.extend_from_slice(segment);
                    &self.line
                };
                let trimmed = raw.strip_suffix(b"\r").unwrap_or(raw);
                ensure!(trimmed.len() <= MAX_DOCUMENT, "oversize SSE line");
                let text = std::str::from_utf8(trimmed)?;
                let snapshot = self.event.line(text);
                self.line.clear();
                if let Some(snapshot) = snapshot? {
                    return Ok(Some(snapshot));
                }
            } else {
                ensure!(
                    self.line.len() + rest.len() <= MAX_DOCUMENT + 1,
                    "oversize SSE line"
                );
                self.line.extend_from_slice(rest);
                *offset = chunk.len();
                ensure!(
                    self.line.len() <= MAX_DOCUMENT
                        || (self.line.len() == MAX_DOCUMENT + 1
                            && self.line.last() == Some(&b'\r')),
                    "oversize SSE line"
                );
            }
        }
        Ok(None)
    }
}

struct Stream {
    response: Response,
    parser: SseParser,
    pending: Vec<u8>,
    offset: usize,
}

impl Stream {
    async fn next(&mut self) -> Result<Snapshot> {
        loop {
            if let Some(snapshot) = self.parser.next_in_chunk(&self.pending, &mut self.offset)? {
                return Ok(snapshot);
            }
            let Some(chunk) = self.response.chunk().await? else {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
            };
            self.pending.clear();
            self.pending.extend_from_slice(&chunk);
            self.offset = 0;
        }
    }
}

#[derive(Debug)]
pub(super) struct OversizeResponse;

impl std::fmt::Display for OversizeResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("oversize CSR response")
    }
}

impl std::error::Error for OversizeResponse {}

// A bad snapshot permits cached startup. A rejected credential, invalid
// initial CSR response or local failure applying a plan does not.
#[derive(Debug)]
pub(super) struct InvalidSnapshot;

impl std::fmt::Display for InvalidSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid control snapshot")
    }
}

#[derive(Default)]
pub(super) struct Feed {
    stream: Option<Stream>,
    retry: Option<(Instant, Duration)>,
}

impl Feed {
    pub async fn read(&mut self, api: &Api) -> Result<(Snapshot, Plan)> {
        if let Some((start, delay)) = self.retry {
            api.wait(Wait::Reconnect(start, delay)).await;
        }
        let stream = match &mut self.stream {
            Some(stream) => stream,
            None => self.stream.insert(api.connect().await?),
        };
        let snapshot = stream.next().await.context(InvalidSnapshot)?;
        let now = kio::clock::Wall::now();
        #[cfg(test)]
        let now = api.timers.as_ref().map_or(now, |timers| timers.now());
        let plan = snapshot.plan_at(&api.id, now).context(InvalidSnapshot)?;
        // A successful GET alone says nothing about the policy it carries.
        self.retry = None;
        Ok((snapshot, plan))
    }

    pub fn recover(&mut self, error: anyhow::Error, phase: Phase) -> Result<()> {
        let delay = backoff(self.retry.map(|(_, last)| last));
        // A bad initial CSR response cannot authorize cached startup.
        if !error.is::<InvalidSnapshot>()
            && !error.is::<StatusCode>()
            && !error.downcast_ref::<reqwest::Error>().is_some_and(|e| {
                e.is_timeout() || e.is_connect() || e.is_body() || e.is_decode() || e.is_request()
            })
        {
            return Err(error);
        }
        phase.retry(error, delay, "control sync")?;
        self.stream = None;
        self.retry = Some((Instant::now(), delay));
        Ok(())
    }

    pub async fn next(&mut self, api: &Api, phase: Phase) -> Result<(Snapshot, Plan)> {
        loop {
            match self.read(api).await {
                Ok(update) => return Ok(update),
                Err(error) => self.recover(error, phase)?,
            }
        }
    }
}

// Use the same initial delay, growth and cap as the node's MoQ dials.
pub(super) fn backoff(previous: Option<Duration>) -> Duration {
    let policy = moq_net::reconnect::Backoff::default();
    previous.map_or(policy.initial, |last| {
        last.saturating_mul(policy.multiplier)
            .min(policy.max.unwrap_or(Duration::MAX))
    })
}
