//! Authenticated, bounded CSR and snapshot transport.
use std::{net::IpAddr, time::Duration};

use anyhow::{Context, Result, ensure};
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
const MAX_DOCUMENT: usize = 2 * 1024 * 1024;

pub(super) struct Api {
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
        ensure!(
            parts.len() >= 7,
            "--control must end in /v1/projects/<project>/sites/<site>/nodes/<node>"
        );
        let offset = parts.len() - 7;
        ensure!(
            kixel_control::valid_control_parts(
                parts.get(offset) == Some(&"v1"),
                parts.get(offset + 1) == Some(&"projects"),
                parts.get(offset + 2).is_some_and(|part| !part.is_empty()),
                parts.get(offset + 3) == Some(&"sites"),
                parts.get(offset + 4).is_some_and(|part| !part.is_empty()),
                parts.get(offset + 5) == Some(&"nodes"),
                parts.get(offset + 6).is_some_and(|part| !part.is_empty()),
            ),
            "--control must end in /v1/projects/<project>/sites/<site>/nodes/<node>"
        );
        let id = parts[offset + 6].to_string();
        ensure!(
            kixel_control::valid_token(token.as_bytes())
                && header::HeaderValue::from_str(&token).is_ok(),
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
            http,
            base,
            token,
            id,
        })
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
            ensure!(
                bytes.len() + chunk.len() <= MAX_DOCUMENT,
                "oversize CSR response"
            );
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
            .is_some_and(|s| s.split(';').next() == Some("text/event-stream"))
        {
            return Err(anyhow::anyhow!("expected control event stream").context(InvalidSnapshot));
        }
        Ok(Stream {
            response,
            buffer: Vec::new(),
            event: Event::default(),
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
        kixel_control::retry_status(matches!(self, Self::Startup), status.as_u16())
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
    state: usize,
    snapshot: bool,
    data: String,
}

impl Event {
    fn line(&mut self, line: &str) -> Result<Option<Snapshot>> {
        if line.is_empty() {
            let event = std::mem::take(self);
            return if kixel_control::event_snapshot(event.snapshot)
                && kixel_control::event_valid(event.state)
            {
                Ok(Some(
                    serde_json::from_str(&event.data).context("invalid control snapshot")?,
                ))
            } else {
                Ok(None)
            };
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        let kind = kixel_control::line_kind(line.as_bytes());
        match field {
            "event" => {
                self.snapshot = match kind {
                    1 => true,
                    4 => false,
                    _ => self.snapshot,
                };
                self.state = kixel_control::event_step(self.state, kind, 0);
                ensure!(kixel_control::event_valid(self.state), "oversize snapshot");
            }
            "data" => {
                self.state = kixel_control::event_step(self.state, kind, value.len());
                ensure!(kixel_control::event_valid(self.state), "oversize snapshot");
                self.data.push_str(value);
                self.data.push('\n');
            }
            _ => {}
        }
        Ok(None)
    }
}

struct Stream {
    response: Response,
    buffer: Vec<u8>,
    event: Event,
}

impl Stream {
    async fn next(&mut self) -> Result<Snapshot> {
        let mut scanned = 0;
        loop {
            let mut consumed = 0;
            while let Some(offset) = self.buffer[scanned..].iter().position(|&b| b == b'\n') {
                let end = scanned + offset;
                ensure!(end - consumed <= MAX_DOCUMENT, "oversize SSE line");
                let line = std::str::from_utf8(&self.buffer[consumed..end])?.trim_end_matches('\r');
                consumed = end + 1;
                scanned = consumed;
                if let Some(snapshot) = self.event.line(line)? {
                    self.buffer.drain(..consumed);
                    return Ok(snapshot);
                }
            }
            self.buffer.drain(..consumed);
            scanned = self.buffer.len();
            ensure!(kixel_control::line_fits(scanned), "oversize SSE line");
            let Some(chunk) = self.response.chunk().await? else {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
            };
            let mut line_len = scanned;
            for &byte in &chunk {
                if byte == b'\n' {
                    line_len = 0;
                } else {
                    line_len = line_len.checked_add(1).context("oversize SSE line")?;
                    ensure!(kixel_control::line_fits(line_len), "oversize SSE line");
                }
            }
            self.buffer.extend_from_slice(&chunk);
        }
    }
}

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
        if let Some((deadline, _)) = self.retry {
            tokio::time::sleep_until(deadline).await;
        }
        let stream = match &mut self.stream {
            Some(stream) => stream,
            None => self.stream.insert(api.connect().await?),
        };
        let snapshot = stream.next().await.context(InvalidSnapshot)?;
        let plan = snapshot.plan(&api.id).context(InvalidSnapshot)?;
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
        self.retry = Some((Instant::now() + delay, delay));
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
    let millis = match previous {
        None => kixel_control::backoff_millis(0),
        Some(last) if last.is_zero() => 0,
        Some(last) => {
            let millis = u64::try_from(last.as_millis()).unwrap_or(u64::MAX);
            kixel_control::backoff_millis(millis)
        }
    };
    Duration::from_millis(millis)
}
