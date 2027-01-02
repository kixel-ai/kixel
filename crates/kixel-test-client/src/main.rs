mod control;

use std::{
    env,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use moq_auth::{Algorithm, Claims, Prefix, SigningKey};
use moq_net::{frame::Frame, track::Info};

/// A client that trusts only the CA at `ca`, so connecting proves the node's identity.
fn client(token: &str, ca: &Path) -> Result<moq_tokio::Client> {
    let mut config = moq_tokio::connect::Config::default();
    config.tls.root = vec![ca.to_owned()];
    config.tls.system_roots = Some(false);
    // The client's own deadline names what failed at each address.
    config.timeout = Some("10s".parse().map_err(anyhow::Error::msg)?);
    Ok(config
        .init(Default::default())?
        .with_credentials(vec![token.parse()?])
        .with_reconnect(false))
}

async fn prepare(key_path: PathBuf, token_path: PathBuf) -> Result<()> {
    let signing = SigningKey::generate(Algorithm::EdDSA, None)?;
    signing.public()?.to_file(key_path)?;
    let token = signing.sign(
        &Claims::default()
            .with_root("demo")
            .with_publish(["cam".parse::<Prefix>()?])
            .with_subscribe(["cam".parse::<Prefix>()?]),
    )?;
    tokio::fs::write(token_path, token).await?;
    Ok(())
}

async fn publish_and_subscribe(token_path: PathBuf, ca: PathBuf) -> Result<()> {
    moq_tokio::crypto::install_default();
    let token = tokio::fs::read_to_string(token_path).await?;
    // QUIC alone carries this scheme, where `https` would fall back to WebSocket.
    let url: url::Url = "moql://localhost:4443/demo".parse()?;

    let publisher = moq_tokio::origin::spawn();
    let route = publisher.route("cam", Default::default())?;
    let track = route
        .broadcast()
        .create_track(
            "video",
            Info::default()
                .with_timescale(moq_net::Timescale::MILLI)
                .with_max_age(None),
        )
        .context("create video track")?;
    let publisher_session = client(&token, &ca)?
        .with_publisher(publisher.consume())
        .connect(url.clone())
        .await
        .context("connect publisher")?;
    let group = track.append_group(Frame::new(
        moq_net::Timestamp::from_millis(1)?,
        b"nixos-service-check",
    ))?;
    let end = group.start + 1;
    group.finish_at(end)?;

    let subscriber = moq_tokio::origin::spawn();
    let subscriber_session = client(&token, &ca)?
        .with_subscriber(subscriber.clone())
        .connect(url)
        .await
        .context("connect subscriber")?;
    let broadcast = tokio::time::timeout(
        Duration::from_secs(10),
        subscriber.consume().request("cam", None),
    )
    .await
    .context("subscriber broadcast request timed out")??;
    let mut track = tokio::time::timeout(
        Duration::from_secs(10),
        broadcast.track("video")?.subscribe(None),
    )
    .await
    .context("subscriber track subscribe timed out")??;
    let mut group = tokio::time::timeout(Duration::from_secs(10), track.recv_group())
        .await
        .context("subscriber receive timed out")??
        .context("publisher did not send a group")?;
    let frame = tokio::time::timeout(Duration::from_secs(10), group.read_frame())
        .await
        .context("subscriber frame read timed out")??
        .context("publisher sent no frame")?;
    if frame.payload.as_ref() != b"nixos-service-check" {
        bail!("subscriber received an unexpected frame");
    }
    drop(subscriber_session);
    drop(publisher_session);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    match args.next().as_deref().and_then(|arg| arg.to_str()) {
        Some("prepare") => {
            prepare(
                args.next()
                    .context("prepare needs a public JWK path")?
                    .into(),
                args.next().context("prepare needs a token path")?.into(),
            )
            .await
        }
        Some("run") => {
            publish_and_subscribe(
                args.next().context("run needs a token path")?.into(),
                args.next().context("run needs a CA path")?.into(),
            )
            .await
        }
        Some("control") => {
            let mut next = || {
                args.next()
                    .context("control needs a listen address, a bearer token path and a JWK path")
            };
            let addr = next()?
                .to_str()
                .context("listen address is not UTF-8")?
                .parse()?;
            control::serve(addr, next()?.into(), next()?.into()).await
        }
        _ => bail!(
            "usage: kixel-test-client prepare PUBLIC.JWK TOKEN.JWT | run TOKEN.JWT CA.PEM | control ADDR TOKEN PUBLIC.JWK"
        ),
    }
}
