//! A minimal kixel.ai stand-in: signs mesh certificates and serves one policy.
use std::{convert::Infallible, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::{Path, Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{
        Response, Sse,
        sse::{Event, KeepAlive},
    },
    routing::{get, post},
};
use futures_util::{Stream, StreamExt, stream};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, ExtendedKeyUsagePurpose,
    IsCa, Issuer, KeyPair,
};
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

struct Panel {
    bearer: String,
    auth_key: moq_auth::Jwk,
    mesh_ca: String,
    issuer: Issuer<'static, KeyPair>,
}

pub async fn serve(addr: SocketAddr, token: PathBuf, auth_key: PathBuf) -> Result<()> {
    moq_tokio::crypto::install_default();
    let token = tokio::fs::read_to_string(token).await?;
    let mut params = CertificateParams::new(Vec::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate()?;
    let panel = Arc::new(Panel {
        bearer: format!("Bearer {}", token.trim()),
        auth_key: moq_auth::Jwk::from_file(auth_key)?,
        mesh_ca: params.self_signed(&key)?.pem(),
        issuer: Issuer::new(params, key),
    });
    let node = "/v1/projects/{project}/sites/{site}/nodes/{node}";
    let app = Router::new()
        .route(&format!("{node}/csr"), post(enroll))
        .route(&format!("{node}/stream"), get(snapshots))
        .layer(middleware::from_fn_with_state(panel.clone(), authorize))
        .with_state(panel);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn authorize(
    State(panel): State<Arc<Panel>>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    match request.headers().get(header::AUTHORIZATION) {
        Some(value) if value.as_bytes() == panel.bearer.as_bytes() => Ok(next.run(request).await),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

async fn enroll(
    State(panel): State<Arc<Panel>>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    // The node reports only the cause it decided on, so explain refusals here.
    panel.sign(&body).map(Json).map_err(|error| {
        eprintln!("rejected CSR: {error:#}");
        StatusCode::BAD_REQUEST
    })
}

impl Panel {
    fn sign(&self, body: &Value) -> Result<Value> {
        let pem = body["csrPem"].as_str().context("missing csrPem")?;
        let mut csr = CertificateSigningRequestParams::from_pem(pem)?;
        let expires = OffsetDateTime::now_utc() + Duration::from_secs(60 * 60);
        csr.params.not_after = expires;
        csr.params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        let cert = csr.signed_by(&self.issuer)?.pem();
        let fingerprints = moq_tokio::tls::Certificates::from_pem(cert.as_bytes())?.fingerprints();
        Ok(json!({
            "certPem": cert,
            "meshCaPem": self.mesh_ca,
            "fingerprint": fingerprints[0],
            "expiresAt": expires.format(&Rfc3339)?,
        }))
    }
}

async fn snapshots(
    State(panel): State<Arc<Panel>>,
    Path((_, _, node)): Path<(String, String, String)>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let snapshot = json!({
        "id": node,
        "mesh_ca": panel.mesh_ca,
        "auth_keys": [panel.auth_key],
        "kixel": true,
        "upstreams": [],
        "peers": [],
        "revoked_certs": [],
    });
    let event = Event::default()
        .event("snapshot")
        .data(snapshot.to_string());
    // Stay open after the only policy. The node treats EOF as an outage.
    Sse::new(stream::iter([Ok(event)]).chain(stream::pending())).keep_alive(KeepAlive::default())
}
