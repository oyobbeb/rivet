//! Loopback reference server for one protected operation.
#![forbid(unsafe_code)]
mod policy;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};
use hex::FromHex;
use policy::{Gate, Snapshot};
use rivet_attestation::{Tpm2Quote, Verifier, binding};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{env, io::Write, net::Ipv4Addr, path::PathBuf, sync::Arc};
use tokio::{net::TcpListener, sync::Mutex};

type Shared = Arc<Mutex<Gate>>;
type Reply = Result<Json<Value>, StatusCode>;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    tenant: String,
    device: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Launch {
    tenant: String,
    device: String,
    nonce: String,
    signature: String,
    attestation: Option<Evidence>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    quote: String,
    signature: String,
}

async fn decide(
    gate: Shared,
    operation: impl FnOnce(&mut Snapshot) -> Reply + Send + 'static,
) -> Reply {
    let mut gate = gate.lock_owned().await;
    tokio::task::spawn_blocking(move || operation(gate.current().ok_or(UNAVAILABLE)?))
        .await
        .map_err(|_| UNAVAILABLE)?
}

async fn challenge(State(gate): State<Shared>, Json(request): Json<Challenge>) -> Reply {
    decide(gate, move |snapshot| {
        let approval = snapshot
            .devices
            .get(&(request.tenant, request.device))
            .filter(|a| a.allow_launch)
            .ok_or(DENIED)?;
        let nonce = snapshot
            .challenges
            .issue(&approval.enrollment)
            .map_err(|_| UNAVAILABLE)?;
        Ok(Json(json!({"nonce": hex::encode(nonce)})))
    })
    .await
}

async fn launch(State(gate): State<Shared>, Json(request): Json<Launch>) -> Reply {
    decide(gate, move |snapshot| {
        let approval = snapshot
            .devices
            .get(&(request.tenant, request.device))
            .ok_or(DENIED)?;
        let nonce = <[u8; 32]>::from_hex(&request.nonce).map_err(|_| DENIED)?;
        // A malformed signature must consume the attempt too.
        let signature = hex::decode(&request.signature).unwrap_or_default();
        snapshot
            .challenges
            .verify(&approval.enrollment, &nonce, &signature)
            .map_err(|_| DENIED)?;
        if !approval.allow_launch {
            return Err(DENIED);
        }
        match (&approval.attestation, request.attestation) {
            (None, None) => {}
            (Some(policy), Some(evidence)) => {
                let enrollment = &approval.enrollment;
                let expected = binding(enrollment.public_key(), &enrollment.message(&nonce))
                    .map_err(|_| DENIED)?;
                let quote = Tpm2Quote {
                    attest: &hex::decode(evidence.quote).map_err(|_| DENIED)?,
                    signature_der: &hex::decode(evidence.signature).map_err(|_| DENIED)?,
                };
                policy.verify(&expected, quote).map_err(|_| DENIED)?;
            }
            _ => return Err(DENIED),
        }
        Ok(Json(json!({"profile": approval.profile})))
    })
    .await
}

async fn local_only(request: Request, next: Next) -> Response {
    let mut response = if request.headers().contains_key(header::ORIGIN) {
        DENIED.into_response()
    } else {
        next.run(request).await
    };
    if !response.status().is_success() {
        response = response.status().into_response();
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn router(path: PathBuf) -> Router {
    Router::new()
        .route("/v1/challenge", post(challenge))
        .route("/v1/launch", post(launch))
        .layer(DefaultBodyLimit::max(4096))
        .layer(middleware::from_fn(local_only))
        .with_state(Arc::new(Mutex::new(Gate::new(path))))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let usage = "usage: rivet-server POLICY.json [PORT]";
    let mut args = env::args_os().skip(1);
    let path = PathBuf::from(args.next().ok_or(usage)?);
    let port: u16 = match args.next() {
        Some(port) => port.to_str().ok_or(usage)?.parse()?,
        None => 8787,
    };
    if args.next().is_some() {
        return Err(usage.into());
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    println!("http://{}", listener.local_addr()?);
    std::io::stdout().flush()?;
    axum::serve(listener, router(path)).await?;
    Ok(())
}

#[cfg(test)]
mod tests;
