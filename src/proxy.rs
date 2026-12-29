//! Remote image retrieval on explicit user request. The Mail service fetches the image so the reader's
//! browser never contacts the sender's servers.
//!
//! - Consent: only a POST from the reader's "Show images" action reaches this handler; nothing prefetches.
//! - SSRF and DNS rebinding: every hop resolves once, requires all answers to be public, connects only to
//!   those pinned addresses and rechecks the peer. Ports are limited to 80 and 443; credentials in URLs,
//!   non-HTTP schemes and HTTPS-to-HTTP downgrades are refused. HTTPS verifies the certificate name.
//! - Limits: four redirects, 5 MB, raster image types only (no SVG), 20 s per image, eight concurrent
//!   fetches per service, no compression negotiated.
//! - Disclosure: the sender's server sees the Mail service's address, the time and the URL (which may
//!   identify the recipient). No cookies, referrer, language or client details are sent.

use std::{sync::{Arc, LazyLock}, time::Duration};
use axum::{Json, extract::{State, rejection::JsonRejection}, http::{HeaderMap, StatusCode}};
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, Empty};
use hyper::{Request, Uri, body::Bytes};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::json;
use tokio::{sync::Semaphore, time::timeout};
use uuid::Uuid;
use crate::{App, Fault, Reply, INVALID, MISSING, actor, content::{Shares, Space, UNCOUNTED, answer, answering}, messages, mime, net, ok};

const IMAGE_LIMIT: usize = 5 * 1024 * 1024;
const IMAGE_TIMEOUT: Duration = Duration::from_secs(20);
static FETCHES: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(8));
/// One member has at most three of them, so that images that wait for room don't keep the others from theirs.
static OWN_FETCHES: Shares = Shares::new(3);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target { message: Uuid, index: usize }

fn blocked() -> Fault { Fault(StatusCode::BAD_GATEWAY, "IMAGE_UNAVAILABLE", "This image could not be loaded safely.") }

pub async fn image(State(app): State<Arc<App>>, headers: HeaderMap, target: Result<Json<Target>, JsonRejection>) -> Reply {
    let who = actor(&app, &headers).await?;
    let Json(target) = target.map_err(|_| INVALID)?;
    let (_, raw) = messages::raw(&app, &who, target.message).await?;
    let (view, urls) = crate::html::apart(who.id, move || mime::view(&raw)).await?.ok_or(MISSING)?;
    let remote_index = view.images.iter().take(target.index + 1).filter(|i| i.source == "remote").count();
    let image = view.images.get(target.index).ok_or(MISSING)?;
    if image.source != "remote" || remote_index == 0 { return Err(INVALID) }
    let url = urls.get(remote_index - 1).ok_or(MISSING)?;
    let (content_type, data, room) = timeout(IMAGE_TIMEOUT, async {
        let _share = OWN_FETCHES.take(who.id).await;
        let _permit = FETCHES.acquire().await.map_err(|_| blocked())?;
        let (content_type, bytes, room) = fetch(who.id, url).await?;
        Ok::<_, Fault>((content_type, STANDARD.encode(bytes), room))
    }).await.map_err(|_| blocked())??;
    answer(room, ok(json!({"contentType": content_type, "data": data})))
}

/// The image, with room for it and for the answer if it is a larger one.
async fn fetch(member: Uuid, start: &str) -> Result<(String, Vec<u8>, Option<Space>), Fault> {
    let mut current: Uri = start.parse().map_err(|_| blocked())?;
    for _ in 0..4 {
        let secure = match current.scheme_str() { Some("https") => true, Some("http") => false, _ => return Err(blocked()) };
        let host = current.host().ok_or_else(blocked)?.to_owned();
        if current.authority().is_some_and(|a| a.as_str().contains('@')) { return Err(blocked()) }
        let port = current.port_u16().unwrap_or(if secure { 443 } else { 80 });
        if port != 443 && port != 80 { return Err(blocked()) }
        let endpoint = net::Endpoint { host: host.clone(), port, security: net::Security::Tls };
        if !net::valid_host(&host) { return Err(blocked()) }
        let tcp = net::connect(&endpoint, false).await.map_err(|_| blocked())?;
        let path = current.path_and_query().map(|p| p.as_str().to_owned()).unwrap_or_else(|| "/".into());
        let request = Request::get(path).header("host", &host).header("accept", "image/*").header("user-agent", "FuzzyPeanut-Mail-ImageProxy")
            .body(Empty::<Bytes>::new()).map_err(|_| blocked())?;
        let response = if secure {
            let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
            let config = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
            let stream = net::tls(tcp, &host, Arc::new(config)).await.map_err(|_| blocked())?;
            send(stream, request).await?
        } else {
            send(tcp, request).await?
        };
        if response.status().is_redirection() {
            let location = response.headers().get("location").and_then(|v| v.to_str().ok()).ok_or_else(blocked)?;
            current = redirect(&current, location)?;
            continue;
        }
        if !response.status().is_success() { return Err(blocked()) }
        let content_type = response.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").split(';').next()
            .unwrap_or("").trim().to_ascii_lowercase();
        if !matches!(content_type.as_str(), "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "image/avif" | "image/bmp") {
            return Err(blocked());
        }
        let named = response.headers().get("content-length").and_then(|v| v.to_str().ok()?.parse().ok()).unwrap_or(IMAGE_LIMIT);
        if named > IMAGE_LIMIT { return Err(blocked()) }
        let (mut body, mut bytes, mut room) = (response.into_body(), Vec::new(), None);
        while let Some(frame) = body.frame().await {
            let Ok(part) = frame.map_err(|_| blocked())?.into_data() else { continue };
            if bytes.len() + part.len() > IMAGE_LIMIT { return Err(blocked()) }
            if room.is_none() && bytes.len() + part.len() > UNCOUNTED {
                room = answering(member, named as i64, 0, 0).await?;
                bytes.reserve_exact(named.saturating_sub(bytes.len()));
            }
            bytes.extend_from_slice(&part);
        }
        return Ok((content_type, bytes, room));
    }
    Err(blocked())
}

/// Resolve a redirect target: absolute HTTP(S) URLs or absolute paths on the same origin.
/// HTTPS never downgrades to HTTP.
fn redirect(current: &Uri, location: &str) -> Result<Uri, Fault> {
    let next: Uri = if location.starts_with('/') && !location.starts_with("//") {
        format!("{}://{}{location}", current.scheme_str().ok_or_else(blocked)?, current.authority().ok_or_else(blocked)?)
            .parse().map_err(|_| blocked())?
    } else {
        location.parse().map_err(|_| blocked())?
    };
    match (current.scheme_str(), next.scheme_str()) {
        (Some("https"), Some("https")) | (Some("http"), Some("http" | "https")) => Ok(next),
        _ => Err(blocked()),
    }
}

async fn send<S>(stream: S, request: Request<Empty<Bytes>>) -> Result<hyper::Response<hyper::body::Incoming>, Fault>
where S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static {
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.map_err(|_| blocked())?;
    tokio::spawn(async move { let _ = timeout(IMAGE_TIMEOUT, connection).await; });
    sender.send_request(request).await.map_err(|_| blocked())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirects_stay_http_and_never_downgrade() {
        let https: Uri = "https://images.example/a/b.png".parse().unwrap();
        let http: Uri = "http://images.example/a.png".parse().unwrap();
        assert_eq!(redirect(&https, "/c.png").unwrap().to_string(), "https://images.example/c.png");
        assert_eq!(redirect(&https, "https://cdn.example/x").unwrap().host(), Some("cdn.example"));
        assert_eq!(redirect(&http, "https://cdn.example/x").unwrap().scheme_str(), Some("https"));
        for refused in ["http://cdn.example/x", "//cdn.example/x", "file:///etc/passwd", "ftp://cdn.example/x", "c.png", "javascript:alert(1)"] {
            assert!(redirect(&https, refused).is_err(), "{refused}");
        }
    }
}
