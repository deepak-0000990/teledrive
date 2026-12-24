use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{any, get},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tele2drive_core::{DirEntryInfo, EntryKind, Error, Result, VirtualPath};
use tele2drive_fs::VirtualFs;
use tracing::info;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct ApiState {
    pub fs: Arc<dyn VirtualFs>,
    token: Arc<Zeroizing<String>>,
}

impl ApiState {
    pub fn new(fs: Arc<dyn VirtualFs>, token: Zeroizing<String>) -> Self {
        Self {
            fs,
            token: Arc::new(token),
        }
    }

    fn verify_auth(&self, headers: &HeaderMap) -> bool {
        let Some(val) = headers.get(header::AUTHORIZATION) else {
            return false;
        };
        let Ok(s) = val.to_str() else {
            return false;
        };
        if let Some(bearer) = s.strip_prefix("Bearer ") {
            return constant_time_eq(bearer.trim(), self.token.as_str());
        }
        if let Some(basic_b64) = s.strip_prefix("Basic ")
            && let Ok(decoded) = B64.decode(basic_b64.trim())
            && let Ok(pair) = String::from_utf8(decoded)
            && let Some((_user, pass)) = pair.split_once(':')
        {
            return constant_time_eq(pass, self.token.as_str());
        }
        false
    }
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

pub fn build_router(state: ApiState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/api/v1/list", get(api_list))
        .route("/api/v1/stat", get(api_stat))
        .route("/dav", any(webdav_root))
        .route("/dav/{*path}", any(webdav_path))
        .with_state(state)
}

/// Bind strictly to a loopback address (`127.0.0.1` or `::1`) and serve the authenticated
/// HTTP + minimal WebDAV bridge.
pub async fn serve_localhost(
    host: &str,
    port: u16,
    fs: Arc<dyn VirtualFs>,
    token: Zeroizing<String>,
) -> Result<()> {
    let ip: std::net::IpAddr = if host == "localhost" {
        "127.0.0.1".parse().unwrap()
    } else {
        host.parse()
            .map_err(|e| Error::Config(format!("invalid bind_host '{host}': {e}")))?
    };
    if !ip.is_loopback() {
        return Err(Error::Security(
            "refusing to bind local bridge to non-loopback address".into(),
        ));
    }
    let addr = SocketAddr::new(ip, port);
    let state = ApiState::new(fs, token);
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(Error::Io)?;
    info!(%addr, "localhost HTTP/WebDAV bridge listening (authentication required)");
    axum::serve(listener, app)
        .await
        .map_err(|e| Error::Internal(format!("HTTP bridge error: {e}")))?;
    Ok(())
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok", "service": "tele2drive-api" }))
}

#[derive(Deserialize)]
struct PathQuery {
    path: Option<String>,
}

#[derive(Serialize)]
struct ListResponse {
    path: String,
    entries: Vec<DirEntryInfo>,
}

async fn api_list(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> Response {
    if !state.verify_auth(&headers) {
        return unauthorized();
    }
    let raw = q.path.unwrap_or_else(|| "/".to_string());
    let vpath = match VirtualPath::parse(&raw) {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    match state.fs.readdir(&vpath).await {
        Ok(entries) => Json(ListResponse {
            path: vpath.to_string(),
            entries,
        })
        .into_response(),
        Err(e) => map_fs_error(e),
    }
}

async fn api_stat(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> Response {
    if !state.verify_auth(&headers) {
        return unauthorized();
    }
    let raw = q.path.unwrap_or_else(|| "/".to_string());
    let vpath = match VirtualPath::parse(&raw) {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    match state.fs.getattr(&vpath).await {
        Ok(info) => Json(serde_json::json!({
            "inode": info.inode,
            "path": info.path.as_str(),
            "kind": info.kind,
            "size": info.size,
            "is_encrypted": info.is_encrypted,
            "modified_at": info.modified_at,
        }))
        .into_response(),
        Err(e) => map_fs_error(e),
    }
}

async fn webdav_root(
    state: State<ApiState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    handle_webdav(state.0, headers, method, "/".to_string(), body).await
}

async fn webdav_path(
    state: State<ApiState>,
    headers: HeaderMap,
    method: Method,
    Path(rel): Path<String>,
    body: Bytes,
) -> Response {
    let raw = format!("/{rel}");
    handle_webdav(state.0, headers, method, raw, body).await
}

async fn handle_webdav(
    state: ApiState,
    headers: HeaderMap,
    method: Method,
    raw_path: String,
    body: Bytes,
) -> Response {
    if method == Method::OPTIONS {
        return Response::builder()
            .status(StatusCode::OK)
            .header("DAV", "1")
            .header(
                header::ALLOW,
                "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, PROPFIND",
            )
            .body(axum::body::Body::empty())
            .unwrap();
    }
    if !state.verify_auth(&headers) {
        return unauthorized();
    }
    let vpath = match VirtualPath::parse(&raw_path) {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };

    match method.as_str() {
        "GET" | "HEAD" => match state.fs.getattr(&vpath).await {
            Ok(attr) if attr.kind == EntryKind::File => match state.fs.open_read(&vpath).await {
                Ok(fh) => {
                    let data = state.fs.read(fh, 0, attr.size as usize).await;
                    let _ = state.fs.release(fh).await;
                    match data {
                        Ok(bytes) => {
                            let len = bytes.len();
                            let body = if method == Method::HEAD {
                                axum::body::Body::empty()
                            } else {
                                axum::body::Body::from(bytes)
                            };
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_LENGTH, len.to_string())
                                .body(body)
                                .unwrap()
                        }
                        Err(e) => map_fs_error(e),
                    }
                }
                Err(e) => map_fs_error(e),
            },
            Ok(_) => (StatusCode::METHOD_NOT_ALLOWED, "cannot GET directory").into_response(),
            Err(e) => map_fs_error(e),
        },
        "PUT" => match state.fs.open_write(&vpath, true).await {
            Ok(fh) => {
                let w = state.fs.write(fh, 0, &body).await;
                let f = if w.is_ok() {
                    state.fs.flush(fh).await
                } else {
                    Ok(())
                };
                let _ = state.fs.release(fh).await;
                match (w, f) {
                    (Ok(_), Ok(())) => StatusCode::CREATED.into_response(),
                    (Err(e), _) | (_, Err(e)) => map_fs_error(e),
                }
            }
            Err(e) => map_fs_error(e),
        },
        "DELETE" => match state.fs.getattr(&vpath).await {
            Ok(attr) if attr.kind == EntryKind::Directory => match state.fs.rmdir(&vpath).await {
                Ok(()) => StatusCode::NO_CONTENT.into_response(),
                Err(e) => map_fs_error(e),
            },
            Ok(_) => match state.fs.unlink(&vpath, false).await {
                Ok(()) => StatusCode::NO_CONTENT.into_response(),
                Err(e) => map_fs_error(e),
            },
            Err(e) => map_fs_error(e),
        },
        "MKCOL" => match state.fs.mkdir(&vpath).await {
            Ok(_) => StatusCode::CREATED.into_response(),
            Err(e) => map_fs_error(e),
        },
        "PROPFIND" => match state.fs.getattr(&vpath).await {
            Ok(attr) => {
                let mut xml = String::from(
                    r#"<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">"#,
                );
                append_propfind_item(&mut xml, &vpath, attr.kind, attr.size);
                if attr.kind == EntryKind::Directory
                    && let Ok(children) = state.fs.readdir(&vpath).await
                {
                    for c in children {
                        if let Ok(cp) = VirtualPath::parse(&c.virtual_path) {
                            append_propfind_item(&mut xml, &cp, c.kind, c.size);
                        }
                    }
                }
                xml.push_str("</D:multistatus>");
                Response::builder()
                    .status(StatusCode::MULTI_STATUS)
                    .header(header::CONTENT_TYPE, "application/xml; charset=utf-8")
                    .body(axum::body::Body::from(xml))
                    .unwrap()
            }
            Err(e) => map_fs_error(e),
        },
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

fn append_propfind_item(xml: &mut String, path: &VirtualPath, kind: EntryKind, size: u64) {
    let href = format!("/dav{}", if path.is_root() { "" } else { path.as_str() });
    let rtype = if kind == EntryKind::Directory {
        "<D:collection/>"
    } else {
        ""
    };
    xml.push_str(&format!(
        "<D:response><D:href>{}</D:href><D:propstat><D:prop><D:resourcetype>{}</D:resourcetype><D:getcontentlength>{}</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
        xml_escape(&href),
        rtype,
        size
    ));
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn unauthorized() -> Response {
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(header::WWW_AUTHENTICATE, r#"Bearer realm="Tele2Drive-RS""#)
        .body(axum::body::Body::from("authentication required"))
        .unwrap()
}

fn map_fs_error(e: Error) -> Response {
    let status = match e {
        Error::NotFound(_) => StatusCode::NOT_FOUND,
        Error::AlreadyExists(_) => StatusCode::CONFLICT,
        Error::PermissionDenied(_) => StatusCode::FORBIDDEN,
        Error::InvalidPath { .. } => StatusCode::BAD_REQUEST,
        Error::DirectoryNotEmpty(_) => StatusCode::CONFLICT,
        Error::CryptoLocked => StatusCode::LOCKED,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, e.to_string()).into_response()
}
