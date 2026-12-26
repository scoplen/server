// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded production console assets, independent of API and readiness availability.

use std::{collections::BTreeMap, path::Path, sync::Arc};

use axum::{
    Extension, Router,
    body::{Body, Bytes},
    extract::{Path as RoutePath, State},
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    response::Response,
    routing::get,
};
use scoplen_api::hosted_team_binding::HOSTED_TEAM_BINDING_CONSOLE_PATH;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::{fs::File, io::AsyncReadExt};

use crate::{Config, ConfigError};

const MAX_MANIFEST_BYTES: usize = 65_536;
const MAX_ASSET_BYTES: usize = 2 * 1024 * 1024;
const MAX_WASM_BYTES: usize = 8 * 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const BINDING_MARKER: &str = r#"<meta name="scoplen-hosted-binding" content="1">"#;
const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; require-trusted-types-for 'script'; trusted-types scoplen-browser-worker";
const UNAVAILABLE: &str = "The Scoplen Console is unavailable. Ask the operator to install the complete Console bundle, set console.assets_dir (SPL_CONSOLE_ASSETS_DIR) to the directory containing manifest.json and restart the API role. Public APIs remain available.\n";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u8,
    assets: Vec<ManifestAsset>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestAsset {
    path: String,
    bytes: usize,
    sha256: String,
}

#[derive(Clone)]
struct Asset {
    content: Bytes,
    content_type: &'static str,
}

#[derive(Clone)]
struct Assets(Option<Arc<BTreeMap<String, Asset>>>);

type BindingPolicies = Arc<BTreeMap<String, HeaderValue>>;

fn binding_policies(config: &Config) -> Result<BindingPolicies, ConfigError> {
    let mut policies = BTreeMap::new();
    let origin = config.public_origin()?;
    if config.organizations.enabled
        && let Some(profile) = config.hosted_team_profile(&origin)?
    {
        for service in profile.services {
            let host = service.hosting_origin;
            if service.credential_digest.is_none() || host == origin {
                continue;
            }
            // Use only validated canonical HTTPS origins, never request bytes, in CSP.
            let csp = CSP.replace("frame-ancestors 'none'", &format!("frame-ancestors {host}"));
            policies.insert(format!("{host}/"), csp.parse().expect("validated HTTPS origin"));
        }
    }
    Ok(Arc::new(policies))
}

pub(crate) async fn router(config: &Config, api_enabled: bool) -> Result<Router, ConfigError> {
    if !api_enabled {
        return Ok(Router::new());
    }
    let routes = if config.console.enabled {
        Router::new()
            .route("/", get(entry))
            .route("/operator", get(entry))
            .route("/setup", get(entry))
            .route("/join-team", get(entry))
            .route(HOSTED_TEAM_BINDING_CONSOLE_PATH, get(entry))
    } else {
        let policies = binding_policies(config)?;
        if policies.is_empty() {
            return Ok(Router::new());
        }
        Router::new()
            .route(HOSTED_TEAM_BINDING_CONSOLE_PATH, get(embedded_team))
            .route("/manage-team", get(embedded_team))
            .layer(Extension(policies))
    };
    let assets = match load(&config.console.assets_dir).await {
        Ok(assets) if !config.console.enabled && !has_binding_panel(&assets) => {
            tracing::warn!("hosted binding requires a Console bundle with an embedded Owner panel");
            Assets(None)
        }
        Ok(assets) => Assets(Some(Arc::new(assets))),
        Err(reason) => {
            tracing::warn!(
                reason,
                "console assets unavailable; build and configure console.assets_dir"
            );
            Assets(None)
        }
    };
    Ok(routes.route("/assets/{name}", get(asset)).with_state(assets))
}

fn has_binding_panel(assets: &BTreeMap<String, Asset>) -> bool {
    // A legacy bundle can render the full Console on an unrecognized entry path.
    assets
        .get("index.html")
        .and_then(|entry| std::str::from_utf8(&entry.content).ok())
        .is_some_and(|html| html.contains(BINDING_MARKER))
}

async fn embedded_team(
    State(assets): State<Assets>,
    Extension(policies): Extension<BindingPolicies>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let one = |name: &'static str| {
        let mut values = headers.get_all(name).iter();
        let first = values.next()?.to_str().ok()?;
        values.next().is_none().then_some(first)
    };
    if uri.query().is_none()
        && one("sec-fetch-dest") == Some("iframe")
        && one("sec-fetch-mode") == Some("navigate")
        && let Some(policy) = one("referer").and_then(|origin| policies.get(origin))
    {
        let mut response = respond(&assets, "index.html");
        response.headers_mut().insert(header::CONTENT_SECURITY_POLICY, policy.clone());
        return response;
    }
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::NOT_FOUND;
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn entry(State(assets): State<Assets>) -> Response {
    respond(&assets, "index.html")
}

async fn asset(State(assets): State<Assets>, RoutePath(name): RoutePath<String>) -> Response {
    respond(&assets, &format!("assets/{name}"))
}

fn respond(assets: &Assets, path: &str) -> Response {
    let (status, content_type, content) = match &assets.0 {
        Some(files) => match files.get(path) {
            Some(asset) => (StatusCode::OK, asset.content_type, asset.content.clone()),
            None => (
                StatusCode::NOT_FOUND,
                "text/plain; charset=utf-8",
                Bytes::from_static(b"Not found\n"),
            ),
        },
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            "text/plain; charset=utf-8",
            Bytes::from_static(UNAVAILABLE.as_bytes()),
        ),
    };
    let mut response = Response::new(Body::from(content));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, content_type.parse().expect("static content type"));
    headers.insert(header::CACHE_CONTROL, "no-store".parse().expect("static cache policy"));
    headers.insert(header::CONTENT_SECURITY_POLICY, CSP.parse().expect("static CSP"));
    headers.insert(header::REFERRER_POLICY, "no-referrer".parse().expect("static referrer policy"));
    headers
        .insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().expect("static content policy"));
    response
}

fn content_type(path: &str) -> Option<&'static str> {
    if path == "index.html" {
        return Some("text/html; charset=utf-8");
    }
    let name = path.strip_prefix("assets/")?;
    if name.is_empty()
        || name.len() > 160
        || name.starts_with('.')
        || !name.bytes().all(|part| part.is_ascii_alphanumeric() || b"_.-".contains(&part))
    {
        return None;
    }
    match name.rsplit('.').next()? {
        "js" => Some("text/javascript; charset=utf-8"),
        "css" => Some("text/css; charset=utf-8"),
        "woff2" => Some("font/woff2"),
        "wasm" => Some("application/wasm"),
        _ => None,
    }
}

async fn read_bounded(root: &Path, path: &str, maximum: usize) -> Result<Vec<u8>, &'static str> {
    let path = tokio::fs::canonicalize(root.join(path)).await.map_err(|_| "asset missing")?;
    if !path.starts_with(root) {
        return Err("asset outside configured directory");
    }
    if !tokio::fs::metadata(&path).await.map_err(|_| "asset unreadable")?.is_file() {
        return Err("asset is not a file");
    }
    let file = File::open(path).await.map_err(|_| "asset unreadable")?;
    if !file.metadata().await.map_err(|_| "asset unreadable")?.is_file() {
        return Err("asset is not a file");
    }
    let mut content = Vec::new();
    file.take(u64::try_from(maximum).map_err(|_| "invalid asset limit")? + 1)
        .read_to_end(&mut content)
        .await
        .map_err(|_| "asset unreadable")?;
    if content.len() > maximum {
        return Err("asset exceeds size limit");
    }
    Ok(content)
}

async fn load(directory: &Path) -> Result<BTreeMap<String, Asset>, &'static str> {
    let root = tokio::fs::canonicalize(directory).await.map_err(|_| "asset directory missing")?;
    let manifest: Manifest =
        serde_json::from_slice(&read_bounded(&root, "manifest.json", MAX_MANIFEST_BYTES).await?)
            .map_err(|_| "invalid asset manifest")?;
    if manifest.version != 1 || manifest.assets.is_empty() || manifest.assets.len() > 256 {
        return Err("unsupported asset manifest");
    }
    let mut files = BTreeMap::new();
    let mut total = 0;
    let mut wasm_modules = 0;
    for asset in manifest.assets {
        let content_type = content_type(&asset.path).ok_or("invalid asset path")?;
        let maximum = if content_type == "application/wasm" {
            wasm_modules += 1;
            if wasm_modules > 1 {
                return Err("console contains multiple WebAssembly modules");
            }
            MAX_WASM_BYTES
        } else {
            MAX_ASSET_BYTES
        };
        if asset.bytes == 0
            || asset.bytes > maximum
            || files.contains_key(&asset.path)
            || asset.sha256.len() != 64
            || !asset
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err("invalid asset metadata");
        }
        total += asset.bytes;
        if total > MAX_TOTAL_BYTES {
            return Err("console exceeds size limit");
        }
        let content = read_bounded(&root, &asset.path, asset.bytes).await?;
        if content.len() != asset.bytes || format!("{:x}", Sha256::digest(&content)) != asset.sha256
        {
            return Err("asset integrity mismatch");
        }
        files.insert(asset.path, Asset { content: content.into(), content_type });
    }
    if !files.contains_key("index.html") {
        return Err("console entry missing");
    }
    Ok(files)
}

#[cfg(test)]
mod tests;
