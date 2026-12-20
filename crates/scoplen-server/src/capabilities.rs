// SPDX-License-Identifier: AGPL-3.0-only
//! Deployment capability discovery for enrolled devices.

use std::sync::Arc;

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::State,
    http::{Request, StatusCode, header},
    response::Response,
    routing::get,
};
use scoplen_api::{
    ErrorCode, ProblemDetails,
    auth::DeviceAccessOperation,
    capabilities::{CapabilitiesResponse, OrganizationCapabilities},
};
use scoplen_store::kms::LocalKeyFile;
use uuid::Uuid;

use crate::{
    OrganizationSettings,
    device_auth::{AuthBackend, matching_origin, response},
    personal_sync::PersonalSyncAuthenticator,
};

#[derive(Clone)]
struct CapabilityState {
    auth: PersonalSyncAuthenticator,
    trusted_origin: String,
    organizations: OrganizationSettings,
}

pub(crate) fn router(
    trusted_origin: String,
    backend: AuthBackend,
    kms: Arc<LocalKeyFile>,
    organizations: OrganizationSettings,
) -> Router {
    let auth = PersonalSyncAuthenticator::new(backend, kms, trusted_origin.clone());
    Router::new().route("/api/v1/capabilities", get(read)).with_state(CapabilityState {
        auth,
        trusted_origin,
        organizations,
    })
}

async fn read(State(state): State<CapabilityState>, request: Request<Body>) -> Response {
    let (parts, body) = request.into_parts();
    if parts.headers.contains_key(header::ORIGIN)
        && !matching_origin(&parts.headers, &state.trusted_origin)
    {
        return problem(StatusCode::FORBIDDEN);
    }
    if let Err(error) = state
        .auth
        .authenticate_operation(
            DeviceAccessOperation::OrganizationCapabilitiesRead,
            &parts.method,
            &parts.uri,
            &parts.headers,
        )
        .await
    {
        return problem(error.status);
    }
    if parts.uri.query().is_some() || to_bytes(body, 0).await.is_err() {
        return problem(StatusCode::BAD_REQUEST);
    }
    let organizations = match OrganizationCapabilities::new(
        state.organizations.enabled,
        state.organizations.allow_creation,
    ) {
        Ok(value) => value,
        Err(_) => return problem(StatusCode::SERVICE_UNAVAILABLE),
    };
    let body = match CapabilitiesResponse::new(organizations).and_then(|value| value.to_json()) {
        Ok(value) => value,
        Err(_) => return problem(StatusCode::SERVICE_UNAVAILABLE),
    };
    response(StatusCode::OK, "application/json", body)
}

fn problem(status: StatusCode) -> Response {
    let (code, title, detail) = match status {
        StatusCode::UNAUTHORIZED => (
            "auth.authentication_required",
            "Authentication required",
            "Authenticate this enrolled device and create a fresh DPoP proof for the request.",
        ),
        StatusCode::FORBIDDEN => (
            "policy.denied",
            "Access denied",
            "This caller or origin cannot read deployment capabilities.",
        ),
        StatusCode::BAD_REQUEST => (
            "auth.invalid_request",
            "Invalid capabilities request",
            "Use GET /api/v1/capabilities without a query string or request body.",
        ),
        _ => (
            "server.capabilities_unavailable",
            "Capabilities unavailable",
            "The server could not produce a valid deployment capability response.",
        ),
    };
    let details = ProblemDetails::new(
        ErrorCode::new(code).expect("static capabilities code"),
        status.as_u16(),
        title,
        detail,
        Uuid::new_v4().to_string(),
        false,
        status.is_server_error(),
    )
    .expect("serializable capabilities problem");
    response(
        status,
        "application/problem+json",
        serde_json::to_vec(&details).expect("serializable capabilities problem"),
    )
}
