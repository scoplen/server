// SPDX-License-Identifier: AGPL-3.0-only
//! D-181 Team binding exchanges under separate service and native Account authority.

use std::{net::SocketAddr, time::Duration};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{ConnectInfo, State},
    http::{HeaderValue, Method, Request, StatusCode, header, request::Parts},
    response::Response,
    routing::{get, post},
};
use scoplen_api::{
    account_browser::AccountBrowserAccessOperation,
    hosted_team_binding::{
        HostedTeamBindingStart, HostedTeamServiceOperation, MAX_HOSTED_TEAM_RESPONSE_BYTES,
        MAX_HOSTED_TEAM_START_BYTES,
    },
    organization::{OrganizationCodecError, parse_organization_idempotency_key},
};
use scoplen_crypto::SecretVec;
use scoplen_store::{
    account_entry_admission::AccountEntryEndpoint,
    organizations::{
        OrganizationStoreError,
        hosted_team_binding::{HostedTeamBindingProfile, HostedTeamBindingRedemption},
    },
};
use tokio::time::timeout;
use uuid::Uuid;

use super::{
    OrganizationState, browser_authority, invalid, problem, reply, specific_problem, store_problem,
    team, valid_encoding,
};
use crate::{
    ServerError,
    device_auth::{AuthBackend, header_count, json_body},
};

const BODY_TIMEOUT: Duration = Duration::from_secs(5);

macro_rules! backend {
    ($backend:expr, $operation:ident, $($argument:expr),* $(,)?) => {
        match $backend {
            AuthBackend::Sqlite(store) => store.$operation($($argument),*).await,
            AuthBackend::Postgres(store) => store.$operation($($argument),*).await,
        }
    };
}

pub(crate) async fn prepare_hosted_team(
    backend: &AuthBackend,
    origin: &str,
    profile: Option<&HostedTeamBindingProfile>,
) -> Result<(), ServerError> {
    backend!(backend, configure_hosted_team_binding, origin, profile).map_err(|_| {
        ServerError::Task(
            "Hosted Team registry initialization failed; verify the isolated allocation and service generations".into(),
        )
    })
}

pub(super) fn routes() -> Router<OrganizationState> {
    Router::new()
        .route(
            HostedTeamServiceOperation::Start.route_template(),
            post(start).fallback(post_required),
        )
        .route(
            HostedTeamServiceOperation::Redeem.route_template(),
            post(redeem).fallback(post_required),
        )
        .route(
            AccountBrowserAccessOperation::HostedTeamBindingRead.route_template(),
            get(browser).head(get_required).fallback(get_required),
        )
        .route(
            AccountBrowserAccessOperation::HostedTeamBindingApprove.route_template(),
            post(browser).fallback(post_required),
        )
}

async fn start(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(state): State<OrganizationState>,
    request: Request<Body>,
) -> Response {
    let id = Uuid::new_v4();
    if let Err(response) =
        team::admission(&state, AccountEntryEndpoint::HostedTeamBindingStart, peer.ip(), None, &id)
            .await
    {
        return response;
    }
    let (parts, body) = request.into_parts();
    let Some(credential) = service_credential(&parts) else { return authentication_required(&id) };
    if !valid_metadata(&parts, false, true) {
        return invalid(&id);
    }
    let body =
        match timeout(BODY_TIMEOUT, json_body(&parts.headers, body, MAX_HOSTED_TEAM_START_BYTES))
            .await
        {
            Ok(Ok(body)) => body,
            Ok(Err(status)) => return problem(status, "organization.invalid_request", false, &id),
            Err(_) => return invalid(&id),
        };
    let Ok(start) = HostedTeamBindingStart::from_json(body.as_bytes()) else { return invalid(&id) };
    let result = backend!(
        &state.backend,
        start_hosted_team_binding,
        &state.origin,
        credential.as_bytes(),
        &start,
        id
    );
    match result {
        Ok(attempt) => encoded(StatusCode::CREATED, attempt.to_json(), &id),
        Err(error) => binding_problem(error, &id),
    }
}

async fn redeem(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(state): State<OrganizationState>,
    request: Request<Body>,
) -> Response {
    let id = Uuid::new_v4();
    if let Err(response) =
        team::admission(&state, AccountEntryEndpoint::HostedTeamBindingRedeem, peer.ip(), None, &id)
            .await
    {
        return response;
    }
    let (parts, body) = request.into_parts();
    let Some(credential) = service_credential(&parts) else { return authentication_required(&id) };
    let attempt = parts
        .uri
        .path()
        .strip_prefix("/api/v1/hosting/team-bindings/")
        .and_then(|path| path.strip_suffix("/redeem"))
        .and_then(|value| parse_organization_idempotency_key(value).ok());
    let Some(attempt) = attempt else { return invalid(&id) };
    if !valid_metadata(&parts, true, true) || !empty_body(body).await {
        return invalid(&id);
    }
    let result = backend!(
        &state.backend,
        redeem_hosted_team_binding,
        &state.origin,
        credential.as_bytes(),
        attempt,
        id
    );
    match result {
        Ok(HostedTeamBindingRedemption::Pending(attempt)) => {
            encoded(StatusCode::ACCEPTED, attempt.to_json(), &id)
        }
        Ok(HostedTeamBindingRedemption::Receipt(receipt)) => {
            encoded(StatusCode::OK, receipt.to_json(), &id)
        }
        Err(error) => binding_problem(error, &id),
    }
}

async fn browser(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(state): State<OrganizationState>,
    request: Request<Body>,
) -> Response {
    let id = Uuid::new_v4();
    let approve = request.method() == Method::POST;
    let endpoint = AccountEntryEndpoint::HostedTeamBindingApprove;
    if approve && let Err(response) = team::admission(&state, endpoint, peer.ip(), None, &id).await
    {
        return response;
    }
    let (parts, body) = request.into_parts();
    let Some((organization, attempt)) = browser_path(&parts, approve) else { return invalid(&id) };
    if !valid_metadata(&parts, true, false) || !empty_body(body).await {
        return invalid(&id);
    }
    let operation = if approve {
        AccountBrowserAccessOperation::HostedTeamBindingApprove
    } else {
        AccountBrowserAccessOperation::HostedTeamBindingRead
    };
    let session = match browser_authority(&state, operation, &parts, &id).await {
        Ok(session) => session,
        Err(response) => return *response,
    };
    if approve
        && let Err(response) = team::admission(
            &state,
            endpoint,
            peer.ip(),
            Some(Uuid::from_bytes(session.account_id)),
            &id,
        )
        .await
    {
        return response;
    }
    let result = backend!(
        &state.backend,
        review_hosted_team_binding,
        &session,
        organization,
        attempt,
        approve,
        id
    );
    match result {
        Ok(attempt) => encoded(StatusCode::OK, attempt.to_json(), &id),
        Err(error) => binding_problem(error, &id),
    }
}

fn browser_path(parts: &Parts, approve: bool) -> Option<(Uuid, Uuid)> {
    let path = parts.uri.path().strip_prefix("/api/v1/orgs/")?;
    let path = if approve { path.strip_suffix("/approve")? } else { path };
    let (organization, attempt) = path.split_once("/hosting/team-bindings/")?;
    Some((
        parse_organization_idempotency_key(organization).ok()?,
        parse_organization_idempotency_key(attempt).ok()?,
    ))
}

fn service_credential(parts: &Parts) -> Option<SecretVec> {
    let mut values = parts.headers.get_all(header::AUTHORIZATION).iter();
    let token = values.next()?.to_str().ok()?.strip_prefix("Bearer ")?;
    if values.next().is_some() {
        return None;
    }
    scoplen_api::hosted_team_binding::parse_hosted_team_credential(token).ok()
}

fn valid_metadata(parts: &Parts, empty: bool, service: bool) -> bool {
    let headers = &parts.headers;
    parts.uri.query().is_none()
        && ![
            header::COOKIE,
            header::IF_MATCH,
            header::IF_NONE_MATCH,
            header::IF_UNMODIFIED_SINCE,
            header::IF_MODIFIED_SINCE,
            header::IF_RANGE,
            header::RANGE,
            header::TRAILER,
        ]
        .iter()
        .any(|name| headers.contains_key(name))
        && !headers.contains_key("idempotency-key")
        && valid_encoding(headers)
        && header_count(headers, header::CONTENT_LENGTH) <= 1
        && header_count(headers, header::CONTENT_TYPE) <= 1
        && !(service && (headers.contains_key(header::ORIGIN) || headers.contains_key("dpop")))
        && (!empty
            || (!headers.contains_key(header::CONTENT_TYPE)
                && headers.get(header::CONTENT_LENGTH).is_none_or(|length| length == "0")))
}

async fn empty_body(body: Body) -> bool {
    matches!(timeout(BODY_TIMEOUT, to_bytes(body, 0)).await, Ok(Ok(bytes)) if bytes.is_empty())
}

fn binding_problem(error: OrganizationStoreError, id: &Uuid) -> Response {
    if error == OrganizationStoreError::CommitOutcomeUnknown {
        return specific_problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "organization.commit_outcome_unknown",
            "Team binding unconfirmed",
            "Retry the original attempt with the same authority and inputs before its five-minute expiry. Use a fresh request proof for native approval.",
            true,
            true,
            id,
        );
    }
    store_problem(error, id)
}

fn encoded(
    status: StatusCode,
    encoded: Result<Vec<u8>, OrganizationCodecError>,
    id: &Uuid,
) -> Response {
    match encoded {
        Ok(body) if body.len() <= MAX_HOSTED_TEAM_RESPONSE_BYTES => {
            reply(status, "application/json", body, id)
        }
        _ => binding_problem(OrganizationStoreError::StorageUnavailable, id),
    }
}

fn authentication_required(id: &Uuid) -> Response {
    problem(StatusCode::UNAUTHORIZED, "auth.authentication_required", false, id)
}

async fn get_required() -> Response {
    method_denied("GET")
}

async fn post_required() -> Response {
    method_denied("POST")
}

fn method_denied(allow: &'static str) -> Response {
    let mut response = specific_problem(
        StatusCode::METHOD_NOT_ALLOWED,
        "organization.invalid_request",
        "Method not allowed",
        "Use the method listed in the Allow header.",
        false,
        false,
        &Uuid::new_v4(),
    );
    response.headers_mut().insert(header::ALLOW, HeaderValue::from_static(allow));
    response
}
