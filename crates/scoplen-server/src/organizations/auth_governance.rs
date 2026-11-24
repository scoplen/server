// SPDX-License-Identifier: AGPL-3.0-only
//! Conditional Owner administration for an explicitly governed Organization.

use std::{error::Error as _, net::SocketAddr};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{ConnectInfo, MatchedPath, State},
    http::{Request, StatusCode, request::Parts},
    response::Response,
    routing::{delete, get, put},
};
use scoplen_api::{
    account_browser::AccountBrowserAccessOperation as Operation,
    auth_connection::ConnectionTarget,
    auth_connection_draft::DraftRequestError,
    auth_governance::{GovernanceRequest, MAX_GOVERNANCE_REQUEST_BYTES, ReviewedGovernanceBinding},
    organization::parse_organization_idempotency_key,
};
use scoplen_control::governance::{GovernanceClient, GovernanceError};
use scoplen_crypto::SecretVec;
use scoplen_store::{
    account_browser_sessions::CurrentAccountBrowserSession,
    account_entry_admission::AccountEntryEndpoint,
    organizations::{OrganizationStoreError as StoreError, auth_governance::ProviderTrust},
};
use uuid::Uuid;

use super::{
    OrganizationState, browser_authority, invalid, problem, reply, specific_problem, store_problem,
    team, valid_encoding,
};
use crate::{
    EnterpriseIdentitySettings,
    device_auth::AuthBackend,
    oidc::{TrustedIssuer, TrustedServerPlane},
};

impl ProviderTrust for EnterpriseIdentitySettings {
    fn login(&self, issuer: &str) -> Option<[u8; 32]> {
        Some(TrustedIssuer::from_settings(self, issuer).ok()?.fingerprint())
    }

    fn decision(&self, issuer: &str) -> Option<[u8; 32]> {
        Some(TrustedServerPlane::from_settings(self, issuer).ok()?.fingerprint())
    }
}

pub(super) fn provider_error(error: GovernanceError) -> StoreError {
    match error {
        GovernanceError::Denied(_) => StoreError::PermissionDenied,
        GovernanceError::Unavailable(_) => StoreError::StorageUnavailable,
    }
}

pub(super) fn decision_client(
    settings: &EnterpriseIdentitySettings,
    target: &ConnectionTarget,
    fingerprint: [u8; 32],
    credential: &SecretVec,
) -> Result<GovernanceClient, StoreError> {
    let trust = TrustedServerPlane::from_settings(settings, &target.issuer)
        .map_err(|_| StoreError::PermissionDenied)?;
    if trust.fingerprint() != fingerprint {
        return Err(StoreError::PermissionDenied);
    }
    let key =
        std::str::from_utf8(credential.as_bytes()).map_err(|_| StoreError::StorageUnavailable)?;
    trust.governance_client(key).map_err(|_| StoreError::PermissionDenied)
}

pub(super) fn routes() -> Router<OrganizationState> {
    Router::new()
        .route("/api/v1/orgs/{org}/auth-governance", get(handle))
        .route("/api/v1/orgs/{org}/auth-governance", put(handle))
        .route("/api/v1/orgs/{org}/auth-governance", delete(handle))
}

async fn handle(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(state): State<OrganizationState>,
    route: MatchedPath,
    request: Request<Body>,
) -> Response {
    let id = Uuid::new_v4();
    let (parts, body) = request.into_parts();
    let Some(operation) = Operation::from_route(parts.method.as_str(), route.as_str()) else {
        return invalid(&id);
    };
    let endpoint = match operation {
        Operation::AuthGovernanceRead => None,
        Operation::AuthGovernanceEnable => {
            Some(AccountEntryEndpoint::OrganizationAuthGovernanceEnable)
        }
        Operation::AuthGovernanceDisable => {
            Some(AccountEntryEndpoint::OrganizationAuthGovernanceDisable)
        }
        _ => return invalid(&id),
    };
    if let Some(endpoint) = endpoint
        && let Err(response) = team::admission(&state, endpoint, peer.ip(), None, &id).await
    {
        return response;
    }
    let session = match browser_authority(&state, operation, &parts, &id).await {
        Ok(value) => value,
        Err(response) => return *response,
    };
    if let Some(endpoint) = endpoint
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
    let Some(org) = parts
        .uri
        .path()
        .strip_prefix("/api/v1/orgs/")
        .and_then(|path| path.strip_suffix("/auth-governance"))
        .and_then(|value| parse_organization_idempotency_key(value).ok())
    else {
        return invalid(&id);
    };
    match decode_request(operation, &parts, body).await {
        Ok(input) => dispatch(&state, &session, org, input, &id).await,
        Err(DraftRequestError::MediaType) => {
            problem(StatusCode::UNSUPPORTED_MEDIA_TYPE, "organization.invalid_request", false, &id)
        }
        Err(DraftRequestError::TooLarge) => {
            problem(StatusCode::PAYLOAD_TOO_LARGE, "organization.invalid_request", false, &id)
        }
        Err(DraftRequestError::PreconditionRequired) => {
            store_problem(StoreError::PreconditionRequired, &id)
        }
        Err(DraftRequestError::Invalid) => invalid(&id),
    }
}

async fn decode_request(
    operation: Operation,
    parts: &Parts,
    body: Body,
) -> Result<GovernanceRequest, DraftRequestError> {
    if !valid_encoding(&parts.headers) {
        return Err(DraftRequestError::Invalid);
    }
    let max =
        if operation == Operation::AuthGovernanceEnable { MAX_GOVERNANCE_REQUEST_BYTES } else { 0 };
    let raw = to_bytes(body, max).await.map_err(|error| {
        if max > 0
            && error
                .source()
                .is_some_and(<dyn std::error::Error>::is::<http_body_util::LengthLimitError>)
        {
            DraftRequestError::TooLarge
        } else {
            DraftRequestError::Invalid
        }
    })?;
    let raw = SecretVec::new(raw.into());
    let headers = parts
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.to_str().unwrap_or_default()));
    GovernanceRequest::from_http(operation, parts.uri.query(), headers, raw.as_bytes())
}

async fn dispatch(
    state: &OrganizationState,
    session: &CurrentAccountBrowserSession,
    org: Uuid,
    input: GovernanceRequest,
    id: &Uuid,
) -> Response {
    let trust = state.enterprise_identity.as_ref();
    macro_rules! store {
        ($method:ident($($arg:expr),* $(,)?)) => { match &state.backend {
            AuthBackend::Sqlite(store) => store.$method($($arg),*).await,
            AuthBackend::Postgres(store) => store.$method($($arg),*).await,
        } };
    }
    let setting = match input {
        GovernanceRequest::Read => store!(read_organization_governance(session, org, trust)),
        GovernanceRequest::Enable { expected, candidate } => {
            let pending = match store!(prepare_organization_governance(
                session,
                org,
                expected,
                candidate.connection_revision,
                trust
            )) {
                Ok(pending) => pending,
                Err(error) => return store_problem(error, id),
            };
            let target = pending.target();
            let client = match decision_client(
                trust,
                target,
                pending.decision_trust(),
                &candidate.api_key,
            ) {
                Ok(client) => client,
                Err(error) => return store_problem(error, id),
            };
            let verified = match client.verify(&target.client_id, &target.space_id).await {
                Ok(verified) => verified,
                Err(error) => return store_problem(provider_error(error), id),
            };
            let binding = ReviewedGovernanceBinding {
                connection_revision: candidate.connection_revision,
                application_id: verified.binding().application_id.clone(),
                installation_id: verified.binding().installation_id.clone(),
            };
            store!(enable_organization_governance(
                session,
                &pending,
                &candidate,
                binding,
                trust,
                state.kms.as_ref()
            ))
        }
        GovernanceRequest::Disable(expected) => {
            return match store!(disable_organization_governance(session, org, expected)) {
                Ok(()) => reply(StatusCode::NO_CONTENT, "", Vec::new(), id),
                Err(error) => write_problem(error, id),
            };
        }
    };
    match setting {
        Ok(value) => team::encoded(value.to_json(), Some(&value.etag()), StatusCode::OK, id),
        Err(error) => write_problem(error, id),
    }
}

fn write_problem(error: StoreError, id: &Uuid) -> Response {
    if error == StoreError::UpdateCommitOutcomeUnknown {
        return specific_problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "organization.commit_outcome_unknown",
            "Governance update unconfirmed",
            "Read the current governance setting before retrying.",
            true,
            false,
            id,
        );
    }
    store_problem(error, id)
}
