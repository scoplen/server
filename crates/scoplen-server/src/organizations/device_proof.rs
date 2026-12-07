// SPDX-License-Identifier: AGPL-3.0-only
//! Establish linked provider authentication evidence for one native enrolled Device.

use std::net::SocketAddr;

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{ConnectInfo, MatchedPath, State},
    http::{Request, StatusCode, header},
    response::Response,
    routing::{delete, get, post},
};
use scoplen_api::{
    account_browser::AccountBrowserAccessOperation as Operation,
    auth_connection_draft::{
        DraftRequestError,
        callback::{Callback, device_proof_cookie_name},
    },
    auth_device_proof::{DeviceProofAction, DeviceProofRequest, MAX_PROOF_REQUEST_BYTES},
};
use scoplen_crypto::random_key;
use scoplen_store::{
    account_browser_sessions::CurrentAccountBrowserSession,
    account_entry_admission::AccountEntryEndpoint,
    organizations::{
        OrganizationStoreError as StoreError,
        auth_draft_login::DraftLoginProvider,
        member_link::{
            LinkStart,
            device_proof::{DeviceProofClaim, DeviceProofOutcome, DeviceProofStart},
        },
    },
};
use url::Url;
use uuid::Uuid;

use super::{
    OrganizationState,
    auth_draft_login::{authorization_url, callback_cookie, fingerprint},
    browser_authority, invalid, problem, reply, specific_problem, store_problem, team,
    valid_encoding,
};
use crate::{
    device_auth::AuthBackend,
    oidc::{DraftExchangeError, verify_claimed_device_proof},
};

macro_rules! store_call {
    ($state:expr, $method:ident($($argument:expr),* $(,)?)) => {
        match &$state.backend {
            AuthBackend::Sqlite(store) => store.$method($($argument),*).await,
            AuthBackend::Postgres(store) => store.$method($($argument),*).await,
        }
    };
}

pub(super) fn routes() -> Router<OrganizationState> {
    Router::new()
        .route("/api/v1/orgs/{org}/auth-proof/devices", get(handle))
        .route("/api/v1/orgs/{org}/auth-proof/attempts", post(handle))
        .route("/api/v1/orgs/{org}/auth-proof/attempts/{attempt}", get(handle))
        .route("/api/v1/orgs/{org}/auth-proof/attempts/{attempt}", delete(handle))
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
        Operation::AuthProofDevices | Operation::AuthProofRead => None,
        Operation::AuthProofStart => Some(AccountEntryEndpoint::OrganizationAuthDeviceProofStart),
        Operation::AuthProofAbandon => {
            Some(AccountEntryEndpoint::OrganizationAuthDeviceProofAbandon)
        }
        _ => return invalid(&id),
    };
    if let Some(endpoint) = endpoint
        && let Err(response) = team::admission(&state, endpoint, peer.ip(), None, &id).await
    {
        return response;
    }
    let session = match browser_authority(&state, operation, &parts, &id).await {
        Ok(session) => session,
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
    let Some((org, resource)) =
        parts.uri.path().strip_prefix("/api/v1/orgs/").and_then(|path| path.split_once('/'))
    else {
        return invalid(&id);
    };
    if !valid_encoding(&parts.headers) {
        return invalid(&id);
    }
    let maximum = if operation == Operation::AuthProofStart { MAX_PROOF_REQUEST_BYTES } else { 0 };
    let Ok(bytes) = to_bytes(body, maximum).await else {
        return if maximum == 0 {
            invalid(&id)
        } else {
            problem(StatusCode::PAYLOAD_TOO_LARGE, "organization.invalid_request", false, &id)
        };
    };
    let headers = parts
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.to_str().unwrap_or_default()));
    match DeviceProofRequest::from_http(
        operation,
        org,
        resource.strip_prefix("auth-proof/attempts/"),
        parts.uri.query(),
        headers,
        &bytes,
    ) {
        Ok(request) => dispatch(&state, &session, request, &id).await,
        Err(DraftRequestError::PreconditionRequired) => problem(
            StatusCode::PRECONDITION_REQUIRED,
            "organization.precondition_required",
            false,
            &id,
        ),
        Err(DraftRequestError::TooLarge) => {
            problem(StatusCode::PAYLOAD_TOO_LARGE, "organization.invalid_request", false, &id)
        }
        Err(DraftRequestError::MediaType) => {
            problem(StatusCode::UNSUPPORTED_MEDIA_TYPE, "organization.invalid_request", false, &id)
        }
        Err(DraftRequestError::Invalid) => invalid(&id),
    }
}

async fn dispatch(
    state: &OrganizationState,
    session: &CurrentAccountBrowserSession,
    request: DeviceProofRequest,
    id: &Uuid,
) -> Response {
    let org = request.organization_id;
    let trust = |issuer: &str| fingerprint(state, issuer);
    let read = |json| team::encoded(json, None, StatusCode::OK, id);
    match request.action {
        DeviceProofAction::Devices(query) => {
            match store_call!(state, list_proof_devices(session, org, query, trust)) {
                Ok(page) => read(page.to_json(query)),
                Err(error) => store_problem(error, id),
            }
        }
        DeviceProofAction::Start { revision, device } => {
            start(state, session, org, revision, device, id).await
        }
        DeviceProofAction::Read(attempt) => {
            match store_call!(state, device_proof_status(session, org, attempt, trust)) {
                Ok(status) => read(status.to_json()),
                Err(error) => store_problem(error, id),
            }
        }
        DeviceProofAction::Abandon(attempt) => {
            match store_call!(state, abandon_device_proof(session, org, attempt, trust)) {
                Ok(()) => reply(StatusCode::NO_CONTENT, "application/json", Vec::new(), id),
                Err(error) => store_problem(error, id),
            }
        }
    }
}

fn start_unconfirmed(id: &Uuid) -> Response {
    specific_problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "organization.commit_outcome_unknown",
        "Device sign-in attempt unconfirmed",
        "Wait for the pending attempt to expire before starting again.",
        true,
        false,
        id,
    )
}

async fn start(
    state: &OrganizationState,
    session: &CurrentAccountBrowserSession,
    org: Uuid,
    revision: Uuid,
    device: Uuid,
    id: &Uuid,
) -> Response {
    let [Ok(state_value), Ok(browser), Ok(nonce), Ok(verifier)] =
        std::array::from_fn(|_| random_key())
    else {
        return store_problem(StoreError::StorageUnavailable, id);
    };
    let request = DeviceProofStart {
        login: LinkStart {
            organization: org,
            revision,
            state: &state_value,
            browser_binding: &browser,
            nonce: &nonce,
            verifier: &verifier,
        },
        device_id: device,
    };
    let mut issuer = None;
    let navigate = |target: &scoplen_api::auth_connection::ConnectionTarget,
                    provider: &DraftLoginProvider| {
        issuer = Some(target.issuer.clone());
        let mut endpoint = Url::parse(&provider.authorization_endpoint)
            .map_err(|_| StoreError::StorageUnavailable)?;
        endpoint.query_pairs_mut().append_pair("max_age", "43200");
        authorization_url(
            &state.origin,
            &target.issuer,
            endpoint.as_str(),
            target.client_id.as_bytes(),
            &verifier,
            &state_value,
            &nonce,
        )
        .ok_or(StoreError::StorageUnavailable)
    };
    let started = match store_call!(
        state,
        start_device_proof(
            session,
            &request,
            |issuer| fingerprint(state, issuer),
            state.kms.as_ref(),
            navigate
        )
    ) {
        Ok(value) => value,
        Err(StoreError::CommitOutcomeUnknown) => return start_unconfirmed(id),
        Err(error) => return store_problem(error, id),
    };
    let name = device_proof_cookie_name(&state_value);
    let Some(cookie) = callback_cookie(&name, &browser, &started.proof.attempt.expires_at) else {
        return start_unconfirmed(id);
    };
    let Some(body) = issuer.as_deref().and_then(|issuer| started.to_json(issuer).ok()) else {
        return start_unconfirmed(id);
    };
    let mut result = reply(StatusCode::CREATED, "application/json", body.as_bytes().to_vec(), id);
    result.headers_mut().insert(header::SET_COOKIE, cookie);
    result
}

pub(super) async fn finish_callback(state: &OrganizationState, callback: Callback<'_>) -> bool {
    let claim = store_call!(
        state,
        claim_device_proof(
            &state.origin,
            callback,
            |issuer| fingerprint(state, issuer),
            state.kms.as_ref()
        )
    );
    match claim {
        Ok(DeviceProofClaim::Denied) => true,
        Ok(DeviceProofClaim::Exchange(mut attempt)) => {
            let outcome =
                match verify_claimed_device_proof(&state.enterprise_identity, &mut attempt).await {
                    Ok(value) => value,
                    Err(DraftExchangeError::InvalidIdentity) => DeviceProofOutcome::InvalidIdentity,
                    Err(_) => DeviceProofOutcome::ExchangeFailed,
                };
            let _ = store_call!(
                state,
                finish_device_proof(
                    &state.origin,
                    &attempt,
                    |issuer| fingerprint(state, issuer),
                    outcome,
                    state.kms.as_ref()
                )
            );
            true
        }
        Err(_) => false,
    }
}
