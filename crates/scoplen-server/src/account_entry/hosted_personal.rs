// SPDX-License-Identifier: AGPL-3.0-only
//! Native hosted Personal grant exchange and challenge entry.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, Path, State},
    http::{HeaderValue, Request, StatusCode, header, request::Parts},
    response::Response,
    routing::{delete, get, post},
};
use scoplen_api::hosted_personal_registration::{
    HostedPersonalGrantStart, HostedRegistrationChallengeRequest,
    MAX_HOSTED_PERSONAL_REQUEST_BYTES, parse_hosted_personal_credential,
    parse_hosted_personal_grant_id,
};
use scoplen_api::organization::OrganizationCodecError;
use scoplen_crypto::SecretVec;
use scoplen_store::{
    account_entry_admission::{AccountEntryEndpoint, AccountEntryStateError},
    hosted_personal_registration::{
        HostedPersonalGrantRead, HostedPersonalRegistrationError, HostedPersonalService,
    },
};
use tokio::time::timeout;
use uuid::Uuid;

use super::{
    AuthBackend, EntryState, Failure, failure, metadata, response, secret_body, source_admission,
};
use crate::ServerError;

macro_rules! backend {
    ($backend:expr, $operation:ident, $($argument:expr),* $(,)?) => {
        match $backend {
            AuthBackend::Sqlite(store) => store.$operation($($argument),*).await,
            AuthBackend::Postgres(store) => store.$operation($($argument),*).await,
        }
    };
}

pub(crate) async fn prepare_hosted_personal(
    backend: &AuthBackend,
    origin: &str,
    services: Option<&[HostedPersonalService]>,
) -> Result<(), ServerError> {
    backend!(backend, configure_hosted_personal, origin, services).map_err(|_| {
        ServerError::Task("Hosted Personal registry initialization failed; verify the configured scope and generation".into())
    })
}

pub(super) fn routes() -> Router<Arc<EntryState>> {
    Router::new()
        .route(
            "/api/v1/hosting/personal-registration-grants",
            post(start).fallback(issue_method_denied),
        )
        .route(
            "/api/v1/hosting/personal-registration-grants/{grant}",
            get(read).head(grant_method_denied).fallback(grant_method_denied),
        )
        .route("/api/v1/hosting/personal-registration-grants/{grant}", delete(cancel))
        .route(
            "/api/v1/auth/accounts/hosted-registration-challenges",
            post(challenge).fallback(super::method_denied),
        )
}

impl From<HostedPersonalRegistrationError> for Failure {
    fn from(error: HostedPersonalRegistrationError) -> Self {
        match error {
            HostedPersonalRegistrationError::Invalid => Self::Invalid,
            HostedPersonalRegistrationError::AuthenticationRequired => Self::Authentication,
            HostedPersonalRegistrationError::NotFound => Self::HostedGrantNotFound,
            HostedPersonalRegistrationError::PolicyDenied => Self::Policy,
            HostedPersonalRegistrationError::Conflict => Self::RegistrationDenied,
            HostedPersonalRegistrationError::QuotaExceeded => Self::Quota,
            HostedPersonalRegistrationError::Storage => Self::Storage,
            HostedPersonalRegistrationError::CommitOutcomeUnknown => Self::HostedGrantCommitUnknown,
        }
    }
}

fn service_metadata(parts: &mut Parts, origin: &str, empty: bool) -> Result<SecretVec, Failure> {
    let mut values = parts.headers.get_all(header::AUTHORIZATION).iter();
    let credential = values
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(Failure::Authentication)?;
    if values.next().is_some() {
        return Err(Failure::Authentication);
    }
    let credential =
        parse_hosted_personal_credential(credential).map_err(|_| Failure::Authentication)?;
    parts.headers.remove(header::AUTHORIZATION);
    if empty {
        if parts.headers.contains_key(header::CONTENT_TYPE) {
            return Err(Failure::Invalid);
        }
        parts.headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }
    hosted_metadata(parts, origin)?;
    Ok(credential)
}

fn hosted_metadata(parts: &Parts, origin: &str) -> Result<(), Failure> {
    if ["if-none-match", "if-unmodified-since", "if-modified-since", "if-range"]
        .iter()
        .any(|name| parts.headers.contains_key(*name))
    {
        return Err(Failure::Invalid);
    }
    metadata(parts, origin)
}

fn decode_error(error: &OrganizationCodecError) -> Failure {
    if matches!(error, OrganizationCodecError::TooLarge) {
        Failure::TooLarge
    } else {
        Failure::Invalid
    }
}

async fn grant_body(body: Body, limit: usize) -> Result<SecretVec, Failure> {
    timeout(Duration::from_secs(5), secret_body(body, limit)).await.unwrap_or(Err(Failure::Invalid))
}

async fn start(State(state): State<Arc<EntryState>>, request: Request<Body>) -> Response {
    finish_service(async {
        let (mut parts, body) = request.into_parts();
        let credential = service_metadata(&mut parts, &state.origin, false)?;
        let body = grant_body(body, MAX_HOSTED_PERSONAL_REQUEST_BYTES).await?;
        let start = HostedPersonalGrantStart::from_json(body.as_bytes())
            .map_err(|error| decode_error(&error))?;
        let grant = backend!(
            &state.backend,
            start_hosted_personal_grant,
            &state.origin,
            credential.as_bytes(),
            &start,
            state.settings.registration_enabled
        )?;
        Ok(response(
            StatusCode::CREATED,
            "application/json",
            grant.to_json().map_err(|_| Failure::Storage)?,
        ))
    })
    .await
}

async fn empty_request(
    request: Request<Body>,
    path_id: &str,
    origin: &str,
) -> Result<(SecretVec, Uuid), Failure> {
    let (mut parts, body) = request.into_parts();
    if parts.uri.path().rsplit('/').next() != Some(path_id) {
        return Err(Failure::Invalid);
    }
    let id = parse_hosted_personal_grant_id(path_id).map_err(|_| Failure::Invalid)?;
    let credential = service_metadata(&mut parts, origin, true)?;
    grant_body(body, 0).await.map_err(|_| Failure::Invalid)?;
    Ok((credential, id))
}

async fn read(
    State(state): State<Arc<EntryState>>,
    Path(path): Path<String>,
    request: Request<Body>,
) -> Response {
    finish_service(async {
        let (credential, id) = empty_request(request, &path, &state.origin).await?;
        let result = timeout(Duration::from_secs(10), async {
            backend!(
                &state.backend,
                read_hosted_personal_grant,
                &state.origin,
                credential.as_bytes(),
                id
            )
        })
        .await
        .map_err(|_| Failure::Storage)??;
        let (status, body) = match result {
            HostedPersonalGrantRead::Pending(grant) => (StatusCode::ACCEPTED, grant.to_json()),
            HostedPersonalGrantRead::Registered(receipt) => (StatusCode::OK, receipt.to_json()),
        };
        Ok(response(status, "application/json", body.map_err(|_| Failure::Storage)?))
    })
    .await
}

async fn cancel(
    State(state): State<Arc<EntryState>>,
    Path(path): Path<String>,
    request: Request<Body>,
) -> Response {
    finish_service(async {
        let (credential, id) = empty_request(request, &path, &state.origin).await?;
        backend!(
            &state.backend,
            cancel_hosted_personal_grant,
            &state.origin,
            credential.as_bytes(),
            id
        )?;
        let mut canceled = response(StatusCode::NO_CONTENT, "application/json", Vec::new());
        canceled.headers_mut().remove(header::CONTENT_TYPE);
        Ok(canceled)
    })
    .await
}

async fn finish_service(operation: impl Future<Output = Result<Response, Failure>>) -> Response {
    operation.await.unwrap_or_else(|error| error.problem(&Uuid::new_v4().to_string()))
}

async fn issue_method_denied() -> Response {
    Failure::Method.problem(&Uuid::new_v4().to_string())
}

async fn grant_method_denied() -> Response {
    let mut reply = Failure::Method.problem(&Uuid::new_v4().to_string());
    reply.headers_mut().insert(header::ALLOW, HeaderValue::from_static("GET, DELETE"));
    reply
}

async fn challenge(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(state): State<Arc<EntryState>>,
    request: Request<Body>,
) -> Response {
    let source = peer.ip();
    let id = Uuid::new_v4().to_string();
    let endpoint = AccountEntryEndpoint::RequestChallenge;
    if let Err(error) = source_admission(&state, source, endpoint).await {
        return error.problem(&id);
    }
    let (parts, body) = request.into_parts();
    let decoded = async {
        hosted_metadata(&parts, &state.origin)?;
        let body = grant_body(body, MAX_HOSTED_PERSONAL_REQUEST_BYTES).await?;
        HostedRegistrationChallengeRequest::from_json(body.as_bytes())
            .map_err(|error| decode_error(&error))
    }
    .await;
    let request = match decoded {
        Ok(request) => request,
        Err(error) => return failure(&state, source, endpoint, error, &id).await,
    };
    if !state.settings.registration_enabled {
        return failure(&state, source, endpoint, Failure::Policy, &id).await;
    }
    match backend!(
        &state.backend,
        issue_hosted_registration_challenge,
        source,
        &state.origin,
        &request
    ) {
        Ok(Some(issued)) => match issued.to_json() {
            Ok(body) => response(StatusCode::OK, "application/json", body),
            Err(_) => failure(&state, source, endpoint, Failure::Storage, &id).await,
        },
        Ok(None) => Failure::Authentication.problem(&id),
        Err(AccountEntryStateError::RateLimited(wait)) => Failure::Rate(wait).problem(&id),
        Err(_) => failure(&state, source, endpoint, Failure::Storage, &id).await,
    }
}
