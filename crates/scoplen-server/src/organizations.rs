// SPDX-License-Identifier: AGPL-3.0-only
//! Account team creation and membership discovery for Device and Account-browser actors.

use std::sync::Arc;

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Query, State},
    http::{HeaderMap, Request, StatusCode, header, request::Parts},
    response::Response,
    routing::{get, patch, post},
};
use scoplen_api::{
    ErrorCode, ProblemDetails,
    account_browser::AccountBrowserAccessOperation,
    auth::DeviceAccessOperation,
    organization::{
        MAX_ORGANIZATION_CREATE_BYTES, MAX_ORGANIZATION_UPDATE_BYTES, OrganizationCreateRequest,
        OrganizationListQuery, OrganizationPreconditionError, OrganizationUpdateRequest,
        parse_organization_idempotency_key, parse_organization_if_match,
    },
};
use scoplen_store::{
    account_browser_sessions::CurrentAccountBrowserSession,
    kms::LocalKeyFile,
    organizations::{OrganizationPrincipal as _, OrganizationStoreError},
};
use uuid::Uuid;

use crate::{
    EnterpriseIdentitySettings, OrganizationSettings,
    device_auth::{AuthBackend, json_body, matching_origin, response},
    personal_sync::PersonalSyncAuthenticator,
};

mod access_requests;
mod audit;
mod auth_connection;
mod auth_connection_draft;
mod auth_draft_login;
mod auth_governance;
mod device_proof;
mod grants;
mod group_policy;
mod hosted_team_binding;
mod inventory;
mod member_link;
mod team;
mod user_ca;

pub(crate) use hosted_team_binding::prepare_hosted_team;

#[derive(Clone)]
struct OrganizationState {
    backend: AuthBackend,
    auth: PersonalSyncAuthenticator,
    account_auth: crate::account_actor::AccountActorAuthenticator,
    origin: String,
    policy: OrganizationSettings,
    enterprise_identity: Arc<EnterpriseIdentitySettings>,
    notifications: scoplen_sync::notify::NotificationHub,
    read_limits: scoplen_api::sync::SyncReadLimits,
    kms: Arc<LocalKeyFile>,
    audit_verification_key: [u8; 32],
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn router(
    origin: String,
    backend: AuthBackend,
    kms: Arc<LocalKeyFile>,
    policy: OrganizationSettings,
    enterprise_identity: EnterpriseIdentitySettings,
    notifications: scoplen_sync::notify::NotificationHub,
    read_body_limits: scoplen_sync::http::ReadBodyLimits,
    audit_verification_key: [u8; 32],
) -> Router {
    let auth = PersonalSyncAuthenticator::new(backend.clone(), kms.clone(), origin.clone());
    let account_auth = crate::account_actor::AccountActorAuthenticator::new(
        backend.clone(),
        kms.clone(),
        origin.clone(),
    );
    Router::new()
        .route("/api/v1/orgs", post(create))
        .route("/api/v1/orgs", get(list))
        .route("/api/v1/orgs/{org}", get(read))
        .route("/api/v1/orgs/{org}", patch(update))
        .merge(team::routes())
        .merge(auth_connection::routes())
        .merge(auth_connection_draft::routes())
        .merge(auth_draft_login::routes())
        .merge(auth_governance::routes())
        .merge(member_link::routes())
        .merge(device_proof::routes())
        .merge(inventory::routes())
        .merge(group_policy::routes())
        .merge(hosted_team_binding::routes())
        .merge(grants::routes())
        .merge(access_requests::routes())
        .merge(user_ca::routes())
        .merge(audit::routes())
        .with_state(OrganizationState {
            backend,
            auth,
            account_auth,
            origin,
            policy,
            enterprise_identity: Arc::new(enterprise_identity),
            notifications,
            kms,
            audit_verification_key,
            read_limits: scoplen_api::sync::SyncReadLimits {
                max_envelope_bytes: usize::try_from(read_body_limits.max_envelope_bytes())
                    .expect("validated read limits"),
                max_body_bytes: usize::try_from(read_body_limits.max_body_bytes())
                    .expect("validated read limits"),
            },
        })
}

async fn browser_authority(
    state: &OrganizationState,
    operation: AccountBrowserAccessOperation,
    parts: &Parts,
    id: &Uuid,
) -> Result<CurrentAccountBrowserSession, Box<Response>> {
    state
        .account_auth
        .authenticate_browser_request(operation, &parts.method, &parts.uri, &parts.headers)
        .await
        .map_err(|error| {
            Box::new(problem(
                error.status,
                match error.status {
                    StatusCode::FORBIDDEN => "policy.denied",
                    StatusCode::SERVICE_UNAVAILABLE => "organization.storage_unavailable",
                    _ => "auth.authentication_required",
                },
                false,
                id,
            ))
        })
}

fn valid_encoding(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_ENCODING).iter();
    values.next().is_none_or(|value| value == "identity") && values.next().is_none()
}

async fn notify_organization(state: &OrganizationState, organization: Uuid) {
    let AuthBackend::Sqlite(store) = &state.backend else {
        return;
    };
    if let Ok(event) = store.organization_inventory_event(organization).await {
        scoplen_sync::notification_fanout::publish_current(
            &state.auth,
            &state.notifications,
            &event,
        )
        .await;
    } else {
        tracing::warn!("organization notification unavailable after commit");
    }
}

async fn notify_membership_account(state: &OrganizationState, account: [u8; 16]) {
    if matches!(&state.backend, AuthBackend::Sqlite(_)) {
        scoplen_sync::notification_fanout::publish_memberships_changed(
            &state.auth,
            &state.notifications,
            account,
        )
        .await;
    }
}

async fn notify_memberships(
    state: &OrganizationState,
    organization: Uuid,
    membership: Option<Uuid>,
) {
    let AuthBackend::Sqlite(store) = &state.backend else {
        return;
    };
    if let Ok(accounts) = store.organization_membership_accounts(organization, membership).await {
        for account in accounts {
            notify_membership_account(state, account).await;
        }
    } else {
        tracing::warn!("membership notification unavailable after commit");
    }
}

async fn create(State(state): State<OrganizationState>, request: Request<Body>) -> Response {
    handle(state, request, DeviceAccessOperation::OrganizationCreate).await
}

async fn list(State(state): State<OrganizationState>, request: Request<Body>) -> Response {
    handle(state, request, DeviceAccessOperation::OrganizationList).await
}

async fn read(State(state): State<OrganizationState>, request: Request<Body>) -> Response {
    handle(state, request, DeviceAccessOperation::OrganizationRead).await
}

async fn update(State(state): State<OrganizationState>, request: Request<Body>) -> Response {
    let request_id = Uuid::new_v4();
    let (parts, body) = request.into_parts();
    if parts.headers.contains_key(header::ORIGIN) && !matching_origin(&parts.headers, &state.origin)
    {
        return problem(StatusCode::FORBIDDEN, "policy.denied", false, &request_id);
    }
    let (principal, expires_at) = match state
        .account_auth
        .authenticate_request(
            DeviceAccessOperation::OrganizationUpdate,
            &parts.method,
            &parts.uri,
            &parts.headers,
        )
        .await
    {
        Ok(value) => value,
        Err(error) => {
            let code = match error.status {
                StatusCode::FORBIDDEN => "policy.denied",
                StatusCode::SERVICE_UNAVAILABLE => "organization.storage_unavailable",
                _ => "auth.authentication_required",
            };
            return problem(error.status, code, false, &request_id);
        }
    };
    if parts.uri.query().is_some()
        || parts.headers.contains_key("idempotency-key")
        || parts.headers.get_all(header::IF_MATCH).iter().count() > 1
    {
        return invalid(&request_id);
    }
    let if_match = parts.headers.get(header::IF_MATCH);
    if if_match.is_some_and(|value| value.to_str().is_err()) {
        return invalid(&request_id);
    }
    let if_match = match parse_organization_if_match(if_match.and_then(|value| value.to_str().ok()))
    {
        Ok(value) => value,
        Err(OrganizationPreconditionError::Required) => {
            return problem(
                StatusCode::PRECONDITION_REQUIRED,
                "organization.precondition_required",
                false,
                &request_id,
            );
        }
        Err(OrganizationPreconditionError::Invalid) => return invalid(&request_id),
    };
    let organization = parts
        .uri
        .path()
        .strip_prefix("/api/v1/orgs/")
        .and_then(|value| parse_organization_idempotency_key(value).ok());
    let Some(organization) = organization else { return invalid(&request_id) };
    let body = match json_body(&parts.headers, body, MAX_ORGANIZATION_UPDATE_BYTES).await {
        Ok(value) => value,
        Err(StatusCode::UNSUPPORTED_MEDIA_TYPE) => {
            return problem(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "organization.invalid_request",
                false,
                &request_id,
            );
        }
        Err(_) => return invalid(&request_id),
    };
    let Ok(decoded) = OrganizationUpdateRequest::from_json(body.as_bytes()) else {
        return invalid(&request_id);
    };
    let result = match &state.backend {
        AuthBackend::Sqlite(store) => {
            store
                .update_organization(&principal, expires_at, organization, if_match, &decoded)
                .await
        }
        AuthBackend::Postgres(store) => {
            store
                .update_organization(&principal, expires_at, organization, if_match, &decoded)
                .await
        }
    };
    if result.is_ok() {
        notify_organization(&state, organization).await;
    }
    resource_response(result, StatusCode::OK, &request_id)
}

#[allow(clippy::too_many_lines)]
async fn handle(
    state: OrganizationState,
    request: Request<Body>,
    operation: DeviceAccessOperation,
) -> Response {
    let request_id = Uuid::new_v4();
    let (parts, body) = request.into_parts();
    if parts.headers.contains_key(header::ORIGIN) && !matching_origin(&parts.headers, &state.origin)
    {
        return problem(StatusCode::FORBIDDEN, "policy.denied", false, &request_id);
    }
    let (principal, expires_at) = match state
        .account_auth
        .authenticate_request(operation, &parts.method, &parts.uri, &parts.headers)
        .await
    {
        Ok(value) => value,
        Err(error) => {
            let (status, code) = match error.status {
                StatusCode::FORBIDDEN => (StatusCode::FORBIDDEN, "policy.denied"),
                StatusCode::SERVICE_UNAVAILABLE => {
                    (StatusCode::SERVICE_UNAVAILABLE, "organization.storage_unavailable")
                }
                _ => (StatusCode::UNAUTHORIZED, "auth.authentication_required"),
            };
            return problem(status, code, false, &request_id);
        }
    };
    if parts.headers.contains_key(header::IF_MATCH) {
        return invalid(&request_id);
    }
    match operation {
        DeviceAccessOperation::OrganizationCreate => {
            if parts.uri.query().is_some()
                || parts.headers.get_all("idempotency-key").iter().count() != 1
            {
                return invalid(&request_id);
            }
            let key = parts
                .headers
                .get("idempotency-key")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| parse_organization_idempotency_key(value).ok());
            let Some(key) = key else { return invalid(&request_id) };
            let body = match json_body(&parts.headers, body, MAX_ORGANIZATION_CREATE_BYTES).await {
                Ok(value) => value,
                Err(StatusCode::UNSUPPORTED_MEDIA_TYPE) => {
                    return problem(
                        StatusCode::UNSUPPORTED_MEDIA_TYPE,
                        "organization.invalid_request",
                        false,
                        &request_id,
                    );
                }
                Err(_) => return invalid(&request_id),
            };
            let Ok(decoded) = OrganizationCreateRequest::from_json(body.as_bytes()) else {
                return invalid(&request_id);
            };
            let result = match &state.backend {
                AuthBackend::Sqlite(store) => {
                    store
                        .create_organization(
                            &principal,
                            expires_at,
                            state.policy.allow_creation,
                            key,
                            &decoded,
                        )
                        .await
                }
                AuthBackend::Postgres(store) => {
                    store
                        .create_organization(
                            &principal,
                            expires_at,
                            state.policy.allow_creation,
                            key,
                            &decoded,
                        )
                        .await
                }
            };
            if result.is_ok() {
                notify_membership_account(&state, principal.account_id()).await;
            }
            resource_response(result, StatusCode::CREATED, &request_id)
        }
        DeviceAccessOperation::OrganizationList | DeviceAccessOperation::OrganizationRead => {
            if parts.headers.contains_key("idempotency-key") || to_bytes(body, 0).await.is_err() {
                return invalid(&request_id);
            }
            if operation == DeviceAccessOperation::OrganizationRead {
                if parts.uri.query().is_some() {
                    return invalid(&request_id);
                }
                let id = parts
                    .uri
                    .path()
                    .strip_prefix("/api/v1/orgs/")
                    .and_then(|value| parse_organization_idempotency_key(value).ok());
                let Some(id) = id else { return invalid(&request_id) };
                let result = match &state.backend {
                    AuthBackend::Sqlite(store) => {
                        store.read_organization(&principal, expires_at, id).await
                    }
                    AuthBackend::Postgres(store) => {
                        store.read_organization(&principal, expires_at, id).await
                    }
                };
                return resource_response(result, StatusCode::OK, &request_id);
            }
            let parameters = Query::<Vec<(String, String)>>::try_from_uri(&parts.uri);
            let Ok(Query(parameters)) = parameters else { return invalid(&request_id) };
            let query = OrganizationListQuery::from_parameters(
                parameters.iter().map(|(name, value)| (name.as_str(), value.as_str())),
            );
            let Ok(query) = query else { return invalid(&request_id) };
            let result = match &state.backend {
                AuthBackend::Sqlite(store) => {
                    store.list_organizations(&principal, expires_at, query).await
                }
                AuthBackend::Postgres(store) => {
                    store.list_organizations(&principal, expires_at, query).await
                }
            };
            match result {
                Ok(page) => match page.to_json() {
                    Ok(body) => reply(StatusCode::OK, "application/json", body, &request_id),
                    Err(_) => {
                        store_problem(OrganizationStoreError::StorageUnavailable, &request_id)
                    }
                },
                Err(error) => store_problem(error, &request_id),
            }
        }
        _ => invalid(&request_id),
    }
}

fn resource_response(
    result: Result<scoplen_api::organization::OrganizationResource, OrganizationStoreError>,
    status: StatusCode,
    request_id: &Uuid,
) -> Response {
    let value = match result {
        Ok(value) => value,
        Err(error) => return store_problem(error, request_id),
    };
    let (Ok(body), Ok(etag)) = (value.to_json(), value.etag.parse()) else {
        return store_problem(OrganizationStoreError::StorageUnavailable, request_id);
    };
    let mut result = reply(status, "application/json", body, request_id);
    result.headers_mut().insert(header::ETAG, etag);
    result
}

fn store_problem(error: OrganizationStoreError, request_id: &Uuid) -> Response {
    let (status, code, changed) = match error {
        OrganizationStoreError::InvalidRequest => return invalid(request_id),
        OrganizationStoreError::AuditTooLarge => {
            (StatusCode::PAYLOAD_TOO_LARGE, "organization.invalid_request", false)
        }
        OrganizationStoreError::AuthenticationRequired => {
            (StatusCode::UNAUTHORIZED, "auth.authentication_required", false)
        }
        OrganizationStoreError::CreationDisabled | OrganizationStoreError::PermissionDenied => {
            (StatusCode::FORBIDDEN, "policy.denied", false)
        }
        OrganizationStoreError::PreconditionFailed => {
            (StatusCode::PRECONDITION_FAILED, "organization.precondition_failed", false)
        }
        OrganizationStoreError::PreconditionRequired => {
            (StatusCode::PRECONDITION_REQUIRED, "organization.precondition_required", false)
        }
        OrganizationStoreError::NotFound => {
            (StatusCode::NOT_FOUND, "organization.not_found", false)
        }
        OrganizationStoreError::Conflict => (StatusCode::CONFLICT, "organization.conflict", false),
        OrganizationStoreError::CertificateRevoked => {
            (StatusCode::CONFLICT, "certificate.revoked", false)
        }
        OrganizationStoreError::CertificateQuotaExceeded => {
            (StatusCode::PAYLOAD_TOO_LARGE, "certificate.quota_exceeded", false)
        }
        OrganizationStoreError::ViewChanged => {
            (StatusCode::CONFLICT, "organization.conflict", false)
        }
        OrganizationStoreError::InvitationDenied => {
            (StatusCode::CONFLICT, "organization.invitation_denied", false)
        }
        OrganizationStoreError::StorageUnavailable => {
            (StatusCode::SERVICE_UNAVAILABLE, "organization.storage_unavailable", false)
        }
        OrganizationStoreError::CommitOutcomeUnknown => {
            (StatusCode::SERVICE_UNAVAILABLE, "organization.commit_outcome_unknown", true)
        }
        OrganizationStoreError::UpdateCommitOutcomeUnknown => {
            return specific_problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "organization.commit_outcome_unknown",
                "Team update unconfirmed",
                "Refresh the current team and review another explicit edit; do not automatically repeat this update.",
                true,
                false,
                request_id,
            );
        }
    };
    problem(status, code, changed, request_id)
}

fn invalid(request_id: &Uuid) -> Response {
    problem(StatusCode::BAD_REQUEST, "organization.invalid_request", false, request_id)
}

fn problem(status: StatusCode, code: &str, changed: bool, request_id: &Uuid) -> Response {
    let (title, detail) = match code {
        "certificate.invalid_request" => (
            "Invalid certificate request",
            "Provide a supported SSH public key, target hosts or groups, username and lifetime.",
        ),
        "certificate.revoked" => (
            "Certificate revoked",
            "The original certificate was revoked. Review current access and explicitly start a new connection.",
        ),
        "certificate.quota_exceeded" => (
            "Certificate limit reached",
            "No new certificate was issued. Wait for issued certificates to expire before explicitly starting a new connection.",
        ),
        "organization.not_found" => ("Team not found", "The requested team is unavailable."),
        "organization.conflict" => (
            "Team operation conflict",
            "Review the current team state and preserve the original pending operation.",
        ),
        "organization.invitation_denied" => (
            "Invitation unavailable",
            "This invitation cannot be issued or accepted. Review the current team invitations with an administrator.",
        ),
        "organization.precondition_required" => (
            "Current team version required",
            "Read the current team and submit its exact ETag in one strong If-Match header.",
        ),
        "organization.precondition_failed" => (
            "Team changed",
            "Refresh the current team and review the edit before submitting its new ETag.",
        ),
        "organization.commit_outcome_unknown" => (
            "Team operation unconfirmed",
            "Explicitly retry the original key, payload and any precondition with a fresh proof within the original 24-hour window.",
        ),
        "organization.storage_unavailable" => (
            "Teams unavailable",
            "Retry with a fresh proof, preserving the original creation key and name when applicable.",
        ),
        "policy.denied" => {
            ("Access denied", "Use a permitted session or contact the team administrator.")
        }
        "auth.authentication_required" => {
            ("Authentication required", "Sign in and create a fresh request proof.")
        }
        _ => ("Invalid team request", "Correct the team name, route, query or request headers."),
    };
    specific_problem(status, code, title, detail, changed, status.is_server_error(), request_id)
}

fn specific_problem(
    status: StatusCode,
    code: &str,
    title: &str,
    detail: &str,
    changed: bool,
    retryable: bool,
    request_id: &Uuid,
) -> Response {
    let details = ProblemDetails::new(
        ErrorCode::new(code).expect("static organization code"),
        status.as_u16(),
        title,
        detail,
        request_id.to_string(),
        changed,
        retryable,
    )
    .expect("static organization problem");
    reply(
        status,
        "application/problem+json",
        serde_json::to_vec(&details).expect("serializable problem"),
        request_id,
    )
}

fn reply(
    status: StatusCode,
    content_type: &'static str,
    body: Vec<u8>,
    request_id: &Uuid,
) -> Response {
    let mut result = response(status, content_type, body);
    result
        .headers_mut()
        .insert("x-request-id", request_id.to_string().parse().expect("UUID header"));
    result
}
