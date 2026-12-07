// SPDX-License-Identifier: AGPL-3.0-only
//! Native Device transport for Organization-owned Shared vaults.

use super::{
    AuthenticatedDevice, SyncAuthenticator, SyncBackend, SyncHttpError, SyncHttpState, SyncResult,
    cbor_response, parse_uuid, request_id, storage,
};
use axum::{
    body::{Body, to_bytes},
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::Response,
};
use scoplen_api::sync::{
    MAX_SYNC_VAULT_CREATE_BODY_BYTES, MAX_SYNC_VAULT_EPOCH_BODY_BYTES,
    MAX_SYNC_VAULT_MEMBER_BODY_BYTES, SyncAddVaultMemberRequest, SyncCreateVaultRequest,
    SyncPublishVaultEpochRequest,
};
use scoplen_store::{
    device_authentication::CurrentPrincipal,
    kms::AuditCheckpointSigner,
    organizations::{
        OrganizationStoreError as StoreError,
        shared_vault::{SharedVaultAdmissionError, SharedVaultCreateError, SharedVaultEpochError},
    },
};
use uuid::Uuid;

pub(super) struct ProfileAuthentication {
    pub identity: AuthenticatedDevice,
    pub expires_at: Option<u64>,
    pub native: Option<(CurrentPrincipal, u64)>,
}

pub(super) async fn authenticate_profile<A: SyncAuthenticator>(
    state: &SyncHttpState<A>,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    instance: &str,
) -> SyncResult<ProfileAuthentication> {
    if state.shared_vault_signer.is_some() {
        let (device, expires_at) = state
            .authenticator
            .authenticate_shared_vault(method, uri, headers)
            .await
            .map_err(|error| SyncHttpError::from_auth(error, instance))?;
        let identity =
            AuthenticatedDevice { device_id: device.device_id, account_id: device.account_id };
        Ok(ProfileAuthentication {
            identity,
            expires_at: Some(expires_at),
            native: Some((device, expires_at)),
        })
    } else {
        let (identity, expires_at) = state
            .authenticator
            .authenticate_expiring(method, uri, headers)
            .await
            .map_err(|error| SyncHttpError::from_auth(error, instance))?;
        Ok(ProfileAuthentication { identity, expires_at, native: None })
    }
}

pub(super) async fn create<A: SyncAuthenticator>(
    State(state): State<SyncHttpState<A>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> SyncResult<Response> {
    let instance = request_id(&headers);
    let signer = state
        .shared_vault_signer
        .as_deref()
        .ok_or_else(|| problem(StoreError::NotFound, &instance))?;
    let (device, expires_at) = state
        .authenticator
        .authenticate_shared_vault(&method, &uri, &headers)
        .await
        .map_err(|error| SyncHttpError::from_auth(error, &instance))?;
    no_query(&uri, &instance)?;
    require_single_cbor_type(&headers, &instance)?;
    let bytes = to_bytes(body, MAX_SYNC_VAULT_CREATE_BODY_BYTES).await.map_err(|_| {
        SyncHttpError::too_large(&instance, "Shared vault creation body exceeds its limit.")
    })?;
    let request = SyncCreateVaultRequest::from_cbor(&bytes).map_err(|_| {
        SyncHttpError::invalid(&instance, "Shared vault creation requires a canonical request.")
    })?;
    let response = state
        .store
        .create_organization_shared_vault(&device, expires_at, &request, signer)
        .await
        .map_err(|error| match error {
            SharedVaultCreateError::Organization(error) => problem(error, &instance),
            SharedVaultCreateError::QuotaExceeded => SyncHttpError::from_store(
                storage::SyncStoreError::QuotaExceeded("shared vaults per account"),
                &instance,
            ),
        })?;
    Ok(cbor_response(response.to_cbor().map_err(|_| {
        SyncHttpError::from_store(storage::SyncStoreError::CommitOutcomeUnknown, &instance)
    })?))
}

pub(super) async fn admit<A: SyncAuthenticator>(
    State(state): State<SyncHttpState<A>>,
    Path(vault): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> SyncResult<Response> {
    let instance = request_id(&headers);
    let vault = Uuid::from_bytes(parse_uuid(&vault, "vault", &instance)?);
    let signer = state
        .shared_vault_signer
        .as_deref()
        .ok_or_else(|| problem(StoreError::NotFound, &instance))?;
    let (device, expires_at) = state
        .authenticator
        .authenticate_shared_vault(&method, &uri, &headers)
        .await
        .map_err(|error| SyncHttpError::from_auth(error, &instance))?;
    no_query(&uri, &instance)?;
    require_single_cbor_type(&headers, &instance)?;
    let bytes = to_bytes(body, MAX_SYNC_VAULT_MEMBER_BODY_BYTES).await.map_err(|_| {
        SyncHttpError::too_large(&instance, "Shared vault admission body exceeds its limit.")
    })?;
    let request = SyncAddVaultMemberRequest::from_cbor(&bytes).map_err(|_| {
        SyncHttpError::invalid(&instance, "Shared vault admission requires a canonical request.")
    })?;
    let response = state
        .store
        .admit_organization_shared_vault_member(&device, expires_at, vault, &request, signer)
        .await
        .map_err(|error| match error {
            SharedVaultAdmissionError::Organization(StoreError::StorageUnavailable) => {
                SyncHttpError::known(
                    &instance,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "sync.storage_unavailable",
                    "Storage unavailable",
                    "Shared vault admission could not complete. No admission was committed.",
                    false,
                    true,
                )
            }
            SharedVaultAdmissionError::Organization(error) => problem(error, &instance),
            SharedVaultAdmissionError::RotationRequired => SyncHttpError::known(
                &instance,
                StatusCode::CONFLICT,
                "sync.rotation_required",
                "Key rotation required",
                "Publish the next key epoch before admitting a member.",
                false,
                false,
            ),
            SharedVaultAdmissionError::QuotaExceeded(limit) => {
                SyncHttpError::from_store(storage::SyncStoreError::QuotaExceeded(limit), &instance)
            }
        })?;
    Ok(cbor_response(response.to_cbor().map_err(|_| {
        SyncHttpError::from_store(storage::SyncStoreError::CommitOutcomeUnknown, &instance)
    })?))
}

pub(super) async fn publish_epoch<A: SyncAuthenticator>(
    State(state): State<SyncHttpState<A>>,
    Path(vault): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> SyncResult<Response> {
    let instance = request_id(&headers);
    let vault = Uuid::from_bytes(parse_uuid(&vault, "vault", &instance)?);
    let signer = state
        .shared_vault_signer
        .as_deref()
        .ok_or_else(|| problem(StoreError::NotFound, &instance))?;
    let (device, expires_at) = state
        .authenticator
        .authenticate_shared_vault(&method, &uri, &headers)
        .await
        .map_err(|error| SyncHttpError::from_auth(error, &instance))?;
    no_query(&uri, &instance)?;
    require_single_cbor_type(&headers, &instance)?;
    let bytes = to_bytes(body, MAX_SYNC_VAULT_EPOCH_BODY_BYTES).await.map_err(|_| {
        SyncHttpError::too_large(&instance, "Shared vault epoch body exceeds its limit.")
    })?;
    let request = SyncPublishVaultEpochRequest::from_cbor(&bytes).map_err(|_| {
        SyncHttpError::invalid(
            &instance,
            "Shared vault epoch publication requires a canonical request.",
        )
    })?;
    let response = state
        .store
        .publish_organization_shared_vault_epoch(&device, expires_at, vault, &request, signer)
        .await
        .map_err(|error| match error {
            SharedVaultEpochError::Organization(StoreError::StorageUnavailable) => {
                SyncHttpError::known(
                    &instance,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "sync.storage_unavailable",
                    "Storage unavailable",
                    "Retry publication with the current vault epoch and roster.",
                    false,
                    true,
                )
            }
            SharedVaultEpochError::Organization(error) => problem(error, &instance),
            SharedVaultEpochError::EpochConflict(current_epoch) => SyncHttpError::from_store(
                storage::SyncStoreError::EpochConflict { current_epoch },
                &instance,
            ),
            SharedVaultEpochError::KeyResponseLimit => {
                SyncHttpError::from_store(storage::SyncStoreError::VaultKeyResponseLimit, &instance)
            }
        })?;
    Ok(cbor_response(response.to_cbor().map_err(|_| {
        SyncHttpError::from_store(storage::SyncStoreError::CommitOutcomeUnknown, &instance)
    })?))
}

fn require_single_cbor_type(headers: &HeaderMap, instance: &str) -> SyncResult<()> {
    let mut content_types = headers.get_all(header::CONTENT_TYPE).iter();
    if content_types.next().is_none_or(|value| value.as_bytes() != b"application/cbor")
        || content_types.next().is_some()
    {
        return Err(SyncHttpError::invalid(
            instance,
            "Shared vault writes require one application/cbor Content-Type.",
        ));
    }
    Ok(())
}

pub(super) async fn read_keys(
    store: &SyncBackend,
    device: &CurrentPrincipal,
    expires_at: u64,
    vault: Uuid,
    instance: &str,
) -> SyncResult<Option<Response>> {
    let delivery = match store.read_organization_shared_vault_keys(device, expires_at, vault).await
    {
        Ok(delivery) => delivery,
        Err(StoreError::NotFound) => return Ok(None),
        Err(error) => return Err(problem(error, instance)),
    };
    let body = delivery.to_cbor().map_err(|_| SyncHttpError::invalid_stored_response(instance))?;
    Ok(Some(cbor_response(body)))
}

pub(super) async fn object_author<A: SyncAuthenticator>(
    State(state): State<SyncHttpState<A>>,
    Path((vault, object, sequence)): Path<(String, String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> SyncResult<Response> {
    let instance = request_id(&headers);
    let vault = parse_uuid(&vault, "vault", &instance)?;
    let object = parse_uuid(&object, "object", &instance)?;
    let version = sequence
        .parse::<u64>()
        .ok()
        .filter(|value| *value > 0 && value.to_string() == sequence)
        .ok_or_else(|| {
            SyncHttpError::invalid(&instance, "Sequence must be a canonical positive decimal.")
        })?;
    if uri.path()
        != format!(
            "/sync/v1/vaults/{}/objects/{}/versions/{version}/author",
            Uuid::from_bytes(vault),
            Uuid::from_bytes(object),
        )
    {
        return Err(SyncHttpError::invalid(&instance, "Author proof paths must be canonical."));
    }
    let (device, expires_at) = state
        .authenticator
        .authenticate_shared_vault(&method, &uri, &headers)
        .await
        .map_err(|error| SyncHttpError::from_auth(error, &instance))?;
    require_bodyless(&uri, body, &instance).await?;
    let audit = state
        .shared_vault_signer
        .as_deref()
        .ok_or_else(|| SyncHttpError::invalid_stored_response(&instance))?
        .verification_key();
    let proof = state
        .store
        .read_shared_object_author(
            vault,
            object,
            version,
            storage::SharedVaultAccess { device: &device, expires_at },
            &audit,
            state.read_body_limits.0,
        )
        .await
        .map_err(|error| SyncHttpError::from_store(error, &instance))?;
    Ok(cbor_response(
        proof.to_cbor().map_err(|_| SyncHttpError::invalid_stored_response(&instance))?,
    ))
}

pub(super) async fn recipient_roster<A: SyncAuthenticator>(
    State(state): State<SyncHttpState<A>>,
    Path(vault): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> SyncResult<Response> {
    let instance = request_id(&headers);
    let vault = Uuid::from_bytes(parse_uuid(&vault, "vault", &instance)?);
    let (device, expires_at) = state
        .authenticator
        .authenticate_shared_vault(&method, &uri, &headers)
        .await
        .map_err(|error| SyncHttpError::from_auth(error, &instance))?;
    require_bodyless(&uri, body, &instance).await?;
    let roster = state
        .store
        .shared_vault_recipient_roster(&device, expires_at, vault)
        .await
        .map_err(|error| problem(error, &instance))?;
    Ok(cbor_response(
        roster.to_cbor().map_err(|_| SyncHttpError::invalid_stored_response(&instance))?,
    ))
}

pub(super) async fn recipient<A: SyncAuthenticator>(
    State(state): State<SyncHttpState<A>>,
    Path((vault, membership)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> SyncResult<Response> {
    let instance = request_id(&headers);
    let vault = Uuid::from_bytes(parse_uuid(&vault, "vault", &instance)?);
    let membership = Uuid::from_bytes(parse_uuid(&membership, "membership", &instance)?);
    let (device, expires_at) = state
        .authenticator
        .authenticate_shared_vault(&method, &uri, &headers)
        .await
        .map_err(|error| SyncHttpError::from_auth(error, &instance))?;
    require_bodyless(&uri, body, &instance).await?;
    let recipient = state
        .store
        .shared_vault_recipient(&device, expires_at, vault, membership)
        .await
        .map_err(|error| problem(error, &instance))?;
    Ok(cbor_response(
        recipient.to_cbor().map_err(|_| SyncHttpError::invalid_stored_response(&instance))?,
    ))
}

pub(super) async fn teammate_key_publication<A: SyncAuthenticator>(
    State(state): State<SyncHttpState<A>>,
    Path((organization, membership)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> SyncResult<Response> {
    let instance = request_id(&headers);
    let organization = Uuid::from_bytes(parse_uuid(&organization, "organization", &instance)?);
    let membership = Uuid::from_bytes(parse_uuid(&membership, "membership", &instance)?);
    if uri.path() != format!("/sync/v1/orgs/{organization}/members/{membership}/key-publication") {
        return Err(SyncHttpError::invalid(
            &instance,
            "Key publication paths must use canonical UUIDv7.",
        ));
    }
    let (device, expires_at) = state
        .authenticator
        .authenticate_shared_vault(&method, &uri, &headers)
        .await
        .map_err(|error| SyncHttpError::from_auth(error, &instance))?;
    require_bodyless(&uri, body, &instance).await?;
    let recipient = state
        .store
        .teammate_key_publication(&device, expires_at, organization, membership)
        .await
        .map_err(|error| problem(error, &instance))?;
    Ok(cbor_response(
        recipient.to_cbor().map_err(|_| SyncHttpError::invalid_stored_response(&instance))?,
    ))
}

fn no_query(uri: &Uri, instance: &str) -> SyncResult<()> {
    if uri.query().is_some() {
        return Err(SyncHttpError::invalid(
            instance,
            "Shared vault requests do not accept a query.",
        ));
    }
    Ok(())
}

pub(super) async fn require_bodyless(uri: &Uri, body: Body, instance: &str) -> SyncResult<()> {
    no_query(uri, instance)?;
    to_bytes(body, 0)
        .await
        .map_err(|_| SyncHttpError::invalid(instance, "Vault reads do not accept a body."))?;
    Ok(())
}

pub(super) fn problem(error: StoreError, instance: &str) -> Box<SyncHttpError> {
    match error {
        StoreError::NotFound => {
            SyncHttpError::from_store(storage::SyncStoreError::VaultNotFound, instance)
        }
        StoreError::CommitOutcomeUnknown => {
            SyncHttpError::from_store(storage::SyncStoreError::CommitOutcomeUnknown, instance)
        }
        StoreError::InvalidRequest => {
            SyncHttpError::invalid(instance, "The Shared vault request is invalid.")
        }
        StoreError::AuthenticationRequired => SyncHttpError::known(
            instance,
            StatusCode::UNAUTHORIZED,
            "auth.authentication_required",
            "Authentication required",
            "The request requires a current native Device. Authenticate again.",
            false,
            false,
        ),
        StoreError::PermissionDenied => SyncHttpError::known(
            instance,
            StatusCode::FORBIDDEN,
            "policy.denied",
            "Access denied",
            "The current Device is not authorized for this Shared vault operation.",
            false,
            false,
        ),
        StoreError::Conflict => SyncHttpError::known(
            instance,
            StatusCode::CONFLICT,
            "sync.conflict",
            "Shared vault request conflicts",
            "No data changed. Review the selected vault and Account key publication before trying again.",
            false,
            false,
        ),
        _ => SyncHttpError::from_store(storage::SyncStoreError::AuthorizationUnavailable, instance),
    }
}
