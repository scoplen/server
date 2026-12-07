// SPDX-License-Identifier: AGPL-3.0-only
//! Exact Auth installation verification and live Host decisions.

use std::collections::HashSet;

use reqwest::{Client, RequestBuilder, StatusCode, Url, header};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::{Uuid, Variant};
use zeroize::Zeroizing;

const CHECK_PERMISSION: &str = "auth.authz:check";
const HOST_PERMISSION: &str = "scoplen.ssh:issue_certificate";
const RESPONSE_LIMIT: usize = 65_536;
const INVALID_DECISION: &str = "the Auth server plane returned an invalid decision.";

pub const MAX_GOVERNED_HOSTS: usize = 100;

/// Stable failure class with a fixed, credential-free diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GovernanceError {
    Denied(&'static str),
    Unavailable(&'static str),
}

impl GovernanceError {
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Denied(message) | Self::Unavailable(message) => message,
        }
    }
}

#[derive(Deserialize)]
struct KeyIdentity {
    application_id: String,
    client_id: String,
    grants: Vec<String>,
    restrict_to: Vec<Restriction>,
    allow_subject_assertion: bool,
}

#[derive(Deserialize)]
struct Restriction {
    space_id: String,
    include_descendants: bool,
}

#[derive(Deserialize)]
struct Installation {
    id: String,
    application_id: String,
    space_id: String,
    scope: String,
    status: String,
    anchor_group_id: Option<String>,
    approved_permissions: Vec<String>,
}

#[derive(Deserialize)]
struct Envelope<T> {
    data: T,
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct CheckResult {
    decision: String,
    decision_id: String,
    deny_code: Option<String>,
}

/// Exact application and installation verified through the server plane.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InstallationBinding {
    pub application_id: String,
    pub installation_id: String,
    pub space_id: String,
}

/// One decision reference in the same order as the approved Host inputs.
#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct HostDecision {
    pub host_id: Uuid,
    pub decision_id: String,
}

/// A scoped API key and its fixed server-plane origin.
/// The caller supplies its own trusted, HTTPS-only, redirect-free transport.
pub struct GovernanceClient {
    client: Client,
    origin: String,
    authorization: header::HeaderValue,
}

/// A verified installation. Each call makes a new online authorization request.
pub struct VerifiedGovernance<'a> {
    client: &'a GovernanceClient,
    binding: InstallationBinding,
}

/// Validate an Auth resource identifier without accepting aliases.
#[must_use]
pub fn valid_auth_identifier(value: &str, prefix: &str) -> bool {
    value.len() <= 128
        && value.strip_prefix(prefix).is_some_and(|suffix| {
            !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
        })
}

/// Validate the exact canonical HTTPS origin before doing any network work.
///
/// # Errors
/// Rejects paths, credentials, fragments and noncanonical origins.
pub fn validate_origin(origin: &str) -> Result<(), &'static str> {
    let url = Url::parse(origin).map_err(|_| "provide the exact HTTPS server-plane origin.")?;
    if url.scheme() != "https" || url.origin().ascii_serialization() != origin {
        return Err("provide the exact HTTPS server-plane origin without a path or credentials.");
    }
    Ok(())
}

impl GovernanceClient {
    /// Keep a dedicated credential for this exact origin.
    ///
    /// # Errors
    /// Rejects an invalid origin or credential before doing any network work.
    pub fn new(client: Client, origin: &str, credential: &str) -> Result<Self, &'static str> {
        const INVALID: &str = "provide one dedicated application API key.";
        validate_origin(origin)?;
        let (prefix, key) = credential.split_once('.').ok_or(INVALID)?;
        let valid = |value: &str| {
            !value.is_empty()
                && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        };
        if credential.len() > 1_024
            || !prefix.strip_prefix("ply_sk_").is_some_and(valid)
            || !valid(key)
        {
            return Err(INVALID);
        }
        let header = Zeroizing::new(format!("Bearer {credential}"));
        let mut authorization = header::HeaderValue::from_str(&header).map_err(|_| INVALID)?;
        authorization.set_sensitive(true);
        Ok(Self { client, origin: origin.to_owned(), authorization })
    }

    /// Resolve the key's exact reviewed client and current Space installation.
    ///
    /// # Errors
    /// Rejects a mismatched client, excess key scope, or inactive or ambiguous installation.
    pub async fn verify(
        &self,
        client_id: &str,
        space_id: &str,
    ) -> Result<VerifiedGovernance<'_>, GovernanceError> {
        use GovernanceError::Denied;
        if !valid_auth_identifier(space_id, "spc_") || client_id.is_empty() || client_id.len() > 512
        {
            return Err(Denied(
                "provide the exact selected Space ID and the reviewed OIDC client ID.",
            ));
        }
        let key: Envelope<KeyIdentity> =
            self.exchange(self.client.get(self.endpoint("key"))).await?;
        if key.next_cursor.is_some()
            || key.data.client_id != client_id
            || !valid_auth_identifier(&key.data.application_id, "app_")
        {
            return Err(Denied("the API key does not belong to the reviewed OIDC application."));
        }
        if !key.data.allow_subject_assertion || key.data.grants.as_slice() != [CHECK_PERMISSION] {
            return Err(Denied(
                "use a dedicated API key with by-ID assertions and only auth.authz:check.",
            ));
        }
        let [restriction] = key.data.restrict_to.as_slice() else {
            return Err(Denied("restrict the API key to exactly the selected Space."));
        };
        if restriction.space_id != space_id || restriction.include_descendants {
            return Err(Denied("restrict the API key to the selected Space without descendants."));
        }

        let page: Envelope<Vec<Installation>> =
            self.exchange(self.client.get(self.endpoint("installations?limit=100"))).await?;
        if page.next_cursor.is_some() {
            return Err(Denied("the provider did not return a complete installation result."));
        }
        let [installation] = page.data.as_slice() else {
            return Err(Denied(
                "the provider must report one current installation in the selected Space.",
            ));
        };
        if !valid_auth_identifier(&installation.id, "ins_")
            || installation.application_id != key.data.application_id
            || installation.space_id != space_id
            || installation.status != "active"
            || installation.scope != "space"
            || installation.anchor_group_id.as_deref().is_some_and(|anchor| !anchor.is_empty())
            || !installation.approved_permissions.iter().any(|grant| grant == CHECK_PERMISSION)
        {
            return Err(Denied(
                "the installation does not approve authorization checks in the selected Space.",
            ));
        }
        Ok(VerifiedGovernance {
            client: self,
            binding: InstallationBinding {
                application_id: key.data.application_id,
                installation_id: installation.id.clone(),
                space_id: installation.space_id.clone(),
            },
        })
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}/server/v1/{path}", self.origin)
    }

    async fn exchange<T: DeserializeOwned>(
        &self,
        request: RequestBuilder,
    ) -> Result<Envelope<T>, GovernanceError> {
        use GovernanceError::{Denied, Unavailable};
        const REFUSED: &str =
            "the Auth server plane did not accept the check; verify its origin and API key.";
        const OVERSIZE: &str = "the governance response exceeds 64 KiB.";
        let mut response = request
            .header(header::ACCEPT, "application/json")
            .header(header::ACCEPT_ENCODING, "identity")
            .header(header::AUTHORIZATION, self.authorization.clone())
            .send()
            .await
            .map_err(|_| Unavailable(REFUSED))?;
        if response.status().is_server_error() || response.status() == StatusCode::TOO_MANY_REQUESTS
        {
            return Err(Unavailable(REFUSED));
        }
        if response.status() != StatusCode::OK {
            return Err(Denied(REFUSED));
        }
        let headers = response.headers();
        if headers.get_all(header::CONTENT_TYPE).iter().count() != 1
            || !headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split(';').next())
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
            || headers.get_all(header::CONTENT_ENCODING).iter().count() > 1
            || headers.get(header::CONTENT_ENCODING).is_some_and(|value| value != "identity")
        {
            return Err(Unavailable("the Auth server plane did not return application/json."));
        }
        if response.content_length().is_some_and(|length| length > RESPONSE_LIMIT as u64) {
            return Err(Unavailable(OVERSIZE));
        }
        let mut body = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(|_| Unavailable(REFUSED))? {
            if chunk.len() > RESPONSE_LIMIT - body.len() {
                return Err(Unavailable(OVERSIZE));
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body)
            .map_err(|_| Unavailable("the Auth server plane returned an invalid response."))
    }
}

impl VerifiedGovernance<'_> {
    #[must_use]
    pub const fn binding(&self) -> &InstallationBinding {
        &self.binding
    }

    /// Check an ordered set of distinct Host UUIDs for a verified human account.
    ///
    /// # Errors
    /// Rejects an invalid account or target list, or any unavailable or denied decision.
    pub async fn check_hosts(
        &self,
        subject: &str,
        hosts: &[Uuid],
    ) -> Result<Vec<HostDecision>, GovernanceError> {
        use GovernanceError::{Denied, Unavailable};
        if !valid_auth_identifier(subject, "usr_") {
            return Err(Denied("provide a verified human account ID."));
        }
        let mut seen = HashSet::new();
        if hosts.is_empty()
            || hosts.len() > MAX_GOVERNED_HOSTS
            || hosts.iter().any(|host| {
                host.get_version_num() != 7
                    || host.get_variant() != Variant::RFC4122
                    || !seen.insert(*host)
            })
        {
            return Err(Denied("provide 1 to 100 distinct canonical Host UUIDv7 identifiers."));
        }
        let item = |host: &Uuid| {
            serde_json::json!({
                "subject": {"user_id": subject}, "action": HOST_PERMISSION,
                "resource": {"type": "scoplen_host", "id": host.to_string(), "space_id": self.binding.space_id},
            })
        };
        let decisions = if let [host] = hosts {
            let response: Envelope<CheckResult> = self.post("authz/check", &item(host)).await?;
            if response.next_cursor.is_some() {
                return Err(Unavailable(INVALID_DECISION));
            }
            vec![response.data]
        } else {
            let requests = hosts.iter().map(item).collect::<Vec<_>>();
            let response: Envelope<Vec<CheckResult>> =
                self.post("authz/batch-check", &serde_json::json!({"requests": requests})).await?;
            if response.next_cursor.is_some() || response.data.len() != hosts.len() {
                return Err(Unavailable(INVALID_DECISION));
            }
            response.data
        };
        let mut identifiers = HashSet::new();
        hosts
            .iter()
            .copied()
            .zip(decisions)
            .map(|(host_id, result)| match result.decision.as_str() {
                "allow"
                    if result.deny_code.is_none()
                        && valid_auth_identifier(&result.decision_id, "dec_")
                        && identifiers.insert(result.decision_id.clone()) =>
                {
                    Ok(HostDecision { host_id, decision_id: result.decision_id })
                }
                "deny" => Err(Denied("Auth denied the reviewed Host decision.")),
                _ => Err(Unavailable(INVALID_DECISION)),
            })
            .collect()
    }

    async fn post<T: DeserializeOwned>(
        &self,
        endpoint: &str,
        body: &serde_json::Value,
    ) -> Result<Envelope<T>, GovernanceError> {
        self.client
            .exchange(
                self.client
                    .client
                    .post(self.client.endpoint(endpoint))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(body.to_string()),
            )
            .await
    }
}
