// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only preflight of the delegated application credential and selected Auth Space.

use std::{
    io::{self, IsTerminal as _, Read as _},
    path::Path,
};

use reqwest::{RequestBuilder, StatusCode, Url, header};
use serde::{Deserialize, de::DeserializeOwned};
use uuid::{Uuid, Variant};
use zeroize::Zeroizing;

use crate::diagnostic_http::{diagnostic_client, read_body, request_failure};

const CHECK_PERMISSION: &str = "auth.authz:check";
const HOST_PERMISSION: &str = "scoplen.ssh:issue_certificate";
const INPUT_LIMIT: usize = 1_024;
const RESPONSE_LIMIT: usize = 65_536;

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

pub(super) async fn check(
    origin: &str,
    client_id: &str,
    space_id: &str,
    probe_host: Option<&str>,
    ca: Option<&Path>,
) -> Result<String, &'static str> {
    let url = Url::parse(origin).map_err(|_| "provide the exact HTTPS server-plane origin.")?;
    if url.scheme() != "https" || url.origin().ascii_serialization() != origin {
        return Err("provide the exact HTTPS server-plane origin without a path or credentials.");
    }
    if !valid_id(space_id, "spc_") || client_id.is_empty() || client_id.len() > 512 {
        return Err("provide the exact selected Space ID and the reviewed OIDC client ID.");
    }
    if probe_host.is_some_and(|value| {
        Uuid::parse_str(value).map_or(true, |id| {
            id.get_version_num() != 7
                || id.get_variant() != Variant::RFC4122
                || id.to_string() != value
        })
    }) {
        return Err("provide the reviewed Host ID as a canonical lowercase UUIDv7.");
    }
    let client = diagnostic_client(ca)?;
    let (authorization, subject) = read_input(probe_host.is_some())?;

    let key: Envelope<KeyIdentity> =
        exchange(client.get(format!("{origin}/server/v1/key")), &authorization).await?;
    if key.data.client_id != client_id || !valid_id(&key.data.application_id, "app_") {
        return Err("the API key does not belong to the reviewed OIDC application.");
    }
    if !key.data.allow_subject_assertion || key.data.grants.as_slice() != [CHECK_PERMISSION] {
        return Err("use a dedicated API key with by-ID assertions and only auth.authz:check.");
    }
    let [restriction] = key.data.restrict_to.as_slice() else {
        return Err("restrict the API key to exactly the selected Space.");
    };
    if restriction.space_id != space_id || restriction.include_descendants {
        return Err("restrict the API key to the selected Space without descendants.");
    }

    let page: Envelope<Vec<Installation>> =
        exchange(client.get(format!("{origin}/server/v1/installations?limit=100")), &authorization)
            .await?;
    if page.next_cursor.is_some() {
        return Err("the provider did not return a complete installation result.");
    }
    let [installation] = page.data.as_slice() else {
        return Err("the provider must report one current installation in the selected Space.");
    };
    if !valid_id(&installation.id, "ins_")
        || installation.application_id != key.data.application_id
        || installation.space_id != space_id
        || installation.status != "active"
        || installation.scope != "space"
        || installation.anchor_group_id.as_deref().is_some_and(|anchor| !anchor.is_empty())
        || !installation.approved_permissions.iter().any(|grant| grant == CHECK_PERMISSION)
    {
        return Err(
            "the installation does not approve authorization checks in the selected Space.",
        );
    }
    let mut report = serde_json::json!({
        "application_id": key.data.application_id,
        "installation_id": installation.id,
        "space_id": installation.space_id,
    });
    if let Some(host) = probe_host {
        let decision_id = probe_host_decision(
            client.post(format!("{origin}/server/v1/authz/check")),
            &authorization,
            subject.as_str(),
            host,
            space_id,
        )
        .await?;
        report["decision_id"] = decision_id.into();
    }
    Ok(format!("{report:#}"))
}

async fn probe_host_decision(
    request: RequestBuilder,
    authorization: &header::HeaderValue,
    subject: &str,
    host: &str,
    space: &str,
) -> Result<String, &'static str> {
    const INVALID: &str = "the Auth server plane returned an invalid decision.";
    let payload = serde_json::json!({
        "subject": {"user_id": subject},
        "action": HOST_PERMISSION,
        "resource": {"type": "scoplen_host", "id": host, "space_id": space},
    });
    let response: Envelope<CheckResult> = exchange(
        request.header(header::CONTENT_TYPE, "application/json").body(payload.to_string()),
        authorization,
    )
    .await?;
    let decision = response.data;
    if !valid_id(&decision.decision_id, "dec_") || response.next_cursor.is_some() {
        return Err(INVALID);
    }
    match decision.decision.as_str() {
        "allow" if decision.deny_code.is_none() => Ok(decision.decision_id),
        "deny" => Err("Auth denied the reviewed Host decision."),
        _ => Err(INVALID),
    }
}

fn valid_id(value: &str, prefix: &str) -> bool {
    value.len() <= 128
        && value.strip_prefix(prefix).is_some_and(|suffix| {
            !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
        })
}

fn read_input(probe: bool) -> Result<(header::HeaderValue, Zeroizing<String>), &'static str> {
    let invalid = if probe {
        "pipe the dedicated application API key and verified human account ID on separate input lines."
    } else {
        "pipe one dedicated application API key to standard input."
    };
    let input = io::stdin();
    if input.is_terminal() {
        return Err(invalid);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    input.take((INPUT_LIMIT + 1) as u64).read_to_end(&mut bytes).map_err(|_| invalid)?;
    if bytes.len() > INPUT_LIMIT {
        return Err(invalid);
    }
    let input = std::str::from_utf8(&bytes).map_err(|_| invalid)?;
    let (key, subject) = if probe {
        let mut lines = input.lines();
        let key = lines.next().ok_or(invalid)?;
        let subject = lines.next().filter(|line| valid_id(line, "usr_")).ok_or(invalid)?;
        if lines.next().is_some() {
            return Err(invalid);
        }
        (key, subject)
    } else {
        (input.trim_ascii(), "")
    };
    let (prefix, secret) = key.split_once('.').ok_or(invalid)?;
    let valid_segment = |value: &str| {
        !value.is_empty()
            && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
    };
    if !prefix.strip_prefix("ply_sk_").is_some_and(valid_segment) || !valid_segment(secret) {
        return Err(invalid);
    }
    let value = Zeroizing::new(format!("Bearer {key}"));
    let mut authorization = header::HeaderValue::from_str(&value).map_err(|_| invalid)?;
    authorization.set_sensitive(true);
    Ok((authorization, Zeroizing::new(subject.to_owned())))
}

async fn exchange<T: DeserializeOwned>(
    request: RequestBuilder,
    authorization: &header::HeaderValue,
) -> Result<Envelope<T>, &'static str> {
    let response = request
        .header(header::ACCEPT, "application/json")
        .header(header::ACCEPT_ENCODING, "identity")
        .header(header::AUTHORIZATION, authorization.clone())
        .send()
        .await
        .map_err(|error| request_failure(&error))?;
    if response.status() != StatusCode::OK {
        return Err(
            "the Auth server plane did not accept the check; verify its origin and API key.",
        );
    }
    if response.headers().get_all(header::CONTENT_TYPE).iter().count() != 1
        || !response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
        || response
            .headers()
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .any(|value| value != "identity")
    {
        return Err("the Auth server plane did not return application/json.");
    }
    let bytes = Zeroizing::new(
        read_body(response, RESPONSE_LIMIT, "the governance preflight response exceeds 64 KiB.")
            .await?,
    );
    serde_json::from_slice(&bytes)
        .map_err(|_| "the Auth server plane returned an invalid preflight response.")
}
