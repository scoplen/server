// SPDX-License-Identifier: AGPL-3.0-only

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use data_encoding::BASE32_NOPAD;
use ring::hmac;
use serde_json::Value;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::*;

#[derive(Deserialize)]
pub(super) struct BindingAdmin {
    principal_origin: String,
    pub(super) sqlite: BindingTarget,
    #[cfg(feature = "postgres-integration")]
    pub(super) postgres: BindingTarget,
}

#[derive(Deserialize)]
pub(super) struct BindingTarget {
    member_id: String,
    user_id: String,
    admin_member_id: String,
    admin_login: LoginFixture,
    totp_secret: String,
}

impl Drop for BindingTarget {
    fn drop(&mut self) {
        self.totp_secret.zeroize();
    }
}

pub(super) enum Change {
    Bind,
    Revoke,
}

pub(super) struct BindingSession<'a> {
    client: Client,
    origin: url::Url,
    space: &'a str,
    target: &'a BindingTarget,
    refresh_token: Zeroizing<String>,
}

fn checked_id(id: &str) -> &str {
    assert!(!id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
    id
}

fn with_json(request: reqwest::RequestBuilder, body: &Value) -> reqwest::RequestBuilder {
    request.header(header::CONTENT_TYPE, "application/json").body(body.to_string())
}

async fn send(request: reqwest::RequestBuilder) -> Value {
    let response = request.send().await.expect("reach the local Auth principal plane");
    assert_eq!(response.status(), reqwest::StatusCode::OK, "Auth principal operation");
    let bytes = response.bytes().await.expect("read the Auth response");
    let mut envelope: Value = serde_json::from_slice(&bytes).expect("Auth JSON response");
    envelope["data"].take()
}

fn take_token(token: &mut Value) -> Zeroizing<String> {
    let Value::String(value) = token.take() else { panic!("missing administrator session token") };
    assert!(!value.is_empty(), "empty administrator token");
    Zeroizing::new(value)
}

async fn next_totp(secret: &str) -> String {
    // Sign-in and each operation consume a step. Start only after a new one is available.
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let next = (elapsed.as_secs() / 30 + 1) * 30;
    let delay = Duration::from_secs(next).checked_sub(elapsed).expect("next TOTP period");
    tokio::time::sleep(delay).await;
    let counter = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() / 30;
    let secret = Zeroizing::new(
        BASE32_NOPAD
            .decode(secret.trim_end_matches('=').as_bytes())
            .expect("test administrator TOTP secret"),
    );
    let signature = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret),
        &counter.to_be_bytes(),
    );
    let digest = signature.as_ref();
    let offset = usize::from(digest[19] & 15);
    let code = (u32::from_be_bytes(digest[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff)
        % 1_000_000;
    format!("{code:06}")
}

impl BindingAdmin {
    pub(super) async fn sign_in<'a>(
        &self,
        issuer: &DeployedIssuer,
        space: &'a str,
        target: &'a BindingTarget,
    ) -> BindingSession<'a> {
        let origin = url::Url::parse(&self.principal_origin).expect("test principal origin");
        assert!(origin.scheme() == "https" && origin.host_str() == Some("localhost"));
        let canonical_origin = origin.origin().ascii_serialization();
        // A malformed fixture URL may include credentials; keep it out of assertion output.
        assert!(self.principal_origin.eq(&canonical_origin), "expected a canonical origin");
        assert_eq!(url::Url::parse(&issuer.issuer).unwrap().host_str(), origin.host_str());
        for id in [space, &target.member_id, &target.user_id, &target.admin_member_id] {
            checked_id(id);
        }
        let client = issuer.https_client();
        let sign_in = format!("{origin}v1/auth/sign-in");
        let attempt = send(with_json(
            client.post(&sign_in),
            &json!({"email":target.admin_login.email,"method":"password","space_id":space}),
        ))
        .await;
        assert_eq!(attempt["next_step"], "password");
        let id = checked_id(attempt["attempt_id"].as_str().expect("sign-in attempt"));
        let complete = format!("{sign_in}/{id}");
        let password = send(with_json(
            client.post(&complete),
            &json!({"password":target.admin_login.password}),
        ))
        .await;
        assert_eq!(password["next_step"], "totp");
        let code = next_totp(&target.totp_secret).await;
        let mut account = send(with_json(client.post(complete), &json!({"mfa_code":code}))).await;
        let refresh_token = take_token(&mut account["tokens"]["refresh_token"]);
        drop(take_token(&mut account["tokens"]["access_token"]));
        BindingSession { client, origin, space, target, refresh_token }
    }
}

impl BindingSession<'_> {
    pub(super) async fn change(&mut self, change: Change) {
        let Self { client, origin, space, target, refresh_token } = self;
        let users = format!("{origin}v1/spaces/{space}/members/{}/users", target.member_id);
        let mut proof =
            json!({"space_id": space, "member_id": target.member_id, "user_id": target.user_id});
        let (operation, mutation) = match change {
            Change::Bind => {
                let expires = (OffsetDateTime::now_utc() + time::Duration::hours(1))
                    .replace_nanosecond(0)
                    .unwrap()
                    .format(&Rfc3339)
                    .unwrap();
                proof["expires_at"] = json!(expires);
                (
                    "members.bindings.create",
                    with_json(
                        client.post(&users),
                        &json!({"user_id": target.user_id, "expires_at": expires}),
                    ),
                )
            }
            Change::Revoke => {
                ("members.bindings.revoke", client.delete(format!("{users}/{}", target.user_id)))
            }
        };

        let code = next_totp(&target.totp_secret).await;
        // Refresh after the wait, consume each credential once and retain the returned family member.
        let mut tokens = send(with_json(
            client.post(format!("{origin}v1/auth/refresh")),
            &json!({"refresh_token":refresh_token.as_str(),"member_id":target.admin_member_id}),
        ))
        .await;
        *refresh_token = take_token(&mut tokens["refresh_token"]);
        let access = take_token(&mut tokens["access_token"]);
        let step = with_json(
            client.post(format!("{origin}v1/auth/step-up")).bearer_auth(access.as_str()),
            &json!({"operation":operation, "mfa_code":code, "request":proof}),
        );
        assert_eq!(send(step).await["accepted"], true);
        assert_eq!(send(mutation.bearer_auth(access.as_str())).await["accepted"], true);

        let rows = send(client.get(users).bearer_auth(access.as_str())).await;
        let row = rows
            .as_array()
            .expect("binding list")
            .iter()
            .find(|row| row["user_id"] == target.user_id)
            .expect("tested binding");
        match change {
            Change::Bind => {
                assert_eq!(row["status"], "active");
                let returned =
                    OffsetDateTime::parse(row["expires_at"].as_str().unwrap(), &Rfc3339).unwrap();
                assert_eq!(
                    returned,
                    OffsetDateTime::parse(proof["expires_at"].as_str().unwrap(), &Rfc3339).unwrap()
                );
            }
            Change::Revoke => {
                assert_eq!(row["status"], "revoked");
                let signed_out = send(with_json(
                    client.post(format!("{origin}v1/auth/sign-out")).bearer_auth(access.as_str()),
                    &json!({}),
                ))
                .await;
                assert_eq!(signed_out["revoked"], true);
                refresh_token.zeroize();
            }
        }
    }
}
