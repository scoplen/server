// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use axum::{Extension, extract::ConnectInfo};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use scoplen_api::{
    account_admission::AccountRegistrationPayload,
    organization::{OrganizationCreateRequest, OrganizationResource},
    sync::{
        SyncAckRequest, SyncAddVaultMemberRequest, SyncAddVaultMemberResponse, SyncChangesResponse,
        SyncCreateVaultRequest, SyncCreateVaultResponse, SyncPublishVaultEpochRequest,
        SyncPublishVaultEpochResponse, SyncSharedObjectAuthor, SyncSharedVaultKeyDelivery,
        SyncVaultEpochWrap, SyncVaultKey, SyncVaultRecipient, SyncVaultRecipientsResponse,
        SyncVersionsResponse, VaultKind,
    },
    team::{
        TeamAcceptanceReceipt, TeamInvitationAcceptRequest, TeamInvitationCreateRequest,
        TeamInvitationResource, TeamMemberResource, TeamMemberStatus, TeamMemberUpdateRequest,
        TeamRole,
    },
};
use scoplen_crypto::{
    AccountKemKeyPair, AccountKemKeyWrap, PasswordArkWrap, PasswordBootstrapContext,
    PasswordSecrets, SecretBytes, SecretVec, SharedObjectAuthorityContext,
    SharedVaultAuthorityContext, SharedVaultKeyWrap, SharedVaultWrapContext,
    SharedVaultWrapOperation, SharedVaultWrapParty, TeamInvitationPassword, VaultKey,
    safety_number,
};
use scoplen_store::kms::{AuditCheckpointSigner as _, LocalAuditSigner};
use scoplen_store::organizations::OrganizationStoreError;
use scoplen_store::sync::VERSION_RETENTION_DAYS;
use scoplen_sync::http::shared_vault_candidate_router;

const CREATE: &str = "/sync/v1/vaults";
const RECIPIENT_PASSWORD: &str = "named test recipient password";

struct SharedVaultHttps {
    address: SocketAddr,
    certificate_pem: String,
    client: reqwest::Client,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for SharedVaultHttps {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl SharedVaultHttps {
    async fn start(app: axum::Router) -> Self {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["example.com".into()]).expect("team test CA");
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("TLS protocols")
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .expect("team listener certificate");
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("team HTTPS listener");
        let address = listener.local_addr().expect("team HTTPS address");
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(15))
            .add_root_certificate(
                reqwest::Certificate::from_der(cert.der().as_ref()).expect("trust team test CA"),
            )
            .resolve("example.com", address)
            .build()
            .expect("team HTTPS client");
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (tcp, peer) = accepted.expect("accept team HTTPS");
                        let app = app.clone().layer(Extension(ConnectInfo(peer)));
                        let acceptor = acceptor.clone();
                        connections.spawn(async move {
                            let tls = acceptor.accept(tcp).await.expect("verified TLS handshake");
                            let _ = crate::runtime::serve_tls_io(tls, app, false).await;
                        });
                    }
                    Some(result) = connections.join_next() => result.expect("team HTTPS request"),
                }
            }
        });
        Self { address, certificate_pem: cert.pem(), client, task }
    }

    async fn team_request(
        &self,
        token: &str,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &[(&str, &str)],
        expected: u16,
    ) -> Vec<u8> {
        let proof = proof(method, path, token);
        let authorization = format!("DPoP {token}");
        let mut request_headers = vec![
            ("Authorization", authorization.as_str()),
            ("DPoP", proof.as_str()),
            ("Origin", ORIGIN),
            ("Content-Type", "application/json"),
        ];
        request_headers.extend_from_slice(headers);
        let response = self.send(method, path, body, &request_headers).await;
        assert_eq!(response.status, expected, "{method} {path}");
        response.body
    }

    async fn device_request(&self, token: &str, method: &str, path: &str, body: &[u8]) -> Reply {
        let authorization = format!("DPoP {token}");
        let proof = proof(method, path.split('?').next().expect("path"), token);
        self.send(
            method,
            path,
            body,
            &[
                ("Authorization", &authorization),
                ("DPoP", &proof),
                ("Content-Type", "application/cbor"),
            ],
        )
        .await
    }

    async fn issue_token(&self, device: Uuid) -> String {
        issue_token_via(device, async |path, body| {
            self.send("POST", path, body, &[("Content-Type", "application/json")]).await
        })
        .await
    }

    async fn send(&self, method: &str, path: &str, body: &[u8], headers: &[(&str, &str)]) -> Reply {
        let mut request = self.client.request(
            method.parse().expect("request method"),
            format!("{ORIGIN}:{}{path}", self.address.port()),
        );
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        if !body.is_empty() {
            request = request.body(body.to_vec());
        }
        let response = request.send().await.expect("verified HTTPS response");
        let mut headers = String::new();
        for (name, value) in response.headers() {
            writeln!(headers, "{name}: {}", value.to_str().expect("header"))
                .expect("write headers");
        }
        Reply {
            status: response.status().as_u16(),
            headers,
            body: response.bytes().await.expect("HTTPS response body").to_vec(),
        }
    }
}

fn shared_credential(device: Uuid) -> Object {
    let mut object = Object::new(Uuid::now_v7(), ObjectType::CREDENTIAL, 1).expect("credential");
    for (field, value) in [
        (1, cbor::Value::Text("Team test credential".into())),
        (2, cbor::Value::UInt(1)),
        (3, cbor::Value::UInt(1)),
        (4, cbor::Value::Bytes(b"test-only shared password".to_vec())),
    ] {
        object
            .insert(
                FieldPath::field(field).expect("field"),
                FieldEntry::new(value, Hlc::at(1).expect("clock"), device).expect("entry"),
            )
            .expect("credential field");
    }
    object.validate().expect("shareable password Credential");
    object
}

fn shared_write(
    vault: Uuid,
    device: Uuid,
    epoch: u32,
    key: &VaultKey,
    object: &Object,
    base: Option<u64>,
) -> Vec<u8> {
    let payload = ObjectEnvelope::encrypt(vault, epoch, object, key, device, &device_key())
        .expect("encrypt and sign shared Credential")
        .encode()
        .expect("shared envelope");
    SyncWriteBatch {
        writes: vec![SyncWrite { object_id: object.id, base_seq: base, payload, tombstone: false }],
    }
    .to_cbor()
    .expect("object batch")
}

fn signer(directory: &std::path::Path) -> LocalAuditSigner {
    let path = directory.join("fixture-audit.key");
    std::fs::write(&path, "2a".repeat(32)).expect("test audit key");
    LocalAuditSigner::load(path).expect("audit signer")
}

fn named_account(
    username: &str,
    root: &Ed25519SigningKey,
    kem: &AccountKemKeyPair,
) -> AccountRegistrationPayload {
    let mut identity = crate::test_legacy_identity::LegacyIdentity::new(root, &device_key());
    let ark = SecretBytes::new([11; 32]);
    identity.account_kem_public_key = kem.public_key().try_into().expect("Account KEM size");
    identity.key_bundle_update.account_kem_key =
        AccountKemKeyWrap::seal(identity.account_id, &ark, kem)
            .expect("Account KEM wrap")
            .encode()
            .to_vec();
    identity.key_bundle_update.signature =
        root.sign(&identity.key_bundle_update.signature_input().expect("bundle input")).to_vec();
    let secrets = PasswordSecrets::create(
        ORIGIN,
        username,
        SecretVec::new(RECIPIENT_PASSWORD.as_bytes().to_vec()),
    )
    .expect("recipient password artifacts");
    let context = PasswordBootstrapContext::new(
        secrets.context().clone(),
        identity.account_id,
        identity.personal_vault_id,
        &identity.account_signing_public_key,
        &identity.account_kem_public_key,
        1,
    )
    .expect("bound Account context");
    AccountRegistrationPayload {
        operation_id: Uuid::now_v7(),
        origin: ORIGIN.into(),
        username: username.into(),
        account_id: identity.account_id,
        personal_vault_id: identity.personal_vault_id,
        device_id: identity.device_certificate.device_id,
        account_signing_public_key: identity.account_signing_public_key,
        account_kem_public_key: identity.account_kem_public_key,
        password_salt: *secrets.context().salt(),
        verifier: *secrets.verifier().as_bytes(),
        password_ark: PasswordArkWrap::seal(&secrets, &context, &ark)
            .expect("bound password wrap")
            .encode(),
        device_certificate: identity.device_certificate.encode().expect("signed Device"),
        key_bundle: identity.key_bundle_update.to_cbor().expect("signed bundle"),
        personal_wrapped_key: identity
            .wrapped_personal_vault_key
            .try_into()
            .expect("Personal wrap"),
    }
}

fn epoch_request(
    epoch: u32,
    recipients: &[SharedVaultWrapContext],
    key: &VaultKey,
) -> SyncPublishVaultEpochRequest {
    let mut wrapped_keys = recipients
        .iter()
        .map(|original| {
            let context = SharedVaultWrapContext {
                operation: SharedVaultWrapOperation::PublishEpoch,
                epoch,
                ..*original
            };
            let wrap =
                SharedVaultKeyWrap::seal(&context, &account_key(), key).expect("signed epoch wrap");
            SyncVaultEpochWrap {
                account_id: context.recipient.account,
                membership_id: context.recipient.membership,
                recipient_key_revision: context.recipient.revision,
                wrapped_vault_key: wrap.encode().to_vec(),
            }
        })
        .collect::<Vec<_>>();
    wrapped_keys.sort_by_key(|entry| entry.account_id);
    SyncPublishVaultEpochRequest { epoch: u64::from(epoch), wrapped_keys }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Departure {
    Recipient,
    LastVaultAdmin,
}

// Coordinate with an independent, explicitly invoked consumer of the public wire.
struct LiveReader {
    directory: PathBuf,
    case: String,
}

impl LiveReader {
    async fn begin(
        server: &SharedVaultHttps,
        storage_backend: &str,
        departure: Departure,
        author: &SharedVaultWrapContext,
        recipient: &AccountRegistrationPayload,
        audit_key: &[u8; 32],
        object: Uuid,
    ) -> Option<Self> {
        let directory = std::env::var_os("SCOPLEN_LIVE_SHARED_VAULT_DIR").map(PathBuf::from)?;
        let change = if departure == Departure::LastVaultAdmin { "writer" } else { "reader" };
        let case = format!("{}-{change}", storage_backend.to_ascii_lowercase());
        let fixture = Self { directory, case };
        let mut audit = String::with_capacity(64);
        for octet in audit_key {
            write!(audit, "{octet:02x}").expect("audit fingerprint");
        }
        let writer = author.author;
        let writer_kem = &author.recipient_kem_key;
        let number = safety_number(
            writer.account,
            &writer.signing_key,
            writer_kem,
            recipient.account_id,
            &recipient.account_signing_public_key,
            &recipient.account_kem_public_key,
        );
        let manifest = serde_json::json!({
            "disposable": true, "loopback": server.address, "certificate_pem": server.certificate_pem,
            "username": recipient.username, "password": RECIPIENT_PASSWORD, "account": recipient.account_id,
            "organization": author.organization, "vault": author.vault, "object": object,
            "writer": writer.account, "writer_membership": writer.membership,
            "writer_signature": writer.signing_key, "writer_kem": writer_kem, "safety_number": number,
            "audit": audit, "reader_withdrawn": departure == Departure::Recipient,
        });
        let staging = fixture.path("staging");
        std::fs::write(&staging, serde_json::to_vec(&manifest).expect("test descriptor"))
            .expect("write private test descriptor");
        std::fs::rename(staging, fixture.path("json")).expect("publish private test descriptor");
        fixture.wait("opened").await;
        Some(fixture)
    }

    fn path(&self, extension: &str) -> PathBuf {
        self.directory.join(format!("{}.{extension}", self.case))
    }

    async fn changed(self) {
        std::fs::write(self.path("changed"), []).expect("signal committed native withdrawal");
        self.wait("checked").await;
    }

    async fn wait(&self, marker: &str) {
        tokio::time::timeout(Duration::from_secs(120), async {
            while !self.path(marker).is_file() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("native reader did not reach {marker} for {}", self.case));
    }
}

macro_rules! candidate {
    ($store:expr, $directory:expr, $backend:ident, $bootstrap:ident, $departure:expr) => {{
        'lifecycle: {
        let store = $store;
        let directory = $directory;
        let account_id_ceiling = 32;
        store.initialize_account_id_retention(account_id_ceiling)
            .await.expect("fixture Account ID retention");
        let recipient = AccountKemKeyPair::from_private_bytes(&[6; 32]).expect("Account KEM");
        let second_recipient =
            AccountKemKeyPair::from_private_bytes(&[4; 32]).expect("Second Account KEM");
        let creator = named_account("shared-vault-owner", &account_key(), &recipient);
        let recipient_root = Ed25519SigningKey::from_bytes(&[8; 32]).expect("recipient signing key");
        let named = named_account("shared-vault-recipient", &recipient_root, &second_recipient);
        let outsider = named_account("shared-vault-outsider", &recipient_root, &second_recipient);
        for account in [&creator, &named, &outsider] {
            let mut tx = store.pool().begin().await.expect("Account fixture transaction");
            scoplen_store::account_bootstrap::$bootstrap(&mut tx, ORIGIN, account_id_ceiling, account, 1)
                .await.expect("named Account bootstrap");
            tx.commit().await.expect("Account fixture commit");
        }
        let (account, device, personal) = (creator.account_id, creator.device_id, creator.personal_vault_id);
        let (foreign_account, foreign_device) = (named.account_id, named.device_id);
        let kem_key = creator.account_kem_public_key;
        let kms = kms(directory);
        let token_keys = store.ensure_device_token_keyring(&*kms).await.expect("keyring");
        let read_only = read_only_token(&token_keys, account, device);
        let write_only = scoped_token(&token_keys, account, device, "sync:write");
        let audit = signer(directory);
        let trusted_audit = audit.verification_key();
        let backend = AuthBackend::$backend(Arc::new((*store).clone()));
        let account_settings = crate::AccountSettings {
            registration_enabled: false,
            used_account_id_limit: account_id_ceiling,
        };
        crate::account_entry::prepare(&backend, kms.as_ref(), account_settings).await
            .expect("prepare native account entry");
        let teams = crate::organizations::router(
            ORIGIN.into(),
            backend.clone(),
            kms.clone(),
            crate::OrganizationSettings { enabled: true, allow_creation: true },
            crate::EnterpriseIdentitySettings::default(),
            scoplen_sync::notify::NotificationHub::default(),
            scoplen_sync::http::ReadBodyLimits::default(),
            trusted_audit,
        );
        let native = PersonalSyncAuthenticator::new(backend.clone(), kms.clone(), ORIGIN.into());
        let accounts = crate::account_entry::router(ORIGIN.into(), backend.clone(), account_settings, kms.clone())
            .merge(crate::account_devices::router(ORIGIN.into(), backend.clone(), kms.clone()))
            .merge(crate::account_profile::router(ORIGIN.into(), backend.clone(), kms.clone()));
        let app = shared_vault_candidate_router(Arc::new((*store).clone()), native, audit)
            .merge(crate::device_auth::router(ORIGIN.into(), backend, kms))
            .merge(accounts)
            .merge(teams);
        let server = SharedVaultHttps::start(app).await;
        let token = server.issue_token(device).await;
        let foreign = server.issue_token(foreign_device).await;
        let outsider_token = server.issue_token(outsider.device_id).await;
        let principal = store
            .current_device_principal(device.into_bytes())
            .await
            .expect("current Device")
            .expect("active Device");
        let expires =
            u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).expect("clock") + 600;
        let team_body = OrganizationCreateRequest::new("Native credential team")
            .and_then(|request| request.to_json()).expect("team request");
        let organization = server.team_request(
            &token, "POST", "/api/v1/orgs", &team_body,
            &[("Idempotency-Key", &Uuid::now_v7().to_string())], 201,
        ).await;
        let organization = OrganizationResource::from_json(&organization).expect("created team");
        assert_eq!(organization.membership.account_id, account);
        let team_path = format!("/api/v1/orgs/{}", organization.id);
        let vault = Uuid::now_v7();
        let author = SharedVaultWrapParty {
            account,
            membership: organization.membership.id,
            revision: 1,
            signing_key: account_key().public_key(),
        };
        let context = SharedVaultWrapContext {
            operation: SharedVaultWrapOperation::Create,
            organization: organization.id,
            vault,
            epoch: 1,
            author,
            recipient: author,
            recipient_kem_key: kem_key,
        };
        let key = VaultKey::from_slice(&[8; 32]).expect("fixture key");
        let wrap = SharedVaultKeyWrap::seal(&context, &account_key(), &key).expect("signed wrap");
        let request = SyncCreateVaultRequest {
            organization: organization.id,
            vault_id: vault,
            creator_key_revision: 1,
            wrapped_vault_key: wrap.encode().to_vec(),
        };
        let wire = request.to_cbor().expect("canonical request");
        let denied = server.device_request(&read_only, "POST", CREATE, &wire).await;
        problem(&denied, 403, "policy.denied");
        let denied = server.device_request(&foreign, "POST", CREATE, &wire).await;
        problem(&denied, 404, "sync.object_not_found");
        let query =
            server.device_request(&token, "POST", "/sync/v1/vaults?legacy=1", &wire).await;
        problem(&query, 400, "sync.invalid_request");
        let big_body = vec![0; scoplen_api::sync::MAX_SYNC_VAULT_CREATE_BODY_BYTES + 1];
        let rejected = server.device_request(&token, "POST", CREATE, &big_body).await;
        problem(&rejected, 413, "sync.invalid_request");
        let invalid = server.device_request(&token, "POST", CREATE, &[0xa0]).await;
        problem(&invalid, 400, "sync.invalid_request");
        let binding = format!("DPoP {token}");
        let one_proof = proof("POST", CREATE, &token);
        let headers = [
            ("Authorization", binding.as_str()),
            ("DPoP", one_proof.as_str()),
            ("Content-Type", "application/cbor"),
        ];
        let created = server.send("POST", CREATE, &wire, &headers).await;
        assert_eq!(created.status, 200);
        assert!(created.headers.contains("cache-control: no-store"));
        let created = SyncCreateVaultResponse::from_cbor(&created.body).expect("Shared descriptor");
        created.validate_for_request(&request).expect("bound response");
        let replay = server.send("POST", CREATE, &wire, &headers).await;
        problem(&replay, 401, "auth.authentication_required");
        let duplicate = server.device_request(&token, "POST", CREATE, &wire).await;
        problem(&duplicate, 409, "sync.conflict");
        assert!(!ProblemDetails::from_cbor(&duplicate.body).expect("conflict").retryable);

        let roster_path = format!("/sync/v1/vaults/{vault}/recipients");
        let denied = server.device_request(&read_only, "GET", &roster_path, &[]).await;
        problem(&denied, 403, "policy.denied");
        let denied = server.device_request(&foreign, "GET", &roster_path, &[]).await;
        problem(&denied, 404, "sync.object_not_found");
        let with_query =
            server.device_request(&token, "GET", &format!("{roster_path}?page=1"), &[]).await;
        problem(&with_query, 400, "sync.invalid_request");
        let with_body = server.device_request(&token, "GET", &roster_path, b"not empty").await;
        problem(&with_body, 400, "sync.invalid_request");
        let unknown_path = format!("{roster_path}/{}", Uuid::now_v7());
        let unavailable = server.device_request(&token, "GET", &unknown_path, &[]).await;
        problem(&unavailable, 404, "sync.object_not_found");
        let invitation_id = Uuid::now_v7();
        let password = TeamInvitationPassword::generate().expect("test invitation password");
        let invitation = TeamInvitationCreateRequest {
            invitation_id,
            recipient_username: named.username.clone(),
            roles: vec![TeamRole::Member],
            password_verifier: password.verifier(ORIGIN, &organization.id, &invitation_id)
                .expect("invitation verifier"),
        };
        let invitations = format!("{team_path}/invitations");
        let invitation_reply = server.team_request(
            &token, "POST", &invitations, invitation.to_json().expect("invitation request").as_bytes(),
            &[("Idempotency-Key", &Uuid::now_v7().to_string())], 201,
        ).await;
        let invitation = TeamInvitationResource::from_json(&invitation_reply).expect("native invitation");
        assert_eq!(invitation.id, invitation_id);
        assert_eq!(invitation.recipient_account_id, foreign_account);
        let peer_path = format!("/sync/v1/orgs/{}/members", organization.id);
        let owner_publication = format!("{peer_path}/{}/key-publication", organization.membership.id);
        problem(&server.device_request(&foreign, "GET", &owner_publication, &[]).await, 404, "sync.object_not_found");
        let accept = format!("{invitations}/{invitation_id}/accept");
        let acceptance = TeamInvitationAcceptRequest { password }.to_json().expect("accept request");
        server.team_request(
            &token, "POST", &accept, acceptance.as_bytes(),
            &[("Idempotency-Key", &Uuid::now_v7().to_string())], 404,
        ).await;
        let receipt = server.team_request(
            &foreign, "POST", &accept, acceptance.as_bytes(),
            &[("Idempotency-Key", &Uuid::now_v7().to_string())], 200,
        ).await;
        let receipt = TeamAcceptanceReceipt::from_json(&receipt).expect("native acceptance");
        assert_eq!(receipt.organization_id, organization.id);
        assert_eq!(receipt.account_id, foreign_account);
        let member_id = receipt.membership_id;
        let invitee = store.current_device_principal(foreign_device.into_bytes())
            .await.expect("current recipient Device").expect("active recipient Device");
        let stored_peer = store.teammate_key_publication(&invitee, expires, organization.id, organization.membership.id)
            .await.expect("an invited member can verify keys before receiving the Shared vault");
        let member_publication = format!("{peer_path}/{member_id}/key-publication");
        let published = server.device_request(&foreign, "GET", &owner_publication, &[]).await;
        assert_eq!(published.status, 200);
        assert!(published.headers.contains("content-type: application/cbor"));
        assert!(published.headers.contains("cache-control: no-store"));
        let verified_peer = SyncVaultRecipient::from_cbor(&published.body)
            .expect("an invited member can verify keys before receiving the Shared vault");
        verified_peer.validate_for_membership(organization.membership.id).expect("bound owner Membership");
        assert_eq!(verified_peer, stored_peer);
        assert_eq!(verified_peer.account_id, account);
        assert_eq!(verified_peer.recipient_key_revision, 1);
        assert_eq!(verified_peer.signing_public_key, author.signing_key);
        assert_eq!(verified_peer.kem_public_key, kem_key);
        let paired = server.device_request(&read_only, "GET", &member_publication, &[]).await;
        assert_eq!(paired.status, 200);
        SyncVaultRecipient::from_cbor(&paired.body).expect("teammate publication")
            .validate_for_membership(member_id).expect("bound invitee Membership");
        problem(&server.device_request(&write_only, "GET", &member_publication, &[]).await, 403, "policy.denied");
        problem(&server.device_request(&foreign, "GET", &member_publication, &[]).await, 404, "sync.object_not_found");
        problem(&server.device_request(&foreign, "GET", &format!("{owner_publication}?extra=1"), &[]).await, 400, "sync.invalid_request");
        problem(&server.device_request(&foreign, "GET", &owner_publication, &[0]).await, 400, "sync.invalid_request");
        let invalid = format!("{peer_path}/invalid/key-publication");
        problem(&server.device_request(&foreign, "GET", &invalid, &[]).await, 400, "sync.invalid_request");
        let prospective_path = format!("{roster_path}/{member_id}");
        let denied = server.device_request(&foreign, "GET", &roster_path, &[]).await;
        problem(&denied, 403, "policy.denied");
        let prospective = server.device_request(&token, "GET", &prospective_path, &[]).await;
        assert_eq!(prospective.status, 200);
        let prospective =
            SyncVaultRecipient::from_cbor(&prospective.body).expect("reviewed publication");
        prospective.validate_for_membership(member_id).expect("bound Membership");
        assert_eq!(prospective.account_id, foreign_account);
        assert_eq!(prospective.recipient_key_revision, 1);
        let roster = server.device_request(&token, "GET", &roster_path, &[]).await;
        assert_eq!(roster.status, 200);
        assert!(roster.headers.contains("cache-control: no-store"));
        let roster = SyncVaultRecipientsResponse::from_cbor(&roster.body).expect("reviewed roster");
        assert_eq!(roster.served_epochs, [1]);
        assert_eq!(roster.key_epoch, 1);
        assert!(!roster.rotation_pending);
        assert_eq!(roster.recipients.len(), 1);
        assert_eq!(roster.recipients[0].membership_id, organization.membership.id);
        assert_eq!(roster.recipients[0].signing_public_key, author.signing_key);
        assert_eq!(roster.recipients[0].kem_public_key, kem_key);

        let session = SyncSessionRequest {
            client_version: "0.1.0".into(),
            model_version: 1,
            device_id: device,
        }
        .to_cbor()
        .expect("session");
        let discovery = server.device_request(&token, "POST", "/sync/v1/session", &session).await;
        assert_eq!(discovery.status, 200);
        let discovery = SyncSessionResponse::from_cbor(&discovery.body).expect("visible vaults");
        assert!(discovery.vaults.iter().any(|value| value == &created.vault));
        assert!(
            discovery
                .vaults
                .iter()
                .any(|value| value.id == personal && value.kind == VaultKind::Personal)
        );
        let keys_path = format!("/sync/v1/vaults/{vault}/keys");
        let unseen = server.device_request(&foreign, "GET", &keys_path, &[]).await;
        problem(&unseen, 404, "sync.object_not_found");
        let members_path = format!("/sync/v1/vaults/{vault}/members");
        let context_for_admission = SharedVaultWrapContext {
            operation: SharedVaultWrapOperation::Admit,
            organization: organization.id,
            vault,
            epoch: 1,
            author,
            recipient: SharedVaultWrapParty {
                account: prospective.account_id,
                membership: prospective.membership_id,
                revision: prospective.recipient_key_revision,
                signing_key: prospective.signing_public_key,
            },
            recipient_kem_key: prospective.kem_public_key,
        };
        let admitted_wrap = SharedVaultKeyWrap::seal(&context_for_admission, &account_key(), &key)
            .expect("signed recipient wrap");
        let admission = SyncAddVaultMemberRequest {
            account_id: prospective.account_id,
            membership_id: prospective.membership_id,
            recipient_key_revision: prospective.recipient_key_revision,
            wrapped_keys: vec![SyncVaultKey {
                epoch: 1,
                wrapped_vault_key: admitted_wrap.encode().to_vec(),
            }],
        };
        let wire = admission.to_cbor().expect("member request");
        let denied = server.device_request(&foreign, "POST", &members_path, &wire).await;
        problem(&denied, 403, "policy.denied");
        let mut stale = admission.clone();
        stale.recipient_key_revision += 1;
        let stale = server.device_request(
            &token,
            "POST",
            &members_path,
            &stale.to_cbor().expect("stale request"),
        )
        .await;
        problem(&stale, 409, "sync.conflict");
        assert!(!ProblemDetails::from_cbor(&stale.body).expect("stale conflict").retryable);
        let mut substituted = admission.clone();
        substituted.wrapped_keys[0].wrapped_vault_key[80] ^= 1;
        let substituted = server.device_request(
            &token,
            "POST",
            &members_path,
            &substituted.to_cbor().expect("substitution request"),
        )
        .await;
        problem(&substituted, 400, "sync.invalid_request");
        sqlx::query("UPDATE sync_vaults SET rotation_pending=TRUE WHERE vault_id=$1")
            .bind(vault.as_bytes().as_slice())
            .execute(store.pool())
            .await
            .expect("rotation fixture");
        let fenced = server.device_request(&token, "POST", &members_path, &wire).await;
        problem(&fenced, 409, "sync.rotation_required");
        sqlx::query("UPDATE sync_vaults SET rotation_pending=FALSE WHERE vault_id=$1")
            .bind(vault.as_bytes().as_slice())
            .execute(store.pool())
            .await
            .expect("restore fixture");
        let (reject_audit, restore_audit) = if stringify!($backend) == "Postgres" {
            ("CREATE FUNCTION reject_shared_admission_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'owned fixture failure'; END $$;
              CREATE TRIGGER reject_shared_admission_audit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION reject_shared_admission_audit();",
             "DROP TRIGGER reject_shared_admission_audit ON audit_events;")
        } else {
            ("CREATE TRIGGER reject_shared_admission_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'owned fixture failure'); END;",
             "DROP TRIGGER reject_shared_admission_audit;")
        };
        sqlx::raw_sql(reject_audit).execute(store.pool()).await.expect("install fault fixture");
        let failed_admission = server.device_request(&token, "POST", &members_path, &wire).await;
        problem(&failed_admission, 503, "sync.storage_unavailable");
        sqlx::raw_sql(restore_audit).execute(store.pool()).await.expect("remove fault fixture");
        let still_unadmitted = server.device_request(&foreign, "GET", &keys_path, &[]).await;
        problem(&still_unadmitted, 404, "sync.object_not_found");
        let granted = server.device_request(&token, "POST", &members_path, &wire).await;
        assert_eq!(granted.status, 200);
        SyncAddVaultMemberResponse::from_cbor(&granted.body)
            .expect("admission response")
            .validate_for_request(&admission)
            .expect("exact response");
        let duplicate = server.device_request(&token, "POST", &members_path, &wire).await;
        problem(&duplicate, 409, "sync.conflict");
        let delivered_to_member = server.device_request(&foreign, "GET", &keys_path, &[]).await;
        assert_eq!(delivered_to_member.status, 200);
        let delivered_to_member = SyncSharedVaultKeyDelivery::from_cbor(&delivered_to_member.body)
            .expect("member key evidence");
        let member_authority = SharedVaultAuthorityContext {
            wrap: context_for_admission,
            recipient_admission: delivered_to_member.admission_id,
            author_kem_key: kem_key,
        };
        let delivered_key = &delivered_to_member.keys[0];
        let (opened, pin) = delivered_key
            .authority_receipt
            .open(
                &member_authority,
                &delivered_key.wrapped_vault_key,
                &trusted_audit,
                None,
                &second_recipient,
            )
            .expect("new member opens admitted epoch");
        assert!(opened.as_bytes() == key.as_bytes());
        let credential = shared_credential(device);
        let objects_path = format!("/sync/v1/vaults/{vault}/objects");
        let changes_path = format!("/sync/v1/vaults/{vault}/changes?after=0&limit=10");
        let snapshot_path = format!("/sync/v1/vaults/{vault}/snapshot?after=0&limit=10");
        let history_path = format!("{objects_path}/{}/versions", credential.id);
        let author_path = format!("{history_path}/1/author");
        let ack_path = format!("/sync/v1/vaults/{vault}/ack");
        let write = shared_write(vault, device, 1, &key, &credential, None);
        let reject_evidence = if stringify!($backend) == "Postgres" {
            "CREATE FUNCTION reject_author_evidence() RETURNS trigger LANGUAGE plpgsql AS
                 $$ BEGIN RAISE EXCEPTION 'owned fixture failure'; END; $$;
             CREATE TRIGGER reject_author_evidence BEFORE INSERT ON organization_shared_object_author_evidence
                 FOR EACH ROW EXECUTE FUNCTION reject_author_evidence();"
        } else {
            "CREATE TRIGGER reject_author_evidence BEFORE INSERT ON organization_shared_object_author_evidence
                 BEGIN SELECT RAISE(ABORT,'owned fixture failure'); END;"
        };
        sqlx::raw_sql(reject_evidence).execute(store.pool()).await.expect("reject author evidence");
        problem(&server.device_request(&foreign, "POST", &objects_path, &write).await,
            503, "sync.storage_unavailable");
        let versions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sync_object_versions WHERE vault_id=$1")
            .bind(vault.as_bytes().as_slice()).fetch_one(store.pool()).await.expect("rolled back version");
        assert_eq!(versions, 0);
        problem(&server.device_request(&foreign, "GET", &author_path, &[]).await,
            404, "sync.object_not_found");
        let remove_trigger = if stringify!($backend) == "Postgres" {
            "DROP TRIGGER reject_author_evidence ON organization_shared_object_author_evidence; DROP FUNCTION reject_author_evidence();"
        } else { "DROP TRIGGER reject_author_evidence;" };
        sqlx::raw_sql(remove_trigger).execute(store.pool()).await.expect("restore proof writes");
        let wrote = server.device_request(&foreign, "POST", &objects_path, &write).await;
        assert_eq!(wrote.status, 200);
        assert_eq!(SyncWriteBatchResponse::from_cbor(&wrote.body).expect("assignment").assignments[0].seq, 1);
        let snapshot = server.device_request(&foreign, "GET", &snapshot_path, &[]).await;
        assert_eq!(snapshot.status, 200);
        let snapshot = SyncSnapshotResponse::from_cbor(&snapshot.body).expect("shared snapshot");
        assert_eq!(snapshot.objects[0].signer_device_id, Some(device));
        let evidence = server.device_request(&foreign, "GET", &author_path, &[]).await;
        assert_eq!(evidence.status, 200);
        assert!(evidence.headers.contains("content-type: application/cbor"));
        assert!(evidence.headers.contains("cache-control: no-store"));
        problem(&server.device_request(&outsider_token, "GET", &author_path, &[]).await,
            404, "sync.object_not_found");
        problem(&server.device_request(&write_only, "GET", &author_path, &[]).await,
            403, "policy.denied");
        problem(&server.device_request(&foreign, "GET", &format!("{author_path}?extra=1"), &[]).await,
            400, "sync.invalid_request");
        problem(&server.device_request(&foreign, "GET", &author_path, &[0]).await,
            400, "sync.invalid_request");
        let proof = SyncSharedObjectAuthor::from_cbor(&evidence.body).expect("historical writer proof");
        assert_eq!(proof.writer_membership, organization.membership.id);
        assert_eq!(proof.writer_account_signing_key, author.signing_key);
        assert_eq!(proof.device_certificate.encode().expect("canonical certificate"), creator.device_certificate);
        let author_context = SharedObjectAuthorityContext {
            organization: organization.id, vault, object: credential.id, sequence: 1,
            epoch: 1, tombstone: false, writer_account: account,
            writer_membership: proof.writer_membership, writer_admission: proof.writer_admission,
            writer_device: device,
        };
        let decrypted = proof.authority_receipt.open(
            author_context, &author.signing_key, &proof.device_certificate, &snapshot.objects[0].payload,
            &trusted_audit, &opened,
        ).expect("recipient opens credential using historical proof");
        assert_eq!(decrypted, credential);
        let mut corrupted = proof.authority_receipt.encode();
        corrupted[64] ^= 1;
        let replace_receipt = "UPDATE organization_shared_object_author_evidence SET authority_receipt=$1
            WHERE vault_id=$2 AND object_id=$3 AND sequence=1";
        sqlx::query(replace_receipt).bind(corrupted.as_slice()).bind(vault.as_bytes().as_slice())
            .bind(credential.id.as_bytes().as_slice()).execute(store.pool()).await.expect("corrupt fixture proof");
        problem(&server.device_request(&foreign, "GET", &author_path, &[]).await,
            503, "sync.storage_unavailable");
        sqlx::query(replace_receipt).bind(proof.authority_receipt.encode().as_slice()).bind(vault.as_bytes().as_slice())
            .bind(credential.id.as_bytes().as_slice()).execute(store.pool()).await.expect("restore fixture proof");
        let noncanonical = format!("{history_path}/01/author");
        problem(&server.device_request(&foreign, "GET", &noncanonical, &[]).await,
            400, "sync.invalid_request");
        let history = server.device_request(&foreign, "GET", &history_path, &[]).await;
        assert_eq!(history.status, 200);
        assert_eq!(SyncVersionsResponse::from_cbor(&history.body).expect("shared history").versions.len(), 1);
        let ack = SyncAckRequest { cursor: 1 }.to_cbor().expect("cursor");
        let acknowledged = server.device_request(&foreign, "POST", &ack_path, &ack).await;
        assert_eq!(acknowledged.status, 200);
        let (sequence, event): (i64, Vec<u8>) = sqlx::query_as(
            "SELECT sequence,event_bytes FROM audit_events WHERE organization_id=$1 ORDER BY sequence DESC LIMIT 1")
            .bind(organization.id.as_bytes().as_slice()).fetch_one(store.pool()).await.expect("admission audit");
        let event: serde_json::Value = serde_json::from_slice(&event).expect("audit payload");
        assert_eq!(pin.sequence, u64::try_from(sequence).expect("audit sequence"));
        assert_eq!(event["action"], "organization.shared_vault_member_admitted");
        assert_eq!(event["recipient_membership_id"], member_id.to_string());
        assert_eq!(event["admission_id"], delivered_to_member.admission_id.to_string());
        let epochs_path = format!("/sync/v1/vaults/{vault}/epochs");
        let next_key = VaultKey::from_slice(&[9; 32]).expect("next fixture key");
        let next_epoch = epoch_request(2, &[context, context_for_admission], &next_key);
        let next_wire = next_epoch.to_cbor().expect("next epoch request");
        let denied = server.device_request(&foreign, "POST", &epochs_path, &next_wire).await;
        problem(&denied, 403, "policy.denied");
        let incomplete = epoch_request(2, &[context], &next_key).to_cbor().expect("incomplete roster");
        let denied = server.device_request(&token, "POST", &epochs_path, &incomplete).await;
        problem(&denied, 409, "sync.conflict");
        assert!(!ProblemDetails::from_cbor(&denied.body).expect("roster mismatch").retryable);
        let mut stale = next_epoch.clone();
        stale.wrapped_keys[0].recipient_key_revision += 1;
        let denied = server.device_request(&token, "POST", &epochs_path, &stale.to_cbor().expect("stale publication")).await;
        problem(&denied, 409, "sync.conflict");
        let mut substituted = next_epoch.clone();
        substituted.wrapped_keys.last_mut().expect("member wrap").wrapped_vault_key[80] ^= 1;
        let denied = server.device_request(&token, "POST", &epochs_path, &substituted.to_cbor().expect("tampered publication")).await;
        problem(&denied, 400, "sync.invalid_request");
        let unchanged = server.device_request(&foreign, "GET", &keys_path, &[]).await;
        assert_eq!(SyncSharedVaultKeyDelivery::from_cbor(&unchanged.body).expect("original key history").keys.len(), 1);
        let published = server.device_request(&token, "POST", &epochs_path, &next_wire).await;
        assert_eq!(published.status, 200);
        SyncPublishVaultEpochResponse::from_cbor(&published.body).expect("epoch response")
            .validate_for_request(&next_epoch).expect("exact epoch");
        let duplicate = server.device_request(&token, "POST", &epochs_path, &next_wire).await;
        problem(&duplicate, 409, "sync.conflict");
        assert!(ProblemDetails::from_cbor(&duplicate.body).expect("stale epoch").retryable);
        let current = server.device_request(&foreign, "GET", &keys_path, &[]).await;
        let current = SyncSharedVaultKeyDelivery::from_cbor(&current.body).expect("published key history");
        assert_eq!(current.admission_id, delivered_to_member.admission_id);
        let published_key = current.keys.last().expect("published key");
        let rotation_authority = SharedVaultAuthorityContext {
            wrap: SharedVaultWrapContext { operation: SharedVaultWrapOperation::PublishEpoch, epoch: 2, ..context_for_admission },
            ..member_authority
        };
        let (opened, rotation_pin) = published_key.authority_receipt.open(&rotation_authority, &published_key.wrapped_vault_key,
            &trusted_audit, None, &second_recipient).expect("recipient opens next epoch");
        assert!(opened.as_bytes() == next_key.as_bytes());
        let (sequence, publication_event): (i64, Vec<u8>) = sqlx::query_as(
            "SELECT sequence,event_bytes FROM audit_events WHERE organization_id=$1 ORDER BY sequence DESC LIMIT 1")
            .bind(organization.id.as_bytes().as_slice()).fetch_one(store.pool()).await.expect("epoch audit");
        let publication_event: serde_json::Value = serde_json::from_slice(&publication_event).expect("epoch audit payload");
        assert_eq!(rotation_pin.sequence, u64::try_from(sequence).expect("epoch audit sequence"));
        assert_eq!(rotation_pin.sequence, pin.sequence + 1);
        assert_eq!(publication_event["action"], "organization.shared_vault_epoch_published");
        assert_eq!(publication_event["device_id"], device.to_string());
        assert_eq!(publication_event["membership_id"], organization.membership.id.to_string());
        assert_eq!(publication_event["vault_id"], vault.to_string());
        assert_eq!(publication_event["epoch"], 2);
        assert_eq!(publication_event["recipient_count"], 2);

        let member_path = format!("{team_path}/members/{member_id}");
        let member = server.team_request(&token, "GET", &member_path, &[], &[], 200).await;
        let member = TeamMemberResource::from_json(&member).expect("current member version");
        let live_reader = LiveReader::begin(&server, stringify!($backend), $departure,
            &context, &named, &trusted_audit, credential.id).await;
        if $departure == Departure::LastVaultAdmin {
            let promotion = TeamMemberUpdateRequest {
                roles: vec![TeamRole::Owner], status: TeamMemberStatus::Active,
            }.to_json().expect("native member promotion");
            server.team_request(&token, "PATCH", &member_path, &promotion,
                &[("If-Match", &member.etag)], 200).await;
            let owner_path = format!("{team_path}/members/{}", organization.membership.id);
            let owner = server.team_request(&token, "GET", &owner_path, &[], &[], 200).await;
            let owner = TeamMemberResource::from_json(&owner).expect("current Owner membership");
            server.team_request(&token, "DELETE", &owner_path, &[],
                &[("If-Match", &owner.etag)], 204).await;
            if let Some(reader) = live_reader {
                reader.changed().await;
            }

            let read = server.device_request(&foreign, "GET", &snapshot_path, &[]).await;
            assert_eq!(read.status, 200);
            let preserved = SyncSnapshotResponse::from_cbor(&read.body).expect("retained credential snapshot");
            assert_eq!(preserved.objects.len(), 1);
            let retained = ObjectEnvelope::decode(&preserved.objects[0].payload).expect("retained ciphertext")
                .decrypt(vault, credential.id, &key, &device_key().public_key_sec1()).expect("retained key opens the credential");
            assert_eq!(retained, credential);
            let historical = server.device_request(&foreign, "GET", &author_path, &[]).await;
            assert_eq!(historical.status, 200);
            assert_eq!(historical.body, evidence.body);
            problem(&server.device_request(&token, "GET", &author_path, &[]).await,
                404, "sync.object_not_found");
            let keys = server.device_request(&foreign, "GET", &keys_path, &[]).await;
            assert_eq!(keys.status, 200);
            let keys = SyncSharedVaultKeyDelivery::from_cbor(&keys.body).expect("retained key history");
            assert_eq!(keys.admission_id, delivered_to_member.admission_id);
            assert_eq!(keys.keys.len(), 2);
            let session = SyncSessionRequest { client_version: "0.1.0".into(), model_version: 1, device_id: foreign_device }
                .to_cbor().expect("retained Device session");
            let discovery = server.device_request(&foreign, "POST", "/sync/v1/session", &session).await;
            assert_eq!(discovery.status, 200);
            assert!(SyncSessionResponse::from_cbor(&discovery.body).expect("retained vault descriptor")
                .vaults.iter().any(|entry| entry.id == vault && entry.rotation_pending));

            let blocked_write = shared_write(vault, foreign_device, 2, &next_key, &credential, Some(1));
            problem(&server.device_request(&foreign, "POST", &objects_path, &blocked_write).await,
                409, "sync.rotation_required");
            problem(&server.device_request(&foreign, "POST", &members_path, &wire).await, 403, "policy.denied");
            problem(&server.device_request(&foreign, "POST", &epochs_path, &next_wire).await, 403, "policy.denied");
            for path in [&keys_path, &snapshot_path] {
                problem(&server.device_request(&token, "GET", path, &[]).await, 404, "sync.object_not_found");
            }
            problem(&server.device_request(&token, "POST", &objects_path, &blocked_write).await, 404, "sync.object_not_found");
            let history = server.device_request(&foreign, "GET", &history_path, &[]).await;
            assert_eq!(history.status, 200);
            assert_eq!(SyncVersionsResponse::from_cbor(&history.body).expect("unchanged credential history").versions.len(), 1);
            break 'lifecycle;
        }
        server.team_request(&token, "DELETE", &member_path, &[],
            &[("If-Match", &member.etag)], 204).await;
        if let Some(reader) = live_reader {
            reader.changed().await;
        }
        assert_eq!(store.teammate_key_publication(&invitee, expires, organization.id, organization.membership.id).await,
            Err(OrganizationStoreError::NotFound));
        assert_eq!(store.teammate_key_publication(&principal, expires, organization.id, member_id).await,
            Err(OrganizationStoreError::NotFound));
        problem(&server.device_request(&foreign, "GET", &owner_publication, &[]).await, 404, "sync.object_not_found");
        problem(&server.device_request(&token, "GET", &member_publication, &[]).await, 404, "sync.object_not_found");
        let revoked = server.device_request(&foreign, "GET", &keys_path, &[]).await;
        problem(&revoked, 404, "sync.object_not_found");
        for path in [&changes_path, &snapshot_path, &history_path, &author_path] {
            let revoked = server.device_request(&foreign, "GET", path, &[]).await;
            problem(&revoked, 404, "sync.object_not_found");
        }
        let denied = server.device_request(&foreign, "POST", &ack_path, &ack).await;
        problem(&denied, 404, "sync.object_not_found");
        let departed_ack: Option<i64> = sqlx::query_scalar("SELECT cursor FROM sync_acks WHERE vault_id=$1 AND device_id=$2")
            .bind(vault.as_bytes().as_slice()).bind(foreign_device.as_bytes().as_slice()).fetch_optional(store.pool()).await.expect("revoked ACK lookup");
        assert!(departed_ack.is_none());
        let pending_write = shared_write(vault, device, 2, &next_key, &credential, Some(1));
        let fenced = server.device_request(&token, "POST", &objects_path, &pending_write).await;
        problem(&fenced, 409, "sync.rotation_required");
        let still_readable = server.device_request(&token, "GET", &changes_path, &[]).await;
        assert_eq!(still_readable.status, 200);
        let page = SyncChangesResponse::from_cbor(&still_readable.body).expect("retained changes");
        assert_eq!(page.changes[0].seq, 1);
        let remaining = server.device_request(&token, "GET", &roster_path, &[]).await;
        let remaining = SyncVaultRecipientsResponse::from_cbor(&remaining.body).expect("remaining roster");
        assert!(remaining.rotation_pending);
        assert_eq!(remaining.recipients.len(), 1);
        let final_key = VaultKey::from_slice(&[10; 32]).expect("replacement fixture key");
        let remaining_epoch = epoch_request(3, &[context], &final_key);
        let publish = server.device_request(&token, "POST", &epochs_path, &remaining_epoch.to_cbor().expect("remaining epoch")).await;
        assert_eq!(publish.status, 200);
        let stale = server.device_request(&token, "POST", &objects_path, &pending_write).await;
        problem(&stale, 409, "sync.conflict");
        let departed_write = shared_write(vault, foreign_device, 3, &final_key, &credential, Some(1));
        let denied = server.device_request(&token, "POST", &objects_path, &departed_write).await;
        problem(&denied, 403, "policy.denied");
        let fresh_write = shared_write(vault, device, 3, &final_key, &credential, Some(1));
        let updated = server.device_request(&token, "POST", &objects_path, &fresh_write).await;
        assert_eq!(updated.status, 200);
        let page = server.device_request(&token, "GET", &changes_path, &[]).await;
        let page = SyncChangesResponse::from_cbor(&page.body).expect("fresh shared ciphertext");
        assert_eq!(page.changes[0].seq, 2);
        let ciphertext = ObjectEnvelope::decode(&page.changes[0].payload).expect("replacement envelope");
        assert!(ciphertext.decrypt(vault, credential.id, &key, &device_key().public_key_sec1()).is_err());
        assert!(ciphertext.decrypt(vault, credential.id, &next_key, &device_key().public_key_sec1()).is_err());
        assert_eq!(ciphertext.decrypt(vault, credential.id, &final_key, &device_key().public_key_sec1()).expect("decrypt current epoch"), credential);
        let previous_written_at: i64 = sqlx::query_scalar(
            "SELECT written_at_ms FROM sync_object_versions WHERE vault_id=$1 AND sequence=1"
        ).bind(vault.as_bytes().as_slice()).fetch_one(store.pool()).await.expect("previous write time");
        let purge_at = previous_written_at + VERSION_RETENTION_DAYS * 24 * 60 * 60 * 1_000 + 1;
        let retention = store.purge_sync_history_for_worker(vault.into_bytes(), purge_at)
            .await.expect("apply production history retention");
        assert_eq!(retention.pruned_versions, 1);
        assert_eq!(retention.purge_horizon, 1);
        problem(&server.device_request(&token, "GET", &author_path, &[]).await,
            404, "sync.object_not_found");
        let remaining_proofs: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM organization_shared_object_author_evidence WHERE vault_id=$1 AND object_id=$2"
        ).bind(vault.as_bytes().as_slice()).bind(credential.id.as_bytes().as_slice())
            .fetch_one(store.pool()).await.expect("only current proof remains");
        assert_eq!(remaining_proofs, 1);
        let fresh_author_path = format!("{history_path}/2/author");
        let evidence = server.device_request(&token, "GET", &fresh_author_path, &[]).await;
        assert_eq!(evidence.status, 200);
        let fresh_proof = SyncSharedObjectAuthor::from_cbor(&evidence.body).expect("current author proof");
        let fresh_context = SharedObjectAuthorityContext { sequence: 2, epoch: 3, ..author_context };
        let still_readable = fresh_proof.authority_receipt.open(
            fresh_context, &author.signing_key, &fresh_proof.device_certificate,
            &page.changes[0].payload, &trusted_audit, &final_key,
        ).expect("retention preserves the current verified Credential");
        assert_eq!(still_readable, credential);
        let denied = server.device_request(&foreign, "POST", &objects_path, &fresh_write).await;
        problem(&denied, 404, "sync.object_not_found");
        let fresh_roster = server.device_request(&token, "GET", &roster_path, &[]).await;
        let fresh_roster = SyncVaultRecipientsResponse::from_cbor(&fresh_roster.body).expect("rotated roster");
        assert_eq!(fresh_roster.served_epochs, [1, 2, 3]);
        assert!(!fresh_roster.rotation_pending);
        let revoked = server.device_request(&foreign, "GET", &keys_path, &[]).await;
        problem(&revoked, 404, "sync.object_not_found");
        let with_body = server.device_request(&token, "GET", &keys_path, b"not empty").await;
        problem(&with_body, 400, "sync.invalid_request");
        let delivery = server.device_request(&read_only, "GET", &keys_path, &[]).await;
        assert_eq!(delivery.status, 200);
        assert!(delivery.headers.contains("cache-control: no-store"));
        let delivered =
            SyncSharedVaultKeyDelivery::from_cbor(&delivery.body).expect("K-4 evidence");
        assert_eq!(
            (
                delivered.organization,
                delivered.vault_id,
                delivered.account_id,
                delivered.membership_id
            ),
            (organization.id, vault, account, organization.membership.id)
        );
        let authority = SharedVaultAuthorityContext {
            wrap: context,
            recipient_admission: delivered.admission_id,
            author_kem_key: kem_key,
        };
        let (opened, _) = delivered.keys[0]
            .authority_receipt
            .open(
                &authority,
                &delivered.keys[0].wrapped_vault_key,
                &trusted_audit,
                None,
                &recipient,
            )
            .expect("authorized key opens");
        assert!(opened.as_bytes() == key.as_bytes());
        let final_delivery = delivered.keys.last().expect("post-withdrawal key");
        let final_authority = SharedVaultAuthorityContext {
            wrap: SharedVaultWrapContext { operation: SharedVaultWrapOperation::PublishEpoch, epoch: 3, ..context },
            ..authority
        };
        let (opened, _) = final_delivery.authority_receipt.open(&final_authority, &final_delivery.wrapped_vault_key,
            &trusted_audit, None, &recipient).expect("survivor opens replacement epoch");
        assert!(opened.as_bytes() == final_key.as_bytes());
        let personal_key = server.device_request(
            &token,
            "GET",
            &format!("/sync/v1/vaults/{personal}/keys"),
            &[],
        )
        .await;
        assert_eq!(personal_key.status, 200);
        assert!(SyncVaultKeysResponse::from_cbor(&personal_key.body).is_ok());
        sqlx::query("UPDATE organization_memberships SET status='suspended' WHERE id=$1")
            .bind(organization.membership.id.as_bytes().as_slice())
            .execute(store.pool())
            .await
            .expect("fixture suspension");
        let withdrawn = server.device_request(&token, "GET", &keys_path, &[]).await;
        problem(&withdrawn, 404, "sync.object_not_found");
        let withdrawn = server.device_request(&token, "GET", &prospective_path, &[]).await;
        problem(&withdrawn, 404, "sync.object_not_found");
        let after = server.device_request(&token, "POST", "/sync/v1/session", &session).await;
        assert_eq!(after.status, 200);
        let after = SyncSessionResponse::from_cbor(&after.body).expect("session after suspension");
        assert!(!after.vaults.iter().any(|value| value.id == vault));
        }
    }};
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "Cover the native Device HTTP lifecycle")]
async fn sqlite_shared_vault_candidate_authorizes_credential_lifecycle() {
    for departure in [Departure::Recipient, Departure::LastVaultAdmin] {
        let directory = directory();
        let store = SqliteStore::open(&directory.join("store.sqlite")).await.expect("SQLite");
        candidate!(
            &store,
            &directory,
            Sqlite,
            create_sqlite_password_account_in_transaction,
            departure
        );
        store.pool().close().await;
        crate::test_support::remove_test_directory(directory).await;
    }
}

#[cfg(feature = "postgres-integration")]
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "Cover the native Device HTTP lifecycle")]
async fn postgres_shared_vault_candidate_authorizes_credential_lifecycle() {
    let database = std::env::var("SCOPLEN_TEST_DATABASE_URL").expect("owned database");
    let admin = sqlx::PgPool::connect(&database).await.expect("admin");
    for departure in [Departure::Recipient, Departure::LastVaultAdmin] {
        let directory = directory();
        let schema = format!("shared_vault_http_{}", Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA {schema}"))
            .execute(&admin)
            .await
            .expect("fixture schema");
        let mut url = url::Url::parse(&database).expect("database URL");
        url.query_pairs_mut().append_pair("options", &format!("-csearch_path={schema}"));
        let store = PostgresStore::connect(url.as_str()).await.expect("PostgreSQL");
        candidate!(
            &store,
            &directory,
            Postgres,
            create_postgres_password_account_in_transaction,
            departure
        );
        store.pool().close().await;
        crate::test_support::remove_test_directory(directory).await;
    }
    admin.close().await;
}
