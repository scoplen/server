// SPDX-License-Identifier: AGPL-3.0-only
//! Deployed sign-in evidence can authorize only the Organization that established it.

use super::super::member_link::device_proof::CertificateCase;
use super::*;
use crate::account_entry::tests::registration::team::inventory::user_ca;

async fn linked_team(
    f: &Fixture,
    tls: &TlsFixture,
    owner: &Actor,
    browser: &Browser,
    issuer: &DeployedIssuer,
    logins: &IssuerLogins,
) -> (MemberLink, CertificateCase) {
    let org = create_team(f, owner).await;
    let draft = save_draft(tls, browser, org.id, &issuer.issuer).await;
    activate_connection(tls, issuer, &logins.owner, browser, &draft, &issuer.space_id).await;
    let membership = LinkMembership { organization_id: org.id, membership_id: org.membership.id };
    let (start, cookie) = start_link(tls, browser, membership).await;
    verify_callback(tls, issuer, &logins.member, &start.authorization_url, &cookie).await;
    let response = confirm_link(tls, browser, &start.attempt, &Uuid::now_v7().to_string()).await;
    assert_eq!(response.status, 201);
    let link = MemberLink::from_http_json(&response.body, membership, metadata(&response)).unwrap();
    let certificate = CertificateCase::setup(f, owner, org.id, true).await;
    (link, certificate)
}

async fn exercise(
    f: &Fixture,
    fixture: &IssuerFixture,
    primary_logins: &IssuerLogins,
    replacement_logins: &IssuerLogins,
) {
    let IssuerFixture { primary, replacement, .. } = fixture;
    let origin = |issuer: &DeployedIssuer| url::Url::parse(&issuer.issuer).unwrap().origin();
    assert_ne!(origin(primary), origin(replacement), "use independent issuer origins");
    let tls = TlsFixture::start_with_enterprise_identity(
        f,
        EnterpriseIdentitySettings {
            trusted_issuers: vec![primary.trust(), replacement.trust()],
            ..Default::default()
        },
    )
    .await;
    let owner = deployed_actor(f, "deployed-device-scope-owner").await;
    let browser = login(f, &owner.registration).await;
    let device = owner.registration.payload.device_id;
    let (a_link, a) = linked_team(f, &tls, &owner, &browser, primary, primary_logins).await;
    let (b_link, b) = linked_team(f, &tls, &owner, &browser, replacement, replacement_logins).await;

    a.issue(&tls, &owner).await.problem(403, "policy.denied", false);
    verify_device_proof(&tls, primary, &primary_logins.member, &browser, &a_link, device).await;
    let a_receipt = user_ca::issued(&a.issue(&tls, &owner).await);
    user_ca::verify(&a_receipt, &a.request, &a.ca, &owner, a.org, 1);

    let (pending, cookie) = start_device_proof(&tls, &browser, &b_link, device).await;
    b.issue(&tls, &owner).await.problem(403, "policy.denied", false);
    assert_eq!(read_device_proof(&tls, &browser, &pending.proof).await, pending.proof);
    verify_callback(
        &tls,
        replacement,
        &replacement_logins.member,
        &pending.authorization_url,
        &cookie,
    )
    .await;
    let proof = read_device_proof(&tls, &browser, &pending.proof).await;
    assert_eq!(proof.attempt.status, DraftLoginStatus::Verified);
    let b_receipt = user_ca::issued(&b.issue(&tls, &owner).await);
    user_ca::verify(&b_receipt, &b.request, &b.ca, &owner, b.org, 1);
    assert_eq!(user_ca::issued(&a.issue(&tls, &owner).await), a_receipt);
}

#[tokio::test]
#[ignore = "requires two disposable independently deployed HTTPS issuers"]
async fn sqlite_deployed_issuer_scopes_device_proof_to_team() {
    let fixture = IssuerFixture::load();
    let directory = directory();
    let store = SqliteStore::open(&directory.join("store.sqlite")).await.expect("owned SQLite");
    let f = deployed_fixture(AuthBackend::Sqlite(Arc::new(store)), directory).await;
    exercise(&f, &fixture, &fixture.primary.sqlite, &fixture.replacement.sqlite).await;
    f.close().await;
}

#[cfg(feature = "postgres-integration")]
#[tokio::test]
#[ignore = "requires two disposable independently deployed HTTPS issuers"]
async fn postgres_deployed_issuer_scopes_device_proof_to_team() {
    let fixture = IssuerFixture::load();
    let (store, admin, schema, _) = crate::account_entry::tests::postgres_fixture().await;
    let f = deployed_fixture(AuthBackend::Postgres(Arc::new(store)), directory()).await;
    exercise(&f, &fixture, &fixture.primary.postgres, &fixture.replacement.postgres).await;
    f.close().await;
    crate::account_entry::tests::postgres_cleanup(admin, schema).await;
}
