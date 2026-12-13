// SPDX-License-Identifier: AGPL-3.0-only
//! Exercise the browser Owner's original Device without exporting its keys.

use std::{
    fs,
    io::{ErrorKind, Write as _},
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

use scoplen_api::{
    ProblemDetails,
    auth::AuthTokenResponse,
    certificate::CertificateIssuanceRequest,
    krl::UserCaKrl,
    organization::{OrganizationPage, OrganizationResource},
    team::TeamMemberUpdateRequest,
};
use scoplen_model::Object;
use serde_json::json;
use uuid::Uuid;

use super::super::{download, host, upload};
use super::{
    Actor, CertificateTargets, Https, InventoryType, OrganizationListQuery, Registration, Reply,
    Result, TeamMemberStatus, TeamRole, UserCaResource, asset, ca, create_team, deny_sign,
    exchange, invite, issued, member, native, policy, request, request_with_subject, sign,
    update_member,
};
use crate::write_private;

const PHASES: [&str; 6] = ["enabled", "proved", "withdrawn", "restored", "offline", "unlinked"];

fn signalled(directory: &Path, phase: &str) -> Result<bool> {
    match fs::symlink_metadata(directory.join(format!("governance-{phase}.run"))) {
        Ok(meta) if meta.is_file() && meta.len() == 0 => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        _ => Err("invalid browser governance signal"),
    }
}

async fn wait(directory: &Path, phase: &str) -> Result<()> {
    while !signalled(directory, phase)? {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

fn passed(directory: &Path, phase: &str) -> Result<()> {
    write_private(&directory.join(format!("governance-{phase}.passed")), "passed")
}

async fn snapshot(
    https: &Https,
    actor: Actor<'_>,
    org: Uuid,
    trust: &UserCaResource,
    expected: &[u64],
) -> Result<Reply> {
    let path = format!("/api/v1/orgs/{org}/certificate-authorities/{}/krl", trust.id);
    let reply = exchange(https, actor, "GET", &path, &[], &[], 200).await?;
    let krl = UserCaKrl::from_http_bytes(
        &reply.body,
        &trust.public_key,
        reply.header("content-type"),
        reply.header("cache-control"),
        reply.header("pragma"),
        reply.header("x-request-id"),
    )
    .map_err(|_| "invalid hosted CA revocation list")?;
    if krl.revoked_serials() != expected {
        return Err("hosted CA revocations differ from the native membership state");
    }
    Ok(reply)
}

fn write_snapshot(path: &Path, snapshot: &Reply) -> Result<()> {
    fs::File::create_new(path)
        .and_then(|mut file| file.write_all(&snapshot.body))
        .map_err(|_| "could not write the public CA snapshot")
}

async fn check_local_denial(
    https: &Https,
    owner: Actor<'_>,
    org: Uuid,
    input: &CertificateIssuanceRequest,
    key: Uuid,
    original: &Reply,
) -> Result<()> {
    let deny = policy(
        https,
        owner,
        org,
        "forbid(principal, action == Action::\"connect\", resource);".into(),
    )
    .await?;
    for attempt in [key, Uuid::now_v7()] {
        deny_sign(https, owner, org, input, attempt, 403).await?;
    }
    exchange(
        https,
        owner,
        "DELETE",
        &format!("/api/v1/orgs/{org}/policies/{}", deny.id),
        &[],
        &[("If-Match", &deny.etag)],
        204,
    )
    .await?;
    if sign(https, owner, org, input, key, 201).await?.body != original.body {
        return Err("Cedar recovery did not return the original governed certificate");
    }
    Ok(())
}

struct IndependentAccess<'a> {
    account: &'a Registration,
    token: &'a AuthTokenResponse,
    personal: Object,
    org: Uuid,
    input: CertificateIssuanceRequest,
    key: Uuid,
    receipt: Reply,
}

impl<'a> IndependentAccess<'a> {
    async fn during_outage(
        https: &Https,
        account: &'a Registration,
        token: &'a AuthTokenResponse,
        governed: Uuid,
    ) -> Result<Self> {
        let owner = native(account, token);
        let org = create_team(https, owner).await?.id;
        if org == governed {
            return Err("independent Organization resolved to the governed team");
        }
        let trust = ca(https, owner, org).await?;
        let target = asset(
            https,
            owner,
            org,
            InventoryType::Host,
            json!({"name":"Independent host","address":"native.example.test"}),
        )
        .await?;
        let input = request(CertificateTargets::Hosts(vec![target.id]))?;
        let key = Uuid::now_v7();
        let receipt = sign(https, owner, org, &input, key, 201).await?;
        issued(&receipt, &input, &trust, org, account, None)?;
        let personal = host(account.device.id)?;
        upload(
            https,
            &account.device,
            token,
            account.payload.personal_vault_id,
            &account.vault_key,
            &personal,
            None,
        )
        .await?;
        let access = Self { account, token, personal, org, input, key, receipt };
        access.verify(https).await?;
        Ok(access)
    }

    async fn verify(&self, https: &Https) -> Result<()> {
        let owner = native(self.account, self.token);
        if sign(https, owner, self.org, &self.input, self.key, 201).await?.body != self.receipt.body
        {
            return Err("governed membership change affected the independent Organization");
        }
        download(
            https,
            &self.account.device,
            self.token,
            (self.account.payload.personal_vault_id, &self.account.vault_key),
            &self.account.device,
            &self.personal,
            1,
        )
        .await
    }
}

async fn suspend_and_restore(
    https: &Https,
    independent: &IndependentAccess<'_>,
    second: &Registration,
    org: Uuid,
    membership: Uuid,
    trust: &UserCaResource,
    serial: u64,
) -> Result<Reply> {
    let owner = native(independent.account, independent.token);
    let current = member(https, owner, org, membership).await?;
    let body =
        TeamMemberUpdateRequest { roles: current.roles, status: TeamMemberStatus::Suspended }
            .to_json()
            .map_err(|_| "invalid last Owner suspension request")?;
    let conflict = exchange(
        https,
        owner,
        "PATCH",
        &format!("/api/v1/orgs/{org}/members/{membership}"),
        &body,
        &[("If-Match", &current.etag)],
        409,
    )
    .await?;
    let problem = ProblemDetails::from_json(&conflict.body, 4_096)
        .map_err(|_| "invalid last Owner conflict")?;
    if problem.code.as_str() != "organization.conflict"
        || problem.changed
        || member(https, owner, org, membership).await?.etag != current.etag
    {
        return Err("last Owner protection did not preserve the original membership");
    }
    snapshot(https, owner, org, trust, &[]).await?;
    let token = second.device.authenticate(https).await?;
    let other = native(second, &token);
    let id = invite(https, owner, other, second, org).await?;
    update_member(https, owner, org, id, TeamRole::Owner, TeamMemberStatus::Active).await?;
    update_member(https, other, org, membership, TeamRole::Owner, TeamMemberStatus::Suspended)
        .await?;
    let path = format!("/api/v1/orgs/{org}/certificate-authorities/{}/krl", trust.id);
    exchange(https, owner, "GET", &path, &[], &[], 404).await?;
    independent.verify(https).await?;
    let revoked = snapshot(https, other, org, trust, &[serial]).await?;
    update_member(https, other, org, membership, TeamRole::Owner, TeamMemberStatus::Active).await?;
    if snapshot(https, owner, org, trust, &[serial]).await?.body != revoked.body {
        return Err("restoring the original Owner changed the CA revocation list");
    }
    update_member(https, owner, org, id, TeamRole::Member, TeamMemberStatus::Active).await?;
    Ok(revoked)
}

struct Probe {
    child: Child,
    serial: u64,
}

impl Drop for Probe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Probe {
    async fn connect(
        directory: &Path,
        image: &str,
        subject: &ssh_key::PrivateKey,
        certificate: &str,
        ca: &str,
        initial: &Reply,
    ) -> Result<Self> {
        let signed = ssh_key::Certificate::from_openssh(certificate)
            .map_err(|_| "invalid hosted certificate")?;
        let mount = directory
            .to_str()
            .filter(|s| !s.contains([',', '"', '\r', '\n']))
            .ok_or("unsupported OpenSSH probe mount path")?;
        fs::create_dir(directory).map_err(|_| "OpenSSH probe directory must be new")?;
        write_snapshot(&directory.join("initial.krl"), initial)?;
        write_private(&directory.join("ca.pub"), ca)?;
        write_private(&directory.join("certificate.pub"), certificate)?;
        write_private(&directory.join("principals"), &signed.valid_principals().join("\n"))?;
        let script = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../scripts/governed-ssh-probe.sh"
        ))
        .replace("\r\n", "\n");
        // Only the ephemeral SSH subject goes through stdin. The disposable
        // container cannot see the parent fixture or the signing Device.
        let private = subject
            .to_openssh(ssh_key::LineEnding::LF)
            .map_err(|_| "encode ephemeral OpenSSH subject")?;
        let mut probe = Self {
            serial: signed.serial(),
            child: Command::new("docker")
                .args([
                    "run",
                    "--rm",
                    "-i",
                    "--pull",
                    "never",
                    "--network",
                    "none",
                    "--entrypoint",
                    "sh",
                ])
                .args(["--tmpfs", "/run/governed-ssh:mode=0755", "--mount"])
                .arg(format!("type=bind,source={mount},target=/fixture"))
                .args([image, "-c", &script, "governed-ssh", "--key-stdin"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|_| "start isolated OpenSSH probe")?,
        };
        probe
            .child
            .stdin
            .take()
            .ok_or("missing OpenSSH input")?
            .write_all(private.as_bytes())
            .map_err(|_| "send ephemeral OpenSSH subject")?;
        probe.wait_for(&directory.join("connected")).await?;
        Ok(probe)
    }

    async fn wait_for(&mut self, signal: &Path) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(30), async {
            while !signal.is_file() {
                if self.child.try_wait().map_err(|_| "inspect isolated OpenSSH probe")?.is_some() {
                    return Err("OpenSSH did not accept the governed certificate");
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok(())
        })
        .await
        .map_err(|_| "timed out checking the governed SSH session")?
    }

    async fn install(mut self, directory: &Path, revoked: &Reply) -> Result<()> {
        write_snapshot(&directory.join("revoked.krl"), revoked)?;
        write_private(&directory.join("install"), "install")?;
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if let Some(status) =
                    self.child.try_wait().map_err(|_| "inspect OpenSSH completion")?
                {
                    return if status.success() && directory.join("enforced").is_file() {
                        Ok(())
                    } else {
                        Err("OpenSSH did not enforce the hosted CA revocation boundary")
                    };
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .map_err(|_| "timed out verifying the existing SSH certificate")?
    }
}

async fn prepare_target(
    https: &Https,
    actor: Actor<'_>,
    account_id: Uuid,
) -> Result<(OrganizationResource, UserCaResource, CertificateTargets)> {
    let reply = exchange(https, actor, "GET", "/api/v1/orgs", &[], &[], 200).await?;
    let teams = OrganizationPage::from_json(&reply.body)
        .map_err(|_| "browser governance Organization discovery failed")?;
    teams
        .validate_for_account(account_id, OrganizationListQuery::default())
        .map_err(|_| "browser governance Organization does not belong to the Owner")?;
    let [team] = teams.items.as_slice() else {
        return Err("expected one browser-created Organization");
    };
    if teams.next_cursor.is_some() {
        return Err("browser governance Organization discovery was incomplete");
    }
    let org = team.id;
    let trust = ca(https, actor, org).await?;
    let host = asset(
        https,
        actor,
        org,
        InventoryType::Host,
        json!({"name":"Governed host","address":"governed.example.test"}),
    )
    .await?;
    Ok((team.clone(), trust, CertificateTargets::Hosts(vec![host.id])))
}

async fn check_outage(
    https: &Https,
    actor: Actor<'_>,
    org: Uuid,
    input: &CertificateIssuanceRequest,
    key: Uuid,
) -> Result<()> {
    for attempt in [key, Uuid::now_v7()] {
        let reply = sign(https, actor, org, input, attempt, 503).await?;
        let failure = ProblemDetails::from_json(&reply.body, 4_096)
            .map_err(|_| "invalid governance outage problem")?;
        if failure.status != 503
            || failure.code.as_str() != "organization.storage_unavailable"
            || failure.changed
            || !failure.retryable
            || reply.header("etag").is_some()
        {
            return Err("certificate governance did not fail closed during the outage");
        }
    }
    Ok(())
}

pub(in crate::account) async fn verify(
    https: &Https,
    owner: &Registration,
    second: &Registration,
    directory: &Path,
    ssh_image: Option<&str>,
) -> Result<()> {
    for phase in PHASES {
        if signalled(directory, phase)? {
            return Err("browser governance signal already present");
        }
    }
    passed(directory, "accounts")?;
    wait(directory, "enabled").await?;
    let token = owner.device.authenticate(https).await?;
    let actor = native(owner, &token);
    let (team, trust, targets) = prepare_target(https, actor, owner.payload.account_id).await?;
    let org = team.id;
    let (input, subject) = request_with_subject(targets)?;
    deny_sign(https, actor, org, &input, Uuid::now_v7(), 403).await?;
    passed(directory, "enabled")?;

    wait(directory, "proved").await?;
    let token = owner.device.refresh(https, token).await?;
    let actor = native(owner, &token);
    let key = Uuid::now_v7();
    let original = sign(https, actor, org, &input, key, 201).await?;
    let receipt = issued(&original, &input, &trust, org, owner, None)?;
    if sign(https, actor, org, &input, key, 201).await?.body != original.body {
        return Err("governance receipt recovery changed the certificate");
    }
    check_local_denial(https, actor, org, &input, key, &original).await?;
    passed(directory, "cedar")?;
    let ssh = directory.join("governed-ssh");
    let mut probe = match ssh_image {
        Some(image) => {
            let initial = snapshot(https, actor, org, &trust, &[]).await?;
            Some(
                Probe::connect(
                    &ssh,
                    image,
                    &subject,
                    &receipt.certificate,
                    &trust.public_key,
                    &initial,
                )
                .await?,
            )
        }
        None => None,
    };
    drop(subject);
    passed(directory, "proved")?;

    wait(directory, "withdrawn").await?;
    for attempt in [key, Uuid::now_v7()] {
        deny_sign(https, actor, org, &input, attempt, 403).await?;
    }
    if let Some(active) = &mut probe {
        snapshot(https, actor, org, &trust, &[]).await?;
        write_private(&ssh.join("offboarded"), "withdrawn")?;
        active.wait_for(&ssh.join("usable")).await?;
        passed(directory, "ssh")?;
    }
    passed(directory, "withdrawn")?;
    wait(directory, "restored").await?;
    if sign(https, actor, org, &input, key, 201).await?.body != original.body {
        return Err("the restored permission renewed the original certificate");
    }
    passed(directory, "restored")?;

    wait(directory, "offline").await?;
    // Both Organizations use the same Account's ten attempts per minute.
    // Eight requests followed Device proof and seven more follow the outage.
    tokio::time::sleep(Duration::from_secs(61)).await;
    check_outage(https, actor, org, &input, key).await?;
    let independent = Box::pin(IndependentAccess::during_outage(https, owner, &token, org)).await?;
    passed(directory, "native")?;
    passed(directory, "offline")?;
    wait(directory, "unlinked").await?;
    for attempt in [key, Uuid::now_v7()] {
        deny_sign(https, actor, org, &input, attempt, 403).await?;
    }
    if let Some(active) = probe {
        let revoked = Box::pin(suspend_and_restore(
            https,
            &independent,
            second,
            org,
            team.membership.id,
            &trust,
            active.serial,
        ))
        .await?;
        active.install(&ssh, &revoked).await?;
        passed(directory, "krl")?;
    }
    passed(directory, "unlinked")
}
