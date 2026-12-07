// SPDX-License-Identifier: AGPL-3.0-only
//! Independent public HTTPS requests through a controller-owned PostgreSQL restart.

use super::{
    Duration, Https, MAX_ORGANIZATION_PROBLEM_BYTES, Path, PersonalConsumer, ProblemDetails,
    Result, online_backup, verify_team, verify_team_isolation,
};

async fn verify_denials(https: &Https, account: &PersonalConsumer, team_path: &str) -> Result<()> {
    let proof = Some((&account.device.keys.signing, Some(account.token.access_token.as_str())));
    let vault_path = format!(
        "/sync/v1/vaults/{}/snapshot?after=0&limit=10",
        account.account.payload.personal_vault_id
    );
    let (personal, team) = tokio::time::timeout(Duration::from_secs(45), async {
        tokio::try_join!(
            https.request("GET", &vault_path, &[], proof, None, 503),
            https.request("GET", team_path, &[], proof, None, 503),
        )
    })
    .await
    .map_err(|_| "storage outage refusals exceeded the deadline")??;

    let personal =
        ProblemDetails::from_cbor(&personal).map_err(|_| "Personal outage problem invalid")?;
    let team = ProblemDetails::from_json(&team, MAX_ORGANIZATION_PROBLEM_BYTES)
        .map_err(|_| "team outage problem invalid")?;
    for (problem, code) in
        [(personal, "sync.storage_unavailable"), (team, "organization.storage_unavailable")]
    {
        if problem.status != 503
            || problem.code.as_str() != code
            || problem.changed
            || !problem.retryable
        {
            return Err("unexpected public storage outage problem");
        }
    }
    Ok(())
}

pub(super) async fn verify(https: &Https, directory: &Path) -> Result<()> {
    let mut first = PersonalConsumer::new(https).await?.exchange(https).await?;
    let mut second = PersonalConsumer::new(https).await?.exchange(https).await?;
    let first_team =
        verify_team(https, &first.device, &first.token, first.account.payload.account_id).await?;
    let second_team =
        verify_team(https, &second.device, &second.token, second.account.payload.account_id)
            .await?;
    verify_team_isolation(https, &first, &first_team, &second, &second_team).await?;

    online_backup::ready(directory, "postgres-recovery.ready")?;
    online_backup::wait(directory, "postgres-recovery.down").await?;
    verify_denials(https, &first, &format!("/api/v1/orgs/{}", first_team.resource.id)).await?;
    online_backup::ready(directory, "postgres-recovery.denied")?;
    online_backup::wait(directory, "postgres-recovery.resume").await?;

    first = first.refresh(https).await?;
    second = second.refresh(https).await?;
    verify_team_isolation(https, &first, &first_team, &second, &second_team).await?;
    first.read_personal_from_original_device(https).await?;
    second.read_personal_from_original_device(https).await
}
