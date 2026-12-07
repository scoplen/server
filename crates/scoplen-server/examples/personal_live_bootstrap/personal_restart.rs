// SPDX-License-Identifier: AGPL-3.0-only
//! Personal-only hosted restart through the public Account, Device and sync APIs.

use super::{
    Https, MAX_ORGANIZATION_PROBLEM_BYTES, OrganizationCreateRequest, Path, PersonalConsumer,
    ProblemDetails, Result, Uuid, audit, await_restart, credentials,
    require_absent_checkpoint_file,
};

async fn verify_team_creation_disabled(https: &Https, consumer: &PersonalConsumer) -> Result<()> {
    let actor = audit::native(&consumer.account, &consumer.first_token);
    let body = OrganizationCreateRequest::new("Disposable Personal-only policy check")
        .and_then(|request| request.to_json())
        .map_err(|_| "team creation request invalid")?;
    let key = Uuid::now_v7().to_string();
    let reply = audit::exchange(
        https,
        actor,
        "POST",
        "/api/v1/orgs",
        &body,
        &[("Idempotency-Key", &key)],
        403,
    )
    .await?;
    let problem = ProblemDetails::from_json(&reply.body, MAX_ORGANIZATION_PROBLEM_BYTES)
        .map_err(|_| "team creation denial invalid")?;
    if problem.status != 403
        || problem.code.as_str() != "policy.denied"
        || problem.changed
        || problem.retryable
        || reply.header("etag").is_some()
    {
        return Err("Personal-only team creation denial differs");
    }
    Ok(())
}

pub(super) async fn verify(https: &Https, directory: &Path) -> Result<()> {
    for name in [
        "personal-restart.ready",
        "personal-restart.resume",
        "personal-restart-acceptance.json",
        "account-acceptance.json",
    ] {
        require_absent_checkpoint_file(&directory.join(name))?;
    }
    let first = PersonalConsumer::new(https).await?;
    let second = PersonalConsumer::new(https).await?;
    for consumer in [&first, &second] {
        if consumer.first_token.refresh_expires_in <= 240
            || consumer.token.refresh_expires_in <= 240
        {
            return Err("native refresh lifetime cannot span the bounded restart check");
        }
        consumer.open_original_host(https).await?;
    }
    verify_team_creation_disabled(https, &first).await?;
    await_restart(directory, "personal-restart").await?;

    // Each admitted Device reopens the pre-restart Host and signs its edit. The
    // original Device rotates its retained token and verifies the new revision.
    let first = first.refresh(https).await?.exchange(https).await?;
    let second = second.refresh(https).await?.exchange(https).await?;
    verify_team_creation_disabled(https, &first).await?;
    Box::pin(credentials::verify(https, first, second)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, time::Duration};

    #[tokio::test]
    async fn personal_checkpoint_requires_its_own_exact_resume() {
        for (signal, expected) in
            [("resume\n", Ok(())), ("resume", Err("invalid restart resume signal"))]
        {
            let scratch = crate::tests::Scratch::new();
            fs::create_dir(&scratch.0).unwrap();
            crate::write_private(&scratch.0.join("team-restart.resume"), "resume").unwrap();
            let controller = async {
                let ready = scratch.0.join("personal-restart.ready");
                while !ready.exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                assert_eq!(fs::read(ready).unwrap(), b"ready\n");
                assert!(!scratch.0.join("team-restart.ready").exists());
                fs::write(scratch.0.join("personal-restart.resume"), signal).unwrap();
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(await_restart(&scratch.0, "personal-restart"), controller)
            })
            .await
            .expect("bounded checkpoint");
            assert_eq!(result, expected);
        }
    }
}
