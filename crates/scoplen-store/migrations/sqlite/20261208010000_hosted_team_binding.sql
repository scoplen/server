-- SPDX-License-Identifier: AGPL-3.0-only

CREATE TABLE hosted_team_binding_profile (
    singleton INTEGER PRIMARY KEY NOT NULL CHECK (singleton = 1),
    deployment_origin TEXT NOT NULL,
    allocation_id TEXT NOT NULL
);

CREATE TABLE hosted_team_binding_services (
    hosting_origin TEXT PRIMARY KEY NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    credential_digest BLOB CHECK (length(credential_digest) = 32)
);
CREATE UNIQUE INDEX hosted_team_binding_services_credential ON hosted_team_binding_services (credential_digest);

CREATE TABLE hosted_team_binding_attempts (
    id BLOB PRIMARY KEY NOT NULL CHECK (length(id) = 16),
    hosting_origin TEXT NOT NULL REFERENCES hosted_team_binding_services (hosting_origin),
    deployment_origin TEXT NOT NULL,
    allocation_id TEXT NOT NULL,
    hosting_tenant_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > 0),
    organization_id BLOB CHECK (length(organization_id) = 16),
    membership_id BLOB CHECK (length(membership_id) = 16),
    account_id BLOB CHECK (length(account_id) = 16),
    browser_family_id BLOB CHECK (length(browser_family_id) = 16),
    credential_generation BLOB CHECK (length(credential_generation) = 8),
    dpop_jkt TEXT CHECK (length(dpop_jkt) = 43),
    redeemed_at_ms INTEGER CHECK (redeemed_at_ms > 0 AND redeemed_at_ms < expires_at_ms),
    CHECK ((organization_id IS NULL) = (membership_id IS NULL)),
    CHECK ((organization_id IS NULL) = (account_id IS NULL)),
    CHECK ((organization_id IS NULL) = (browser_family_id IS NULL)),
    CHECK ((organization_id IS NULL) = (credential_generation IS NULL)),
    CHECK ((organization_id IS NULL) = (dpop_jkt IS NULL)),
    CHECK (redeemed_at_ms IS NULL OR organization_id IS NOT NULL)
);
CREATE INDEX hosted_team_binding_attempts_expiry ON hosted_team_binding_attempts (expires_at_ms);

-- Keep existing Account admission debt and add three separate hosted Team write buckets.
CREATE TABLE account_entry_admission_next (
    endpoint INTEGER NOT NULL CHECK (endpoint BETWEEN 1 AND 69),
    kind INTEGER NOT NULL CHECK (kind BETWEEN 1 AND 4),
    bucket_key BLOB NOT NULL CHECK (typeof(bucket_key)='blob'),
    window_start_ms INTEGER NOT NULL CHECK (window_start_ms BETWEEN 0 AND 9223372036854715807),
    attempts INTEGER NOT NULL CHECK (attempts BETWEEN 0 AND 30),
    failure_streak INTEGER NOT NULL CHECK (failure_streak BETWEEN 0 AND 10),
    last_failure_ms INTEGER,
    cooldown_until_ms INTEGER,
    last_admitted_ms INTEGER NOT NULL CHECK (last_admitted_ms BETWEEN 1 AND 9223372036854175807),
    retire_at_ms INTEGER NOT NULL CHECK (retire_at_ms>0),
    PRIMARY KEY (endpoint,kind,bucket_key),
    CHECK (last_admitted_ms<=retire_at_ms-600000),
    CHECK (window_start_ms<=retire_at_ms-60000),
    CHECK (cooldown_until_ms IS NULL OR cooldown_until_ms<=retire_at_ms),
    CHECK ((kind=1 AND length(bucket_key) IN (4,16)) OR (kind=2 AND length(bucket_key)=32) OR (kind IN (3,4) AND length(bucket_key)=16)),
    CHECK ((failure_streak=0 AND last_failure_ms IS NULL AND cooldown_until_ms IS NULL)
        OR (failure_streak>0 AND last_failure_ms IS NOT NULL AND last_failure_ms>0
            AND cooldown_until_ms IS NOT NULL AND cooldown_until_ms>=last_failure_ms))
);
INSERT INTO account_entry_admission_next SELECT * FROM account_entry_admission;
DROP TABLE account_entry_admission;
ALTER TABLE account_entry_admission_next RENAME TO account_entry_admission;
CREATE INDEX account_entry_admission_retire ON account_entry_admission (retire_at_ms);
