-- SPDX-License-Identifier: AGPL-3.0-only

CREATE TABLE hosted_team_binding_profile (
    singleton BIGINT PRIMARY KEY NOT NULL CHECK (singleton = 1),
    deployment_origin TEXT NOT NULL,
    allocation_id TEXT NOT NULL
);

CREATE TABLE hosted_team_binding_services (
    hosting_origin TEXT PRIMARY KEY NOT NULL,
    generation BIGINT NOT NULL CHECK (generation > 0),
    credential_digest BYTEA CHECK (octet_length(credential_digest) = 32)
);
CREATE UNIQUE INDEX hosted_team_binding_services_credential ON hosted_team_binding_services (credential_digest);

CREATE TABLE hosted_team_binding_attempts (
    id BYTEA PRIMARY KEY NOT NULL CHECK (octet_length(id) = 16),
    hosting_origin TEXT NOT NULL REFERENCES hosted_team_binding_services (hosting_origin),
    deployment_origin TEXT NOT NULL,
    allocation_id TEXT NOT NULL,
    hosting_tenant_id TEXT NOT NULL,
    generation BIGINT NOT NULL CHECK (generation > 0),
    expires_at_ms BIGINT NOT NULL CHECK (expires_at_ms > 0),
    organization_id BYTEA CHECK (octet_length(organization_id) = 16),
    membership_id BYTEA CHECK (octet_length(membership_id) = 16),
    account_id BYTEA CHECK (octet_length(account_id) = 16),
    browser_family_id BYTEA CHECK (octet_length(browser_family_id) = 16),
    credential_generation BYTEA CHECK (octet_length(credential_generation) = 8),
    dpop_jkt TEXT CHECK (length(dpop_jkt) = 43),
    redeemed_at_ms BIGINT CHECK (redeemed_at_ms > 0 AND redeemed_at_ms < expires_at_ms),
    CHECK ((organization_id IS NULL) = (membership_id IS NULL)),
    CHECK ((organization_id IS NULL) = (account_id IS NULL)),
    CHECK ((organization_id IS NULL) = (browser_family_id IS NULL)),
    CHECK ((organization_id IS NULL) = (credential_generation IS NULL)),
    CHECK ((organization_id IS NULL) = (dpop_jkt IS NULL)),
    CHECK (redeemed_at_ms IS NULL OR organization_id IS NOT NULL)
);
CREATE INDEX hosted_team_binding_attempts_expiry ON hosted_team_binding_attempts (expires_at_ms);

ALTER TABLE account_entry_admission DROP CONSTRAINT account_entry_admission_endpoint_check;
ALTER TABLE account_entry_admission ADD CONSTRAINT account_entry_admission_endpoint_check CHECK (endpoint BETWEEN 1 AND 69);
