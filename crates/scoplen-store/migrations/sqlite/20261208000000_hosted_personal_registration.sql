-- SPDX-License-Identifier: AGPL-3.0-only

CREATE TABLE hosted_personal_registration_profile (
    singleton INTEGER PRIMARY KEY NOT NULL CHECK (singleton = 1),
    deployment_origin TEXT NOT NULL
);

CREATE TABLE hosted_personal_services (
    hosting_origin TEXT PRIMARY KEY NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    credential_digest BLOB CHECK (length(credential_digest) = 32)
);
CREATE UNIQUE INDEX hosted_personal_services_credential ON hosted_personal_services (credential_digest);

CREATE TABLE hosted_personal_grants (
    id BLOB PRIMARY KEY NOT NULL CHECK (length(id) = 16),
    hosting_origin TEXT NOT NULL REFERENCES hosted_personal_services (hosting_origin),
    hosting_tenant_id TEXT NOT NULL,
    allocation_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    grant_digest BLOB NOT NULL CHECK (length(grant_digest) = 32),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > 0),
    canceled INTEGER NOT NULL DEFAULT 0 CHECK (canceled IN (0, 1)),
    account_id BLOB CHECK (length(account_id) = 16),
    registered_at_ms INTEGER CHECK (registered_at_ms > 0 AND registered_at_ms < expires_at_ms),
    CHECK ((account_id IS NULL) = (registered_at_ms IS NULL)),
    CHECK (NOT canceled OR account_id IS NULL)
);
CREATE INDEX hosted_personal_grants_allocation ON hosted_personal_grants (hosting_origin, allocation_id);
CREATE INDEX hosted_personal_grants_expiry ON hosted_personal_grants (expires_at_ms) WHERE account_id IS NULL;
CREATE INDEX hosted_personal_grants_digest ON hosted_personal_grants (grant_digest) WHERE account_id IS NULL;
CREATE UNIQUE INDEX hosted_personal_grants_receipt ON hosted_personal_grants (hosting_origin, allocation_id) WHERE account_id IS NOT NULL;

ALTER TABLE account_request_challenges ADD COLUMN hosted_personal_grant_id BLOB
    CHECK (hosted_personal_grant_id IS NULL OR (length(hosted_personal_grant_id) = 16 AND kind = 1 AND intent = 1));
