-- SPDX-License-Identifier: AGPL-3.0-only

-- Bound to the native Account/browser family, the selected Device, and the reviewed link.
-- After a callback is claimed, only the attempt outcome and its public expiry can remain.
CREATE TABLE organization_auth_device_attempts (
    id BYTEA NOT NULL PRIMARY KEY CHECK (CASE WHEN octet_length(id)=16 THEN get_byte(id,6)>>4=7 AND (get_byte(id,8)&192)=128 ELSE FALSE END),
    organization_id BYTEA NOT NULL,
    membership_id BYTEA NOT NULL,
    account_id BYTEA NOT NULL,
    family_id BYTEA NOT NULL,
    device_id BYTEA NOT NULL REFERENCES identity_devices(device_id) ON DELETE CASCADE,
    link_id BYTEA NOT NULL REFERENCES organization_auth_links(id) ON DELETE CASCADE,
    connection_revision BYTEA NOT NULL CHECK (octet_length(connection_revision)=16),
    link_generation BIGINT NOT NULL CHECK (link_generation>=0),
    state_digest BYTEA NOT NULL CHECK (octet_length(state_digest)=32),
    browser_digest BYTEA NOT NULL CHECK (octet_length(browser_digest)=32),
    nonce_digest BYTEA NOT NULL CHECK (octet_length(nonce_digest)=32),
    phase TEXT NOT NULL CHECK (phase IN ('pending','claimed','verified','failed')),
    verifier BYTEA CHECK (verifier IS NULL OR octet_length(verifier) BETWEEN 80 AND 8192),
    proof_expires_at_ms BIGINT CHECK (proof_expires_at_ms IS NULL OR proof_expires_at_ms BETWEEN 1 AND 253402300799999),
    created_at_ms BIGINT NOT NULL CHECK (created_at_ms BETWEEN 1 AND 253402300799999),
    expires_at_ms BIGINT NOT NULL CHECK (expires_at_ms BETWEEN 1 AND 253402300799999 AND expires_at_ms>created_at_ms AND expires_at_ms<=created_at_ms+300000),
    FOREIGN KEY (organization_id,membership_id,account_id) REFERENCES organization_memberships(organization_id,id,account_id) ON DELETE CASCADE,
    FOREIGN KEY (family_id,account_id) REFERENCES account_browser_families(family_id,account_id) ON DELETE CASCADE,
    CHECK ((phase='pending' AND verifier IS NOT NULL AND proof_expires_at_ms IS NULL)
        OR (phase IN ('claimed','failed') AND verifier IS NULL AND proof_expires_at_ms IS NULL)
        OR (phase='verified' AND verifier IS NULL AND proof_expires_at_ms IS NOT NULL))
);
CREATE UNIQUE INDEX organization_auth_device_attempts_state ON organization_auth_device_attempts(state_digest);
CREATE UNIQUE INDEX organization_auth_device_attempts_inflight ON organization_auth_device_attempts(family_id) WHERE phase IN ('pending','claimed');
CREATE INDEX organization_auth_device_attempts_expiry ON organization_auth_device_attempts(expires_at_ms,id);
CREATE INDEX organization_auth_device_attempts_membership ON organization_auth_device_attempts(organization_id,membership_id);

-- The authenticated subject exists only inside a Device- and revision-bound encrypted envelope.
CREATE TABLE organization_auth_device_proofs (
    organization_id BYTEA NOT NULL,
    membership_id BYTEA NOT NULL,
    account_id BYTEA NOT NULL,
    device_id BYTEA NOT NULL REFERENCES identity_devices(device_id) ON DELETE CASCADE,
    link_id BYTEA NOT NULL REFERENCES organization_auth_links(id) ON DELETE CASCADE,
    connection_revision BYTEA NOT NULL CHECK (octet_length(connection_revision)=16),
    link_generation BIGINT NOT NULL CHECK (link_generation>=0),
    encrypted_subject BYTEA NOT NULL CHECK (octet_length(encrypted_subject) BETWEEN 80 AND 8192),
    authenticated_at_ms BIGINT NOT NULL CHECK (authenticated_at_ms BETWEEN 1000 AND 253402257599000 AND authenticated_at_ms%1000=0),
    expires_at_ms BIGINT NOT NULL CHECK (expires_at_ms=authenticated_at_ms+43200000),
    PRIMARY KEY (organization_id,membership_id,device_id),
    FOREIGN KEY (organization_id,membership_id,account_id) REFERENCES organization_memberships(organization_id,id,account_id) ON DELETE CASCADE
);
CREATE INDEX organization_auth_device_proofs_expiry ON organization_auth_device_proofs(expires_at_ms,organization_id,membership_id,device_id);
