-- SPDX-License-Identifier: AGPL-3.0-only

CREATE TABLE organization_auth_governance (
    organization_id BYTEA NOT NULL PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    revision BYTEA NOT NULL UNIQUE CHECK (octet_length(revision)=16 AND get_byte(revision,6) >> 4 = 7 AND (get_byte(revision,8) & 192) = 128),
    status TEXT NOT NULL CHECK (status IN ('enabled','needs_review','disabled')),
    connection_revision BYTEA CHECK (connection_revision IS NULL OR (octet_length(connection_revision)=16 AND get_byte(connection_revision,6) >> 4 = 7 AND (get_byte(connection_revision,8) & 192) = 128)),
    application_id TEXT CHECK (application_id COLLATE "C" ~ '^app_[A-Za-z0-9]{1,124}$'),
    installation_id TEXT CHECK (installation_id COLLATE "C" ~ '^ins_[A-Za-z0-9]{1,124}$'),
    trust_fingerprint BYTEA CHECK (octet_length(trust_fingerprint)=32),
    credential BYTEA CHECK (octet_length(credential) BETWEEN 114 AND 1137),
    CHECK ((status='disabled' AND connection_revision IS NULL AND application_id IS NULL AND installation_id IS NULL)
        OR (status<>'disabled' AND connection_revision IS NOT NULL AND application_id IS NOT NULL AND installation_id IS NOT NULL)),
    CHECK ((status='enabled' AND trust_fingerprint IS NOT NULL AND credential IS NOT NULL)
        OR (status<>'enabled' AND trust_fingerprint IS NULL AND credential IS NULL))
);

ALTER TABLE account_entry_admission DROP CONSTRAINT account_entry_admission_endpoint_check;
ALTER TABLE account_entry_admission ADD CONSTRAINT account_entry_admission_endpoint_check CHECK (endpoint BETWEEN 1 AND 66);
