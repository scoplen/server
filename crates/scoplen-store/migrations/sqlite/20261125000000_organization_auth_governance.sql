-- SPDX-License-Identifier: AGPL-3.0-only

CREATE TABLE organization_auth_governance (
    organization_id BLOB NOT NULL PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    revision BLOB NOT NULL UNIQUE CHECK (typeof(revision)='blob' AND length(revision)=16 AND substr(hex(revision),13,1)='7' AND substr(hex(revision),17,1) IN ('8','9','A','B')),
    status TEXT NOT NULL CHECK (status IN ('enabled','needs_review','disabled')),
    connection_revision BLOB CHECK (connection_revision IS NULL OR (typeof(connection_revision)='blob' AND length(connection_revision)=16 AND substr(hex(connection_revision),13,1)='7' AND substr(hex(connection_revision),17,1) IN ('8','9','A','B'))),
    application_id TEXT CHECK (length(application_id) BETWEEN 5 AND 128 AND substr(application_id,1,4)='app_' AND substr(application_id,5) NOT GLOB '*[^A-Za-z0-9]*'),
    installation_id TEXT CHECK (length(installation_id) BETWEEN 5 AND 128 AND substr(installation_id,1,4)='ins_' AND substr(installation_id,5) NOT GLOB '*[^A-Za-z0-9]*'),
    trust_fingerprint BLOB CHECK (typeof(trust_fingerprint)='blob' AND length(trust_fingerprint)=32 OR trust_fingerprint IS NULL),
    credential BLOB CHECK (typeof(credential)='blob' AND length(credential) BETWEEN 114 AND 1137 OR credential IS NULL),
    CHECK ((status='disabled' AND connection_revision IS NULL AND application_id IS NULL AND installation_id IS NULL)
        OR (status<>'disabled' AND connection_revision IS NOT NULL AND application_id IS NOT NULL AND installation_id IS NOT NULL)),
    CHECK ((status='enabled' AND trust_fingerprint IS NOT NULL AND credential IS NOT NULL)
        OR (status<>'enabled' AND trust_fingerprint IS NULL AND credential IS NULL))
);

-- Preserve admission debt when adding independent governance write buckets.
CREATE TABLE account_entry_admission_next (
    endpoint INTEGER NOT NULL CHECK (endpoint BETWEEN 1 AND 66),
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
