-- SPDX-License-Identifier: AGPL-3.0-only

-- The original version owns the receipt lifetime independently of the writer's admission.
CREATE TABLE organization_shared_object_author_evidence (
    vault_id BYTEA NOT NULL,
    object_id BYTEA NOT NULL,
    sequence BIGINT NOT NULL,
    writer_membership_id BYTEA NOT NULL CHECK (
        octet_length(writer_membership_id) = 16
        AND substr(encode(writer_membership_id, 'hex'), 13, 1) = '7'
        AND substr(encode(writer_membership_id, 'hex'), 17, 1) IN ('8', '9', 'a', 'b')
    ),
    writer_admission_id BYTEA NOT NULL CHECK (
        octet_length(writer_admission_id) = 16
        AND substr(encode(writer_admission_id, 'hex'), 13, 1) = '7'
        AND substr(encode(writer_admission_id, 'hex'), 17, 1) IN ('8', '9', 'a', 'b')
    ),
    writer_account_signing_key BYTEA NOT NULL CHECK (octet_length(writer_account_signing_key) = 32),
    device_certificate BYTEA NOT NULL CHECK (octet_length(device_certificate) BETWEEN 1 AND 4096),
    authority_receipt BYTEA NOT NULL CHECK (
        octet_length(authority_receipt) = 65
        AND substring(authority_receipt from 1 for 1) = decode('01', 'hex')
    ),
    PRIMARY KEY (vault_id, object_id, sequence),
    FOREIGN KEY (vault_id, object_id, sequence)
        REFERENCES sync_object_versions(vault_id, object_id, sequence) ON DELETE CASCADE,
    FOREIGN KEY (vault_id) REFERENCES organization_shared_vaults(vault_id) ON DELETE CASCADE
);
