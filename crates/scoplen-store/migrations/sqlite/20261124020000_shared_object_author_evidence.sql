-- SPDX-License-Identifier: AGPL-3.0-only

-- The original version owns the receipt lifetime independently of the writer's admission.
CREATE TABLE organization_shared_object_author_evidence (
    vault_id BLOB NOT NULL,
    object_id BLOB NOT NULL,
    sequence INTEGER NOT NULL,
    writer_membership_id BLOB NOT NULL CHECK (
        typeof(writer_membership_id) = 'blob' AND length(writer_membership_id) = 16
        AND substr(hex(writer_membership_id), 13, 1) = '7'
        AND substr(hex(writer_membership_id), 17, 1) IN ('8', '9', 'A', 'B')
    ),
    writer_admission_id BLOB NOT NULL CHECK (
        typeof(writer_admission_id) = 'blob' AND length(writer_admission_id) = 16
        AND substr(hex(writer_admission_id), 13, 1) = '7'
        AND substr(hex(writer_admission_id), 17, 1) IN ('8', '9', 'A', 'B')
    ),
    writer_account_signing_key BLOB NOT NULL CHECK (
        typeof(writer_account_signing_key) = 'blob' AND length(writer_account_signing_key) = 32
    ),
    device_certificate BLOB NOT NULL CHECK (
        typeof(device_certificate) = 'blob' AND length(device_certificate) BETWEEN 1 AND 4096
    ),
    authority_receipt BLOB NOT NULL CHECK (
        typeof(authority_receipt) = 'blob' AND length(authority_receipt) = 65
        AND substr(authority_receipt, 1, 1) = X'01'
    ),
    PRIMARY KEY (vault_id, object_id, sequence),
    FOREIGN KEY (vault_id, object_id, sequence)
        REFERENCES sync_object_versions(vault_id, object_id, sequence) ON DELETE CASCADE,
    FOREIGN KEY (vault_id) REFERENCES organization_shared_vaults(vault_id) ON DELETE CASCADE
);
