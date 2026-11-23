-- SPDX-License-Identifier: AGPL-3.0-only

CREATE UNIQUE INDEX organization_shared_vault_recipient_exact
    ON organization_shared_vault_recipients(vault_id, account_id, membership_id);

CREATE TABLE organization_shared_vault_admissions (
    vault_id BLOB NOT NULL,
    account_id BLOB NOT NULL,
    membership_id BLOB NOT NULL,
    admission_id BLOB NOT NULL CHECK (
        typeof(admission_id) = 'blob' AND length(admission_id) = 16
        AND substr(hex(admission_id), 13, 1) = '7'
        AND substr(hex(admission_id), 17, 1) IN ('8', '9', 'A', 'B')
    ),
    PRIMARY KEY (vault_id, account_id),
    UNIQUE (admission_id),
    UNIQUE (vault_id, account_id, admission_id),
    FOREIGN KEY (vault_id, account_id, membership_id)
        REFERENCES organization_shared_vault_recipients(vault_id, account_id, membership_id) ON DELETE CASCADE
);

-- Store the original public-key publications independently of current Account and Membership state.
-- The matching sync_vault_member_keys row owns the encrypted wrap and the lifetime of its evidence.
CREATE TABLE organization_shared_vault_key_evidence (
    vault_id BLOB NOT NULL,
    account_id BLOB NOT NULL,
    epoch INTEGER NOT NULL CHECK (epoch BETWEEN 1 AND 4294967295),
    admission_id BLOB NOT NULL,
    operation INTEGER NOT NULL CHECK (operation IN (1, 2, 3)),
    author_account_id BLOB NOT NULL CHECK (typeof(author_account_id) = 'blob' AND length(author_account_id) = 16),
    author_membership_id BLOB NOT NULL CHECK (typeof(author_membership_id) = 'blob' AND length(author_membership_id) = 16),
    author_key_revision BLOB NOT NULL CHECK (typeof(author_key_revision) = 'blob' AND length(author_key_revision) = 8 AND hex(author_key_revision) <> '0000000000000000'),
    author_signing_key BLOB NOT NULL CHECK (typeof(author_signing_key) = 'blob' AND length(author_signing_key) = 32),
    author_kem_key BLOB NOT NULL CHECK (typeof(author_kem_key) = 'blob' AND length(author_kem_key) = 32),
    recipient_key_revision BLOB NOT NULL CHECK (typeof(recipient_key_revision) = 'blob' AND length(recipient_key_revision) = 8 AND hex(recipient_key_revision) <> '0000000000000000'),
    recipient_signing_key BLOB NOT NULL CHECK (typeof(recipient_signing_key) = 'blob' AND length(recipient_signing_key) = 32),
    recipient_kem_key BLOB NOT NULL CHECK (typeof(recipient_kem_key) = 'blob' AND length(recipient_kem_key) = 32),
    authority_receipt BLOB NOT NULL CHECK (typeof(authority_receipt) = 'blob' AND length(authority_receipt) = 73),
    PRIMARY KEY (vault_id, account_id, epoch),
    FOREIGN KEY (vault_id, account_id, admission_id)
        REFERENCES organization_shared_vault_admissions(vault_id, account_id, admission_id) ON DELETE CASCADE,
    FOREIGN KEY (vault_id, account_id, epoch)
        REFERENCES sync_vault_member_keys(vault_id, account_id, epoch) ON DELETE CASCADE
);
