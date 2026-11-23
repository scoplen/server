-- SPDX-License-Identifier: AGPL-3.0-only

CREATE UNIQUE INDEX organization_shared_vault_recipient_exact
    ON organization_shared_vault_recipients(vault_id, account_id, membership_id);

CREATE TABLE organization_shared_vault_admissions (
    vault_id BYTEA NOT NULL,
    account_id BYTEA NOT NULL,
    membership_id BYTEA NOT NULL,
    admission_id BYTEA NOT NULL CHECK (
        octet_length(admission_id) = 16
        AND substring(encode(admission_id, 'hex'), 13, 1) = '7'
        AND substring(encode(admission_id, 'hex'), 17, 1) IN ('8', '9', 'a', 'b')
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
    vault_id BYTEA NOT NULL,
    account_id BYTEA NOT NULL,
    epoch BIGINT NOT NULL CHECK (epoch BETWEEN 1 AND 4294967295),
    admission_id BYTEA NOT NULL,
    operation BIGINT NOT NULL CHECK (operation IN (1, 2, 3)),
    author_account_id BYTEA NOT NULL CHECK (octet_length(author_account_id) = 16),
    author_membership_id BYTEA NOT NULL CHECK (octet_length(author_membership_id) = 16),
    author_key_revision BYTEA NOT NULL CHECK (octet_length(author_key_revision) = 8 AND encode(author_key_revision, 'hex') <> '0000000000000000'),
    author_signing_key BYTEA NOT NULL CHECK (octet_length(author_signing_key) = 32),
    author_kem_key BYTEA NOT NULL CHECK (octet_length(author_kem_key) = 32),
    recipient_key_revision BYTEA NOT NULL CHECK (octet_length(recipient_key_revision) = 8 AND encode(recipient_key_revision, 'hex') <> '0000000000000000'),
    recipient_signing_key BYTEA NOT NULL CHECK (octet_length(recipient_signing_key) = 32),
    recipient_kem_key BYTEA NOT NULL CHECK (octet_length(recipient_kem_key) = 32),
    authority_receipt BYTEA NOT NULL CHECK (octet_length(authority_receipt) = 73),
    PRIMARY KEY (vault_id, account_id, epoch),
    FOREIGN KEY (vault_id, account_id, admission_id)
        REFERENCES organization_shared_vault_admissions(vault_id, account_id, admission_id) ON DELETE CASCADE,
    FOREIGN KEY (vault_id, account_id, epoch)
        REFERENCES sync_vault_member_keys(vault_id, account_id, epoch) ON DELETE CASCADE
);
