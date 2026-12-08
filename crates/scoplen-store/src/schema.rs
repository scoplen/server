// SPDX-License-Identifier: AGPL-3.0-only
//! Logical schema checks shared by the SQLite and PostgreSQL migration tests.

use std::collections::{BTreeMap, BTreeSet};

#[cfg(feature = "postgres-integration")]
use sqlx::PgPool;
use sqlx::{Row, SqlitePool};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum LogicalType {
    Boolean,
    Bytes,
    Integer,
    Text,
}

#[derive(Clone, Copy, Debug)]
struct ColumnSpec {
    name: &'static str,
    kind: LogicalType,
    nullable: bool,
    primary_key: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ForeignKey {
    source_column: &'static str,
    target_table: &'static str,
    target_column: &'static str,
}

#[derive(Clone, Copy, Debug)]
struct IndexSpec {
    name: &'static str,
    columns: &'static [&'static str],
}

#[derive(Clone, Copy, Debug)]
struct TableSpec {
    name: &'static str,
    columns: &'static [ColumnSpec],
    foreign_keys: &'static [ForeignKey],
    indexes: &'static [IndexSpec],
}

const ORGANIZATIONS: TableSpec = TableSpec {
    name: "organizations",
    columns: &[
        ColumnSpec { name: "id", kind: LogicalType::Bytes, nullable: false, primary_key: true },
        ColumnSpec { name: "name", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "updated_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "dissolved_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "view_revision",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[],
};

const ORGANIZATION_MEMBERSHIPS: TableSpec = TableSpec {
    name: "organization_memberships",
    columns: &[
        ColumnSpec { name: "id", kind: LogicalType::Bytes, nullable: false, primary_key: true },
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "status", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "roles_json",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "updated_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "auth_link_generation",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "organization_id",
            target_table: "organizations",
            target_column: "id",
        },
        ForeignKey {
            source_column: "account_id",
            target_table: "identity_accounts",
            target_column: "account_id",
        },
    ],
    indexes: &[
        IndexSpec {
            name: "organization_memberships_account",
            columns: &["account_id", "organization_id"],
        },
        IndexSpec {
            name: "organization_memberships_owner_id",
            columns: &["organization_id", "id"],
        },
        IndexSpec {
            name: "organization_memberships_link_writer",
            columns: &["organization_id", "id", "account_id"],
        },
    ],
};

const ORGANIZATION_INVITATIONS: TableSpec = TableSpec {
    name: "organization_invitations",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec { name: "id", kind: LogicalType::Bytes, nullable: false, primary_key: true },
        ColumnSpec {
            name: "recipient_account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "recipient_username",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "issuer_account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "roles_json",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "password_verifier",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "status", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "wrong_passwords",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "membership_id",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "updated_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "organization_id",
            target_table: "organizations",
            target_column: "id",
        },
        ForeignKey {
            source_column: "recipient_account_id",
            target_table: "identity_accounts",
            target_column: "account_id",
        },
        ForeignKey {
            source_column: "issuer_account_id",
            target_table: "identity_accounts",
            target_column: "account_id",
        },
        ForeignKey {
            source_column: "membership_id",
            target_table: "organization_memberships",
            target_column: "id",
        },
    ],
    indexes: &[],
};

const ORGANIZATION_OPERATION_RECEIPTS: TableSpec = TableSpec {
    name: "organization_operation_receipts",
    columns: &[
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "idempotency_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "operation",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "request_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "invitation_id",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "response_json",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "account_id",
            target_table: "identity_accounts",
            target_column: "account_id",
        },
        ForeignKey {
            source_column: "organization_id",
            target_table: "organizations",
            target_column: "id",
        },
    ],
    indexes: &[IndexSpec {
        name: "organization_operation_receipts_expiry",
        columns: &["expires_at_ms"],
    }],
};

const ORGANIZATION_CREATION_RECEIPTS: TableSpec = TableSpec {
    name: "organization_creation_receipts",
    columns: &[
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "idempotency_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "request_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "organization_id",
            target_table: "organizations",
            target_column: "id",
        },
        ForeignKey {
            source_column: "account_id",
            target_table: "identity_accounts",
            target_column: "account_id",
        },
    ],
    indexes: &[IndexSpec {
        name: "organization_creation_receipts_expiry",
        columns: &["expires_at_ms"],
    }],
};

const AUDIT_EVENTS: TableSpec = TableSpec {
    name: "audit_events",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "sequence",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "previous_hash",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "event_bytes",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "event_hash",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "organization_id",
        target_table: "organizations",
        target_column: "id",
    }],
    indexes: &[IndexSpec {
        name: "audit_events_by_hash",
        columns: &["organization_id", "event_hash"],
    }],
};

const AUDIT_CHECKPOINTS: TableSpec = TableSpec {
    name: "audit_checkpoints",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "sequence",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "head_hash",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "signature",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "signed_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "organization_id",
        target_table: "organizations",
        target_column: "id",
    }],
    indexes: &[],
};

const DEPLOYMENT_AUDIT_EVENTS: TableSpec = TableSpec {
    name: "deployment_audit_events",
    columns: &[
        ColumnSpec {
            name: "sequence",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "previous_hash",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "event_bytes",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "event_hash",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[],
};

const DEPLOYMENT_AUDIT_CHECKPOINTS: TableSpec = TableSpec {
    name: "deployment_audit_checkpoints",
    columns: &[
        ColumnSpec {
            name: "sequence",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "head_hash",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "signature",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "signed_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[],
};

const DEVICE_ACCESS_TOKEN_KEYS: TableSpec = TableSpec {
    name: "device_access_token_keys",
    columns: &[
        ColumnSpec { name: "kid", kind: LogicalType::Text, nullable: false, primary_key: true },
        ColumnSpec {
            name: "public_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "encrypted_seed",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "activated_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "retired_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "verify_until_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "active_slot",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec {
        name: "device_access_token_keys_one_active",
        columns: &["active_slot"],
    }],
};

const OPERATOR_ACCESS_TOKEN_KEYS: TableSpec = TableSpec {
    name: "operator_access_token_keys",
    columns: &[
        ColumnSpec { name: "kid", kind: LogicalType::Text, nullable: false, primary_key: true },
        ColumnSpec {
            name: "public_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "encrypted_seed",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "activated_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "retired_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "verify_until_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "active_slot",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec {
        name: "operator_access_token_keys_one_active",
        columns: &["active_slot"],
    }],
};

const SYNC_VAULTS: TableSpec = TableSpec {
    name: "sync_vaults",
    columns: &[
        ColumnSpec {
            name: "vault_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec { name: "kind", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "current_seq",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "purge_horizon",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "rotation_pending",
            kind: LogicalType::Boolean,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec { name: "sync_vaults_id_kind", columns: &["vault_id", "kind"] }],
};

const ORGANIZATION_SHARED_VAULTS: TableSpec = TableSpec {
    name: "organization_shared_vaults",
    columns: &[
        ColumnSpec {
            name: "vault_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "kind", kind: LogicalType::Text, nullable: false, primary_key: false },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "organization_id",
            target_table: "organizations",
            target_column: "id",
        },
        ForeignKey {
            source_column: "vault_id",
            target_table: "sync_vaults",
            target_column: "vault_id",
        },
        ForeignKey { source_column: "kind", target_table: "sync_vaults", target_column: "kind" },
    ],
    indexes: &[],
};

const ORGANIZATION_SHARED_VAULT_RECIPIENTS: TableSpec = TableSpec {
    name: "organization_shared_vault_recipients",
    columns: &[
        ColumnSpec {
            name: "vault_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "membership_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "organization_id",
            target_table: "organization_shared_vaults",
            target_column: "organization_id",
        },
        ForeignKey {
            source_column: "vault_id",
            target_table: "organization_shared_vaults",
            target_column: "vault_id",
        },
        ForeignKey {
            source_column: "organization_id",
            target_table: "organization_memberships",
            target_column: "organization_id",
        },
        ForeignKey {
            source_column: "membership_id",
            target_table: "organization_memberships",
            target_column: "id",
        },
        ForeignKey {
            source_column: "account_id",
            target_table: "organization_memberships",
            target_column: "account_id",
        },
        ForeignKey {
            source_column: "vault_id",
            target_table: "sync_vault_members",
            target_column: "vault_id",
        },
        ForeignKey {
            source_column: "account_id",
            target_table: "sync_vault_members",
            target_column: "account_id",
        },
    ],
    indexes: &[
        IndexSpec {
            name: "organization_shared_vault_recipients_membership",
            columns: &["organization_id", "membership_id"],
        },
        IndexSpec {
            name: "organization_shared_vault_recipient_exact",
            columns: &["vault_id", "account_id", "membership_id"],
        },
    ],
};

const ORGANIZATION_SHARED_VAULT_ADMISSIONS: TableSpec = TableSpec {
    name: "organization_shared_vault_admissions",
    columns: &[
        ColumnSpec {
            name: "vault_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "membership_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "admission_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "vault_id",
            target_table: "organization_shared_vault_recipients",
            target_column: "vault_id",
        },
        ForeignKey {
            source_column: "account_id",
            target_table: "organization_shared_vault_recipients",
            target_column: "account_id",
        },
        ForeignKey {
            source_column: "membership_id",
            target_table: "organization_shared_vault_recipients",
            target_column: "membership_id",
        },
    ],
    indexes: &[],
};

const ORGANIZATION_SHARED_VAULT_KEY_EVIDENCE: TableSpec = TableSpec {
    name: "organization_shared_vault_key_evidence",
    columns: &[
        ColumnSpec {
            name: "vault_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "epoch",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "admission_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "operation",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "author_account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "author_membership_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "author_key_revision",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "author_signing_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "author_kem_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "recipient_key_revision",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "recipient_signing_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "recipient_kem_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "authority_receipt",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "vault_id",
            target_table: "organization_shared_vault_admissions",
            target_column: "vault_id",
        },
        ForeignKey {
            source_column: "account_id",
            target_table: "organization_shared_vault_admissions",
            target_column: "account_id",
        },
        ForeignKey {
            source_column: "admission_id",
            target_table: "organization_shared_vault_admissions",
            target_column: "admission_id",
        },
        ForeignKey {
            source_column: "vault_id",
            target_table: "sync_vault_member_keys",
            target_column: "vault_id",
        },
        ForeignKey {
            source_column: "account_id",
            target_table: "sync_vault_member_keys",
            target_column: "account_id",
        },
        ForeignKey {
            source_column: "epoch",
            target_table: "sync_vault_member_keys",
            target_column: "epoch",
        },
    ],
    indexes: &[],
};

const SYNC_PERSONAL_VAULTS: TableSpec = TableSpec {
    name: "sync_personal_vaults",
    columns: &[
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "vault_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "key_epoch",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "wrapped_vault_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "vault_id",
        target_table: "sync_vaults",
        target_column: "vault_id",
    }],
    indexes: &[],
};

const SYNC_VAULT_MEMBERS: TableSpec = TableSpec {
    name: "sync_vault_members",
    columns: &[
        ColumnSpec {
            name: "vault_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec { name: "role", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "key_epoch",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "wrapped_vault_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "vault_id",
        target_table: "sync_vaults",
        target_column: "vault_id",
    }],
    indexes: &[IndexSpec {
        name: "sync_vault_members_by_account",
        columns: &["account_id", "vault_id"],
    }],
};

const SYNC_VAULT_MEMBER_KEYS: TableSpec = TableSpec {
    name: "sync_vault_member_keys",
    columns: &[
        ColumnSpec {
            name: "vault_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "epoch",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "wrapped_vault_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "vault_id",
            target_table: "sync_vault_members",
            target_column: "vault_id",
        },
        ForeignKey {
            source_column: "account_id",
            target_table: "sync_vault_members",
            target_column: "account_id",
        },
    ],
    indexes: &[IndexSpec {
        name: "sync_vault_member_keys_by_vault_epoch",
        columns: &["vault_id", "epoch", "account_id"],
    }],
};

const SYNC_VAULT_RETIRED_EPOCHS: TableSpec = TableSpec {
    name: "sync_vault_retired_epochs",
    columns: &[
        ColumnSpec {
            name: "vault_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "epoch",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "vault_id",
        target_table: "sync_vaults",
        target_column: "vault_id",
    }],
    indexes: &[IndexSpec {
        name: "sync_vault_retired_epochs_by_vault",
        columns: &["vault_id", "epoch"],
    }],
};

const SYNC_OBJECTS: TableSpec = TableSpec {
    name: "sync_objects",
    columns: &[
        ColumnSpec {
            name: "vault_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "object_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "sequence",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "envelope",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "tombstone",
            kind: LogicalType::Boolean,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "signer_device_id",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "key_epoch",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "written_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "vault_id",
        target_table: "sync_vaults",
        target_column: "vault_id",
    }],
    indexes: &[IndexSpec {
        name: "sync_objects_by_vault_sequence",
        columns: &["vault_id", "sequence"],
    }],
};

const SYNC_OBJECT_VERSIONS: TableSpec = TableSpec {
    name: "sync_object_versions",
    columns: &[
        ColumnSpec {
            name: "vault_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "object_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "sequence",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "envelope",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "tombstone",
            kind: LogicalType::Boolean,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "signer_device_id",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "key_epoch",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "written_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "vault_id",
        target_table: "sync_vaults",
        target_column: "vault_id",
    }],
    indexes: &[IndexSpec {
        name: "sync_versions_by_vault_sequence",
        columns: &["vault_id", "sequence"],
    }],
};

const ORGANIZATION_SHARED_OBJECT_AUTHOR_EVIDENCE: TableSpec = TableSpec {
    name: "organization_shared_object_author_evidence",
    columns: &[
        ColumnSpec {
            name: "vault_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "object_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "sequence",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "writer_membership_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "writer_admission_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "writer_account_signing_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "device_certificate",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "authority_receipt",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "vault_id",
            target_table: "sync_object_versions",
            target_column: "vault_id",
        },
        ForeignKey {
            source_column: "object_id",
            target_table: "sync_object_versions",
            target_column: "object_id",
        },
        ForeignKey {
            source_column: "sequence",
            target_table: "sync_object_versions",
            target_column: "sequence",
        },
        ForeignKey {
            source_column: "vault_id",
            target_table: "organization_shared_vaults",
            target_column: "vault_id",
        },
    ],
    indexes: &[],
};

const SYNC_ACKS: TableSpec = TableSpec {
    name: "sync_acks",
    columns: &[
        ColumnSpec {
            name: "vault_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "device_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "cursor",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "acknowledged_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "vault_id",
        target_table: "sync_vaults",
        target_column: "vault_id",
    }],
    indexes: &[],
};

const ACCOUNT_KEY_BUNDLES: TableSpec = TableSpec {
    name: "sync_account_key_bundles",
    columns: &[
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "revision",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "account_signing_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "account_kem_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "recovery_blob",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "signature",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "updated_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "accepted_put_cbor",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[],
};

const ACCOUNT_KEY_DEVICE_WRAPS: TableSpec = TableSpec {
    name: "sync_account_key_device_wraps",
    columns: &[
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "device_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "wrapped_ark",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "account_id",
        target_table: "sync_account_key_bundles",
        target_column: "account_id",
    }],
    indexes: &[
        IndexSpec {
            name: "sync_account_key_device_wraps_by_account",
            columns: &["account_id", "device_id"],
        },
        IndexSpec { name: "sync_account_key_device_wraps_by_device", columns: &["device_id"] },
    ],
};

const ACCOUNT_KEY_CERTIFICATES: TableSpec = TableSpec {
    name: "sync_account_key_certificates",
    columns: &[
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "certificate",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec {
        name: "sync_account_key_certificates_by_account",
        columns: &["account_id"],
    }],
};

const ACCOUNT_KEY_REVOCATIONS: TableSpec = TableSpec {
    name: "sync_account_key_revocations",
    columns: &[
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "revocation",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec {
        name: "sync_account_key_revocations_by_account",
        columns: &["account_id"],
    }],
};

const IDENTITY_ACCOUNTS: TableSpec = TableSpec {
    name: "identity_accounts",
    columns: &[
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec { name: "email", kind: LogicalType::Text, nullable: true, primary_key: false },
        ColumnSpec {
            name: "password_owned",
            kind: LogicalType::Boolean,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "account_signing_public_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "account_kem_public_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[],
};

const IDENTITY_DEVICES: TableSpec = TableSpec {
    name: "identity_devices",
    columns: &[
        ColumnSpec {
            name: "device_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "certificate",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "active",
            kind: LogicalType::Boolean,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "account_id",
        target_table: "identity_accounts",
        target_column: "account_id",
    }],
    indexes: &[IndexSpec {
        name: "identity_devices_by_account",
        columns: &["account_id", "device_id"],
    }],
};

const PERSONAL_INVITATIONS: TableSpec = TableSpec {
    name: "personal_invitations",
    columns: &[
        ColumnSpec {
            name: "invitation_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "token_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "trusted_origin",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "issuer_operator_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "issued_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "consumed_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "consumed_account_id",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "consumed_account_id",
        target_table: "identity_accounts",
        target_column: "account_id",
    }],
    indexes: &[IndexSpec { name: "personal_invitations_by_expiry", columns: &["expires_at_ms"] }],
};

const PERSONAL_ADMISSION: TableSpec = TableSpec {
    name: "personal_admission",
    columns: &[
        ColumnSpec { name: "kind", kind: LogicalType::Integer, nullable: false, primary_key: true },
        ColumnSpec {
            name: "bucket_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "window_start_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "attempts",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "failure_streak",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "last_failure_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "cooldown_until_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "retain_until_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec {
        name: "personal_admission_by_retention",
        columns: &["retain_until_ms"],
    }],
};

const PERSONAL_INVITATION_ADMISSION: TableSpec = TableSpec {
    name: "personal_invitation_admission",
    columns: &[
        ColumnSpec { name: "kind", kind: LogicalType::Integer, nullable: false, primary_key: true },
        ColumnSpec {
            name: "bucket_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "window_start_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "attempts",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "retain_until_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec {
        name: "personal_invitation_admission_by_retention",
        columns: &["retain_until_ms"],
    }],
};

const JOBS: TableSpec = TableSpec {
    name: "jobs",
    columns: &[
        ColumnSpec { name: "id", kind: LogicalType::Bytes, nullable: false, primary_key: true },
        ColumnSpec { name: "kind", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "payload",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "available_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "attempts",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "lease_owner",
            kind: LogicalType::Text,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "lease_until_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "finished_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "last_error",
            kind: LogicalType::Text,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec {
        name: "jobs_claim_order",
        columns: &["finished_at_ms", "available_at_ms", "lease_until_ms", "created_at_ms", "id"],
    }],
};

const DEVICE_AUTH_CHALLENGES: TableSpec = TableSpec {
    name: "device_auth_challenges",
    columns: &[
        ColumnSpec {
            name: "nonce_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "device_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "issued_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "consumed_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec { name: "device_auth_challenges_by_expiry", columns: &["expires_at_ms"] }],
};

const DEVICE_REFRESH_FAMILIES: TableSpec = TableSpec {
    name: "device_refresh_families",
    columns: &[
        ColumnSpec {
            name: "family_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "device_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "dpop_jkt",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "audience",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "scope", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "revoked_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "account_id",
            target_table: "identity_accounts",
            target_column: "account_id",
        },
        ForeignKey {
            source_column: "device_id",
            target_table: "identity_devices",
            target_column: "device_id",
        },
    ],
    indexes: &[
        IndexSpec { name: "device_refresh_families_by_expiry", columns: &["expires_at_ms"] },
        IndexSpec {
            name: "device_refresh_families_by_device",
            columns: &["device_id", "expires_at_ms"],
        },
    ],
};

const DEVICE_REFRESH_TOKENS: TableSpec = TableSpec {
    name: "device_refresh_tokens",
    columns: &[
        ColumnSpec {
            name: "token_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "family_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "issued_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "spent_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "family_id",
        target_table: "device_refresh_families",
        target_column: "family_id",
    }],
    indexes: &[
        IndexSpec { name: "device_refresh_tokens_one_live", columns: &["family_id"] },
        IndexSpec {
            name: "device_refresh_tokens_by_family",
            columns: &["family_id", "issued_at_ms"],
        },
    ],
};

const DEVICE_DPOP_REPLAYS: TableSpec = TableSpec {
    name: "device_dpop_replays",
    columns: &[
        ColumnSpec {
            name: "dpop_jkt",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "jti_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "retain_until_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec {
        name: "device_dpop_replays_by_retention",
        columns: &["retain_until_ms"],
    }],
};

const DEVICE_AUTH_ADMISSION: TableSpec = TableSpec {
    name: "device_auth_admission",
    columns: &[
        ColumnSpec {
            name: "endpoint",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec { name: "kind", kind: LogicalType::Integer, nullable: false, primary_key: true },
        ColumnSpec {
            name: "bucket_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "window_start_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "attempts",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "failure_streak",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "last_failure_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "cooldown_until_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "retain_until_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec {
        name: "device_auth_admission_by_retention",
        columns: &["retain_until_ms"],
    }],
};

const OPERATOR_AUTH_ADMISSION: TableSpec = TableSpec {
    name: "operator_auth_admission",
    columns: DEVICE_AUTH_ADMISSION.columns,
    foreign_keys: &[],
    indexes: &[IndexSpec {
        name: "operator_auth_admission_by_retention",
        columns: &["retain_until_ms"],
    }],
};

const OPERATOR_DPOP_REPLAYS: TableSpec = TableSpec {
    name: "operator_dpop_replays",
    columns: DEVICE_DPOP_REPLAYS.columns,
    foreign_keys: &[],
    indexes: &[IndexSpec {
        name: "operator_dpop_replays_by_retention",
        columns: &["retain_until_ms"],
    }],
};

const DEPLOYMENT_OPERATORS: TableSpec = TableSpec {
    name: "deployment_operators",
    columns: &[
        ColumnSpec {
            name: "operator_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "active",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_s",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[],
};

const OPERATOR_CREDENTIALS: TableSpec = TableSpec {
    name: "operator_credentials",
    columns: &[
        ColumnSpec {
            name: "credential_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "operator_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "user_handle",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "trusted_origin",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "rp_id", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "credential_version",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "credential_state",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "active",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_s",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "operator_id",
        target_table: "deployment_operators",
        target_column: "operator_id",
    }],
    indexes: &[],
};

const OPERATOR_SETUP: TableSpec = TableSpec {
    name: "operator_setup",
    columns: &[
        ColumnSpec {
            name: "singleton",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "token_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "trusted_origin",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "issued_at_s",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_s",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "completed_at_s",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[],
};

const OPERATOR_CEREMONIES: TableSpec = TableSpec {
    name: "operator_ceremonies",
    columns: &[
        ColumnSpec {
            name: "ceremony_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "purpose",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "operator_id",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "setup_digest",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "browser_jkt",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "trusted_origin",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "rp_id", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "issued_at_s",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_s",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "state_version",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "library_state",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "consumed_at_s",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec { name: "operator_ceremonies_by_expiry", columns: &["expires_at_s"] }],
};

const OPERATOR_REFRESH_FAMILIES: TableSpec = TableSpec {
    name: "operator_refresh_families",
    columns: &[
        ColumnSpec {
            name: "family_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "principal_kind",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "operator_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "credential_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "dpop_jkt",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "trusted_origin",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "audience",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "scope", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "revoked_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "operator_id",
            target_table: "deployment_operators",
            target_column: "operator_id",
        },
        ForeignKey {
            source_column: "credential_id",
            target_table: "operator_credentials",
            target_column: "credential_id",
        },
    ],
    indexes: &[
        IndexSpec { name: "operator_refresh_families_by_expiry", columns: &["expires_at_ms"] },
        IndexSpec {
            name: "operator_refresh_families_by_operator",
            columns: &["operator_id", "expires_at_ms"],
        },
    ],
};
const OPERATOR_REFRESH_TOKENS: TableSpec = TableSpec {
    name: "operator_refresh_tokens",
    columns: DEVICE_REFRESH_TOKENS.columns,
    foreign_keys: &[ForeignKey {
        source_column: "family_id",
        target_table: "operator_refresh_families",
        target_column: "family_id",
    }],
    indexes: &[IndexSpec { name: "operator_refresh_tokens_by_family", columns: &["family_id"] }],
};

const PAIRING_SESSIONS: TableSpec = TableSpec {
    name: "pairing_sessions",
    columns: &[
        ColumnSpec {
            name: "pairing_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "trusted_origin",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "responder_device_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "capability_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "initiator_device_id",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "retain_until_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "state", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "slot_count",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "payload_bytes",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "approval_fingerprint",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "completed_revision",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[
        IndexSpec { name: "pairing_sessions_by_retention", columns: &["retain_until_ms"] },
        IndexSpec { name: "pairing_sessions_by_expiry", columns: &["state", "expires_at_ms"] },
    ],
};

const PAIRING_SLOTS: TableSpec = TableSpec {
    name: "pairing_slots",
    columns: &[
        ColumnSpec {
            name: "pairing_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "slot_index",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "payload",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "payload_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "pairing_id",
        target_table: "pairing_sessions",
        target_column: "pairing_id",
    }],
    indexes: &[],
};

const PAIRING_ADMISSION: TableSpec = TableSpec {
    name: "pairing_admission",
    columns: &[
        ColumnSpec {
            name: "endpoint",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec { name: "kind", kind: LogicalType::Integer, nullable: false, primary_key: true },
        ColumnSpec {
            name: "bucket_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "window_start_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "attempts",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "failure_streak",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "last_failure_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "cooldown_until_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "retain_until_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec { name: "pairing_admission_by_retention", columns: &["retain_until_ms"] }],
};

const SYNC_WRITE_ADMISSION: TableSpec = TableSpec {
    name: "sync_write_admission",
    columns: &[
        ColumnSpec {
            name: "device_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "requests_per_second",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "burst", kind: LogicalType::Bytes, nullable: false, primary_key: false },
        ColumnSpec {
            name: "tokens",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "refill_origin_ns",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "retire_at_ns",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec {
        name: "sync_write_admission_by_retirement",
        columns: &["retire_at_ns", "device_id"],
    }],
};

const SYNC_WRITE_ADMISSION_CLOCK: TableSpec = TableSpec {
    name: "sync_write_admission_clock",
    columns: &[
        ColumnSpec {
            name: "singleton",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "retired_through_ns",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[],
};

const ACCOUNT_PASSWORD_PROBE_KEY: TableSpec = TableSpec {
    name: "account_password_probe_key",
    columns: &[
        ColumnSpec {
            name: "singleton",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "encrypted_key",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[],
};

const ACCOUNT_PASSWORD_BOOTSTRAP: TableSpec = TableSpec {
    name: "account_password_bootstrap",
    columns: &[
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec { name: "origin", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "username",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "credential_generation",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "password_profile",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "password_salt",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "verifier",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "password_ark",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "personal_vault_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "account_signing_public_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "account_kem_public_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "account_id",
        target_table: "identity_accounts",
        target_column: "account_id",
    }],
    indexes: &[],
};

const ACCOUNT_OPERATION_RECEIPTS: TableSpec = TableSpec {
    name: "account_operation_receipts",
    columns: &[
        ColumnSpec {
            name: "operation_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "personal_vault_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "device_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "request_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "kind",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "device_signing_public_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "device_kem_public_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "account_signing_public_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "admitted_key_revision",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "credential_generation",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "committed_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "account_id",
        target_table: "identity_accounts",
        target_column: "account_id",
    }],
    indexes: &[
        IndexSpec { name: "account_operation_receipts_account", columns: &["account_id"] },
        IndexSpec {
            name: "account_operation_receipts_signing",
            columns: &["device_signing_public_key"],
        },
        IndexSpec { name: "account_operation_receipts_kem", columns: &["device_kem_public_key"] },
        IndexSpec { name: "account_operation_receipts_enrolled_device", columns: &["device_id"] },
    ],
};

const ACCOUNT_USED_IDS: TableSpec = TableSpec {
    name: "account_used_ids",
    columns: &[ColumnSpec {
        name: "digest",
        kind: LogicalType::Bytes,
        nullable: false,
        primary_key: true,
    }],
    foreign_keys: &[],
    indexes: &[],
};

const ACCOUNT_ID_RETENTION_GUARD: TableSpec = TableSpec {
    name: "account_id_retention_guard",
    columns: &[
        ColumnSpec {
            name: "singleton",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "row_ceiling",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "maintenance",
            kind: LogicalType::Boolean,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[],
};

const ACCOUNT_ENTRY_STATE: TableSpec = TableSpec {
    name: "account_entry_state",
    columns: &[
        ColumnSpec {
            name: "singleton",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "time_high_water_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "rate_rows",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "challenge_rows",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "last_cleanup_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[],
};

const ACCOUNT_ENTRY_ADMISSION: TableSpec = TableSpec {
    name: "account_entry_admission",
    columns: &[
        ColumnSpec {
            name: "endpoint",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec { name: "kind", kind: LogicalType::Integer, nullable: false, primary_key: true },
        ColumnSpec {
            name: "bucket_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "window_start_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "attempts",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "failure_streak",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "last_failure_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "cooldown_until_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "last_admitted_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "retire_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec { name: "account_entry_admission_retire", columns: &["retire_at_ms"] }],
};

const ACCOUNT_REQUEST_CHALLENGES: TableSpec = TableSpec {
    name: "account_request_challenges",
    columns: &[
        ColumnSpec {
            name: "attempt_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "nonce_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "origin_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "kind",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "intent",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "operation_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "device_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "issued_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "hosted_personal_grant_id",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec {
        name: "account_request_challenges_expiry",
        columns: &["expires_at_ms"],
    }],
};

const HOSTED_PERSONAL_REGISTRATION_PROFILE: TableSpec = TableSpec {
    name: "hosted_personal_registration_profile",
    columns: &[
        ColumnSpec {
            name: "singleton",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "deployment_origin",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[],
};

const HOSTED_PERSONAL_SERVICES: TableSpec = TableSpec {
    name: "hosted_personal_services",
    columns: &[
        ColumnSpec {
            name: "hosting_origin",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "generation",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "credential_digest",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec {
        name: "hosted_personal_services_credential",
        columns: &["credential_digest"],
    }],
};

const HOSTED_PERSONAL_GRANTS: TableSpec = TableSpec {
    name: "hosted_personal_grants",
    columns: &[
        ColumnSpec { name: "id", kind: LogicalType::Bytes, nullable: false, primary_key: true },
        ColumnSpec {
            name: "hosting_origin",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "hosting_tenant_id",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "allocation_id",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "generation",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "grant_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "canceled",
            kind: LogicalType::Boolean,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "registered_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "hosting_origin",
        target_table: "hosted_personal_services",
        target_column: "hosting_origin",
    }],
    indexes: &[
        IndexSpec {
            name: "hosted_personal_grants_allocation",
            columns: &["hosting_origin", "allocation_id"],
        },
        IndexSpec { name: "hosted_personal_grants_expiry", columns: &["expires_at_ms"] },
        IndexSpec { name: "hosted_personal_grants_digest", columns: &["grant_digest"] },
        IndexSpec {
            name: "hosted_personal_grants_receipt",
            columns: &["hosting_origin", "allocation_id"],
        },
    ],
};

const HOSTED_TEAM_BINDING_PROFILE: TableSpec = TableSpec {
    name: "hosted_team_binding_profile",
    columns: &[
        ColumnSpec {
            name: "singleton",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "deployment_origin",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "allocation_id",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[],
};

const HOSTED_TEAM_BINDING_SERVICES: TableSpec = TableSpec {
    name: "hosted_team_binding_services",
    columns: &[
        ColumnSpec {
            name: "hosting_origin",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "generation",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "credential_digest",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec {
        name: "hosted_team_binding_services_credential",
        columns: &["credential_digest"],
    }],
};

const HOSTED_TEAM_BINDING_ATTEMPTS: TableSpec = TableSpec {
    name: "hosted_team_binding_attempts",
    columns: &[
        ColumnSpec { name: "id", kind: LogicalType::Bytes, nullable: false, primary_key: true },
        ColumnSpec {
            name: "hosting_origin",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "deployment_origin",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "allocation_id",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "hosting_tenant_id",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "generation",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "membership_id",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "browser_family_id",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "credential_generation",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "dpop_jkt",
            kind: LogicalType::Text,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "redeemed_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "hosting_origin",
        target_table: "hosted_team_binding_services",
        target_column: "hosting_origin",
    }],
    indexes: &[IndexSpec {
        name: "hosted_team_binding_attempts_expiry",
        columns: &["expires_at_ms"],
    }],
};

const ACCOUNT_BROWSER_FAMILIES: TableSpec = TableSpec {
    name: "account_browser_families",
    columns: &[
        ColumnSpec {
            name: "family_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "credential_generation",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "dpop_jkt",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "trusted_origin",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "scope", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "revoked_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "account_id",
        target_table: "identity_accounts",
        target_column: "account_id",
    }],
    indexes: &[
        IndexSpec { name: "account_browser_families_expiry", columns: &["expires_at_ms"] },
        IndexSpec {
            name: "account_browser_families_account",
            columns: &["account_id", "expires_at_ms"],
        },
        IndexSpec {
            name: "account_browser_families_link_writer",
            columns: &["family_id", "account_id"],
        },
    ],
};

const ACCOUNT_BROWSER_ACCESS_TOKENS: TableSpec = TableSpec {
    name: "account_browser_access_tokens",
    columns: &[
        ColumnSpec {
            name: "token_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "family_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "issued_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "family_id",
        target_table: "account_browser_families",
        target_column: "family_id",
    }],
    indexes: &[
        IndexSpec { name: "account_browser_access_expiry", columns: &["expires_at_ms"] },
        IndexSpec { name: "account_browser_access_family", columns: &["family_id"] },
    ],
};

const ACCOUNT_BROWSER_REFRESH_TOKENS: TableSpec = TableSpec {
    name: "account_browser_refresh_tokens",
    columns: &[
        ColumnSpec {
            name: "token_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "family_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "issued_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "spent_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "family_id",
        target_table: "account_browser_families",
        target_column: "family_id",
    }],
    indexes: &[IndexSpec { name: "account_browser_refresh_family", columns: &["family_id"] }],
};

const ACCOUNT_PASSWORD_ATTEMPTS: TableSpec = TableSpec {
    name: "account_password_attempts",
    columns: &[
        ColumnSpec {
            name: "purpose",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "browser_jkt",
            kind: LogicalType::Text,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "attempt_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "origin_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "username",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "password_profile",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "password_salt",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "issued_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[IndexSpec { name: "account_password_attempts_expiry", columns: &["expires_at_ms"] }],
};

const ACCOUNT_ADMISSION_CAPABILITIES: TableSpec = TableSpec {
    name: "account_admission_capabilities",
    columns: &[
        ColumnSpec {
            name: "token_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "credential_generation",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "snapshot_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "issued_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "account_id",
        target_table: "identity_accounts",
        target_column: "account_id",
    }],
    indexes: &[
        IndexSpec { name: "account_admission_capabilities_expiry", columns: &["expires_at_ms"] },
        IndexSpec { name: "account_admission_capabilities_account", columns: &["account_id"] },
    ],
};

const ORGANIZATION_INVENTORY_VAULTS: TableSpec = TableSpec {
    name: "organization_inventory_vaults",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "vault_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "organization_id",
            target_table: "organizations",
            target_column: "id",
        },
        ForeignKey {
            source_column: "vault_id",
            target_table: "sync_vaults",
            target_column: "vault_id",
        },
    ],
    indexes: &[],
};

const ORGANIZATION_INVENTORY_OBJECTS: TableSpec = TableSpec {
    name: "organization_inventory_objects",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "vault_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "object_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "object_type",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "response_json",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "updated_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "organization_id",
            target_table: "organization_inventory_vaults",
            target_column: "organization_id",
        },
        ForeignKey {
            source_column: "vault_id",
            target_table: "organization_inventory_vaults",
            target_column: "vault_id",
        },
    ],
    indexes: &[IndexSpec {
        name: "organization_inventory_directory",
        columns: &["organization_id", "object_type", "object_id"],
    }],
};

const ORGANIZATION_INVENTORY_REFERENCES: TableSpec = TableSpec {
    name: "organization_inventory_references",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "source_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "target_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "organization_id",
            target_table: "organization_inventory_objects",
            target_column: "organization_id",
        },
        ForeignKey {
            source_column: "source_id",
            target_table: "organization_inventory_objects",
            target_column: "object_id",
        },
        ForeignKey {
            source_column: "organization_id",
            target_table: "organization_inventory_objects",
            target_column: "organization_id",
        },
        ForeignKey {
            source_column: "target_id",
            target_table: "organization_inventory_objects",
            target_column: "object_id",
        },
    ],
    indexes: &[IndexSpec {
        name: "organization_inventory_incoming",
        columns: &["organization_id", "target_id"],
    }],
};

const ORGANIZATION_AUTH_DRAFTS: TableSpec = TableSpec {
    name: "organization_auth_drafts",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "generation",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "issuer", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "organization_id",
        target_table: "organizations",
        target_column: "id",
    }],
    indexes: &[
        IndexSpec { name: "organization_auth_drafts_generation", columns: &["generation"] },
        IndexSpec {
            name: "organization_auth_drafts_owner_generation",
            columns: &["organization_id", "generation"],
        },
    ],
};

const ORGANIZATION_AUTH_DRAFT_RECEIPTS: TableSpec = TableSpec {
    name: "organization_auth_draft_receipts",
    columns: &[
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "origin_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "idempotency_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "request_digest",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "generation",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "account_id",
        target_table: "identity_accounts",
        target_column: "account_id",
    }],
    indexes: &[IndexSpec {
        name: "organization_auth_draft_receipts_expiry",
        columns: &["expires_at_ms"],
    }],
};

const ORGANIZATION_AUTH_DRAFT_TESTS: TableSpec = TableSpec {
    name: "organization_auth_draft_tests",
    columns: &[
        ColumnSpec { name: "id", kind: LogicalType::Bytes, nullable: false, primary_key: true },
        ColumnSpec {
            name: "generation",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "family_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "state_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "browser_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "nonce_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "trust_fingerprint",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "provider",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "phase", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "credentials",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "generation",
            target_table: "organization_auth_drafts",
            target_column: "generation",
        },
        ForeignKey {
            source_column: "family_id",
            target_table: "account_browser_families",
            target_column: "family_id",
        },
    ],
    indexes: &[
        IndexSpec { name: "organization_auth_draft_tests_state", columns: &["state_digest"] },
        IndexSpec { name: "organization_auth_draft_tests_live_family", columns: &["family_id"] },
        IndexSpec { name: "organization_auth_draft_tests_family", columns: &["family_id"] },
        IndexSpec { name: "organization_auth_draft_tests_generation", columns: &["generation"] },
        IndexSpec {
            name: "organization_auth_draft_tests_expiry",
            columns: &["expires_at_ms", "id"],
        },
    ],
};

const ORGANIZATION_AUTH_CONNECTIONS: TableSpec = TableSpec {
    name: "organization_auth_connections",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "revision",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "status", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec { name: "issuer", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "client_id",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "space_id",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "provider",
            kind: LogicalType::Text,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "trust_fingerprint",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "credential",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "organization_id",
        target_table: "organizations",
        target_column: "id",
    }],
    indexes: &[IndexSpec {
        name: "organization_auth_connections_revision",
        columns: &["revision"],
    }],
};

const ORGANIZATION_AUTH_CONNECTION_ACTIVATIONS: TableSpec = TableSpec {
    name: "organization_auth_connection_activations",
    columns: &[
        ColumnSpec { name: "id", kind: LogicalType::Bytes, nullable: false, primary_key: true },
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "draft_generation",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expected_revision",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "family_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "state_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "browser_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "nonce_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "trust_fingerprint",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "issuer", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "client_id",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "space_id",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "provider",
            kind: LogicalType::Text,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "phase", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "credential",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "verifier",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "organization_id",
            target_table: "organization_auth_drafts",
            target_column: "organization_id",
        },
        ForeignKey {
            source_column: "draft_generation",
            target_table: "organization_auth_drafts",
            target_column: "generation",
        },
        ForeignKey {
            source_column: "family_id",
            target_table: "account_browser_families",
            target_column: "family_id",
        },
    ],
    indexes: &[
        IndexSpec {
            name: "organization_auth_connection_activations_state",
            columns: &["state_digest"],
        },
        IndexSpec {
            name: "organization_auth_connection_activations_family",
            columns: &["family_id"],
        },
        IndexSpec {
            name: "organization_auth_connection_activations_expiry",
            columns: &["expires_at_ms", "id"],
        },
        IndexSpec {
            name: "organization_auth_connection_activations_draft",
            columns: &["organization_id", "draft_generation"],
        },
    ],
};

const ORGANIZATION_AUTH_LINKS: TableSpec = TableSpec {
    name: "organization_auth_links",
    columns: &[
        ColumnSpec { name: "id", kind: LogicalType::Bytes, nullable: false, primary_key: true },
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "membership_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "subject_comparison",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "organization_id",
            target_table: "organization_memberships",
            target_column: "organization_id",
        },
        ForeignKey {
            source_column: "membership_id",
            target_table: "organization_memberships",
            target_column: "id",
        },
    ],
    indexes: &[
        IndexSpec {
            name: "organization_auth_links_membership",
            columns: &["organization_id", "membership_id"],
        },
        IndexSpec {
            name: "organization_auth_links_subject",
            columns: &["organization_id", "subject_comparison"],
        },
    ],
};

const ORGANIZATION_AUTH_LINK_ATTEMPTS: TableSpec = TableSpec {
    name: "organization_auth_link_attempts",
    columns: &[
        ColumnSpec { name: "id", kind: LogicalType::Bytes, nullable: false, primary_key: true },
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "membership_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "family_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "connection_revision",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "link_generation",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "state_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "browser_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "nonce_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "phase", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "verifier",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "subject_comparison",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "organization_id",
            target_table: "organization_memberships",
            target_column: "organization_id",
        },
        ForeignKey {
            source_column: "membership_id",
            target_table: "organization_memberships",
            target_column: "id",
        },
        ForeignKey {
            source_column: "account_id",
            target_table: "organization_memberships",
            target_column: "account_id",
        },
        ForeignKey {
            source_column: "family_id",
            target_table: "account_browser_families",
            target_column: "family_id",
        },
        ForeignKey {
            source_column: "account_id",
            target_table: "account_browser_families",
            target_column: "account_id",
        },
    ],
    indexes: &[
        IndexSpec { name: "organization_auth_link_attempts_state", columns: &["state_digest"] },
        IndexSpec { name: "organization_auth_link_attempts_family", columns: &["family_id"] },
        IndexSpec {
            name: "organization_auth_link_attempts_expiry",
            columns: &["expires_at_ms", "id"],
        },
        IndexSpec {
            name: "organization_auth_link_attempts_membership",
            columns: &["organization_id", "membership_id"],
        },
    ],
};

const ORGANIZATION_AUTH_DEVICE_ATTEMPTS: TableSpec = TableSpec {
    name: "organization_auth_device_attempts",
    columns: &[
        ColumnSpec { name: "id", kind: LogicalType::Bytes, nullable: false, primary_key: true },
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "membership_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "device_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "link_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "connection_revision",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "family_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "state_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "browser_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "nonce_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "verifier",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "link_generation",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "proof_expires_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "phase", kind: LogicalType::Text, nullable: false, primary_key: false },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "organization_id",
            target_table: "organization_memberships",
            target_column: "organization_id",
        },
        ForeignKey {
            source_column: "membership_id",
            target_table: "organization_memberships",
            target_column: "id",
        },
        ForeignKey {
            source_column: "account_id",
            target_table: "organization_memberships",
            target_column: "account_id",
        },
        ForeignKey {
            source_column: "device_id",
            target_table: "identity_devices",
            target_column: "device_id",
        },
        ForeignKey {
            source_column: "link_id",
            target_table: "organization_auth_links",
            target_column: "id",
        },
        ForeignKey {
            source_column: "family_id",
            target_table: "account_browser_families",
            target_column: "family_id",
        },
        ForeignKey {
            source_column: "account_id",
            target_table: "account_browser_families",
            target_column: "account_id",
        },
    ],
    indexes: &[
        IndexSpec { name: "organization_auth_device_attempts_state", columns: &["state_digest"] },
        IndexSpec { name: "organization_auth_device_attempts_inflight", columns: &["family_id"] },
        IndexSpec {
            name: "organization_auth_device_attempts_expiry",
            columns: &["expires_at_ms", "id"],
        },
        IndexSpec {
            name: "organization_auth_device_attempts_membership",
            columns: &["organization_id", "membership_id"],
        },
    ],
};

const ORGANIZATION_AUTH_DEVICE_PROOFS: TableSpec = TableSpec {
    name: "organization_auth_device_proofs",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "membership_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "device_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "link_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "connection_revision",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "encrypted_subject",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "link_generation",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "authenticated_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "organization_id",
            target_table: "organization_memberships",
            target_column: "organization_id",
        },
        ForeignKey {
            source_column: "membership_id",
            target_table: "organization_memberships",
            target_column: "id",
        },
        ForeignKey {
            source_column: "account_id",
            target_table: "organization_memberships",
            target_column: "account_id",
        },
        ForeignKey {
            source_column: "device_id",
            target_table: "identity_devices",
            target_column: "device_id",
        },
        ForeignKey {
            source_column: "link_id",
            target_table: "organization_auth_links",
            target_column: "id",
        },
    ],
    indexes: &[IndexSpec {
        name: "organization_auth_device_proofs_expiry",
        columns: &["expires_at_ms", "organization_id", "membership_id", "device_id"],
    }],
};

const ORGANIZATION_AUTH_GOVERNANCE: TableSpec = TableSpec {
    name: "organization_auth_governance",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "revision",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "status", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "connection_revision",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "application_id",
            kind: LogicalType::Text,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "installation_id",
            kind: LogicalType::Text,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "trust_fingerprint",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "credential",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "organization_id",
        target_table: "organizations",
        target_column: "id",
    }],
    indexes: &[],
};

const ORGANIZATION_AUTH_LINK_COMPARISON_KEYS: TableSpec = TableSpec {
    name: "organization_auth_link_comparison_keys",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "encrypted_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "organization_id",
        target_table: "organizations",
        target_column: "id",
    }],
    indexes: &[],
};

const ORGANIZATION_AUTH_ACTIVATION_PREFLIGHTS: TableSpec = TableSpec {
    name: "organization_auth_activation_preflights",
    columns: &[
        ColumnSpec {
            name: "family_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "reservation_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "family_id",
        target_table: "account_browser_families",
        target_column: "family_id",
    }],
    indexes: &[IndexSpec {
        name: "organization_auth_activation_preflights_expiry",
        columns: &["expires_at_ms", "family_id"],
    }],
};

const ORGANIZATION_AUTH_CONNECTION_RECEIPTS: TableSpec = TableSpec {
    name: "organization_auth_connection_receipts",
    columns: &[
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "origin_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "idempotency_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "request_digest",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "response_json",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "account_id",
        target_table: "identity_accounts",
        target_column: "account_id",
    }],
    indexes: &[IndexSpec {
        name: "organization_auth_connection_receipts_expiry",
        columns: &["expires_at_ms"],
    }],
};

const ORGANIZATION_INVENTORY_RECEIPTS: TableSpec = TableSpec {
    name: "organization_inventory_receipts",
    columns: &[
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "idempotency_key",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "request_digest",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "response_json",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "account_id",
            target_table: "identity_accounts",
            target_column: "account_id",
        },
        ForeignKey {
            source_column: "organization_id",
            target_table: "organizations",
            target_column: "id",
        },
    ],
    indexes: &[IndexSpec {
        name: "organization_inventory_receipts_expiry",
        columns: &["expires_at_ms"],
    }],
};

const ORGANIZATION_INVENTORY_ACKS: TableSpec = TableSpec {
    name: "organization_inventory_acks",
    columns: &[
        ColumnSpec {
            name: "vault_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "device_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "view_revision",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "cursor",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "acknowledged_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "vault_id",
            target_table: "organization_inventory_vaults",
            target_column: "vault_id",
        },
        ForeignKey {
            source_column: "device_id",
            target_table: "identity_devices",
            target_column: "device_id",
        },
    ],
    indexes: &[],
};

const ORGANIZATION_GROUPS: TableSpec = TableSpec {
    name: "organization_groups",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec { name: "id", kind: LogicalType::Bytes, nullable: false, primary_key: true },
        ColumnSpec { name: "name", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec { name: "source", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "response_json",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "updated_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "deleted_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "organization_id",
        target_table: "organizations",
        target_column: "id",
    }],
    indexes: &[],
};

const ORGANIZATION_GROUP_MEMBERS: TableSpec = TableSpec {
    name: "organization_group_members",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "group_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "membership_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "organization_id",
            target_table: "organization_groups",
            target_column: "organization_id",
        },
        ForeignKey {
            source_column: "group_id",
            target_table: "organization_groups",
            target_column: "id",
        },
        ForeignKey {
            source_column: "organization_id",
            target_table: "organization_memberships",
            target_column: "organization_id",
        },
        ForeignKey {
            source_column: "membership_id",
            target_table: "organization_memberships",
            target_column: "id",
        },
    ],
    indexes: &[IndexSpec {
        name: "organization_group_members_membership",
        columns: &["organization_id", "membership_id"],
    }],
};

const ORGANIZATION_POLICIES: TableSpec = TableSpec {
    name: "organization_policies",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec { name: "id", kind: LogicalType::Bytes, nullable: false, primary_key: true },
        ColumnSpec { name: "name", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec { name: "source", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "enabled",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "response_json",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "updated_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "deleted_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "organization_id",
        target_table: "organizations",
        target_column: "id",
    }],
    indexes: &[],
};

const ORGANIZATION_GRANTS: TableSpec = TableSpec {
    name: "organization_grants",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec { name: "id", kind: LogicalType::Bytes, nullable: false, primary_key: true },
        ColumnSpec {
            name: "membership_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "host_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "response_json",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "updated_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "withdrawn_at_ms",
            kind: LogicalType::Integer,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "organization_id",
            target_table: "organizations",
            target_column: "id",
        },
        ForeignKey {
            source_column: "organization_id",
            target_table: "organization_memberships",
            target_column: "organization_id",
        },
        ForeignKey {
            source_column: "membership_id",
            target_table: "organization_memberships",
            target_column: "id",
        },
        ForeignKey {
            source_column: "organization_id",
            target_table: "organization_inventory_objects",
            target_column: "organization_id",
        },
        ForeignKey {
            source_column: "host_id",
            target_table: "organization_inventory_objects",
            target_column: "object_id",
        },
    ],
    indexes: &[
        IndexSpec { name: "organization_grants_id", columns: &["id"] },
        IndexSpec {
            name: "organization_grants_directory",
            columns: &["organization_id", "withdrawn_at_ms", "id"],
        },
        IndexSpec {
            name: "organization_grants_membership_host",
            columns: &["organization_id", "membership_id", "host_id", "withdrawn_at_ms"],
        },
        IndexSpec {
            name: "organization_grants_host",
            columns: &["organization_id", "host_id", "withdrawn_at_ms"],
        },
    ],
};

const ORGANIZATION_ACCESS_REQUESTS: TableSpec = TableSpec {
    name: "organization_access_requests",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec { name: "id", kind: LogicalType::Bytes, nullable: false, primary_key: true },
        ColumnSpec {
            name: "requester_account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "requester_membership_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "host_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec { name: "status", kind: LogicalType::Text, nullable: false, primary_key: false },
        ColumnSpec {
            name: "response_json",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "updated_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "expires_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "organization_id",
            target_table: "organizations",
            target_column: "id",
        },
        ForeignKey {
            source_column: "requester_account_id",
            target_table: "identity_accounts",
            target_column: "account_id",
        },
        ForeignKey {
            source_column: "organization_id",
            target_table: "organization_memberships",
            target_column: "organization_id",
        },
        ForeignKey {
            source_column: "requester_membership_id",
            target_table: "organization_memberships",
            target_column: "id",
        },
        ForeignKey {
            source_column: "organization_id",
            target_table: "organization_inventory_objects",
            target_column: "organization_id",
        },
        ForeignKey {
            source_column: "host_id",
            target_table: "organization_inventory_objects",
            target_column: "object_id",
        },
    ],
    indexes: &[
        IndexSpec { name: "organization_access_requests_id", columns: &["id"] },
        IndexSpec {
            name: "organization_access_requests_mine",
            columns: &["organization_id", "requester_account_id", "id"],
        },
        IndexSpec {
            name: "organization_access_requests_approvals",
            columns: &["organization_id", "status", "expires_at_ms", "id"],
        },
        IndexSpec {
            name: "organization_access_requests_expiry",
            columns: &["status", "expires_at_ms", "organization_id", "id"],
        },
        IndexSpec {
            name: "organization_access_requests_host",
            columns: &["organization_id", "host_id", "status"],
        },
    ],
};

const ORGANIZATION_USER_CAS: TableSpec = TableSpec {
    name: "organization_user_cas",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec { name: "id", kind: LogicalType::Bytes, nullable: false, primary_key: true },
        ColumnSpec {
            name: "encrypted_seed",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "response_json",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "last_serial",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[ForeignKey {
        source_column: "organization_id",
        target_table: "organizations",
        target_column: "id",
    }],
    indexes: &[],
};

const ORGANIZATION_USER_CERTIFICATES: TableSpec = TableSpec {
    name: "organization_user_certificates",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec { name: "id", kind: LogicalType::Bytes, nullable: false, primary_key: true },
        ColumnSpec {
            name: "authority_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "account_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "device_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "serial",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "response_json",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "created_at_ms",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "valid_before",
            kind: LogicalType::Bytes,
            nullable: true,
            primary_key: false,
        },
    ],
    foreign_keys: &[
        ForeignKey {
            source_column: "organization_id",
            target_table: "organization_user_cas",
            target_column: "organization_id",
        },
        ForeignKey {
            source_column: "authority_id",
            target_table: "organization_user_cas",
            target_column: "id",
        },
        ForeignKey {
            source_column: "account_id",
            target_table: "identity_accounts",
            target_column: "account_id",
        },
        ForeignKey {
            source_column: "device_id",
            target_table: "identity_devices",
            target_column: "device_id",
        },
    ],
    indexes: &[IndexSpec {
        name: "organization_user_certificates_expiry",
        columns: &["organization_id", "authority_id", "valid_before"],
    }],
};

const USER_CA_FOREIGN_KEYS: &[ForeignKey] = &[
    ForeignKey {
        source_column: "organization_id",
        target_table: "organization_user_cas",
        target_column: "organization_id",
    },
    ForeignKey {
        source_column: "authority_id",
        target_table: "organization_user_cas",
        target_column: "id",
    },
];

const ORGANIZATION_USER_CA_REVOCATIONS: TableSpec = TableSpec {
    name: "organization_user_ca_revocations",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "authority_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec { name: "serial", kind: LogicalType::Bytes, nullable: false, primary_key: true },
        ColumnSpec {
            name: "valid_before",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: USER_CA_FOREIGN_KEYS,
    indexes: &[IndexSpec {
        name: "organization_user_ca_revocations_expiry",
        columns: &["organization_id", "authority_id", "valid_before"],
    }],
};

const ORGANIZATION_USER_CA_KRLS: TableSpec = TableSpec {
    name: "organization_user_ca_krls",
    columns: &[
        ColumnSpec {
            name: "organization_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "authority_id",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "version",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "generated_at",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
        ColumnSpec {
            name: "snapshot",
            kind: LogicalType::Bytes,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: USER_CA_FOREIGN_KEYS,
    indexes: &[],
};

const ORGANIZATION_USER_CA_KRL_ACTIVATION: TableSpec = TableSpec {
    name: "organization_user_ca_krl_activation",
    columns: &[
        ColumnSpec {
            name: "singleton",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: true,
        },
        ColumnSpec {
            name: "activated",
            kind: LogicalType::Integer,
            nullable: false,
            primary_key: false,
        },
    ],
    foreign_keys: &[],
    indexes: &[],
};

const TABLES: &[TableSpec] = &[
    ACCOUNT_BROWSER_FAMILIES,
    ACCOUNT_BROWSER_ACCESS_TOKENS,
    ACCOUNT_BROWSER_REFRESH_TOKENS,
    ORGANIZATION_USER_CAS,
    ORGANIZATION_USER_CERTIFICATES,
    ORGANIZATION_USER_CA_REVOCATIONS,
    ORGANIZATION_USER_CA_KRLS,
    ORGANIZATION_USER_CA_KRL_ACTIVATION,
    ORGANIZATION_INVENTORY_VAULTS,
    ORGANIZATION_INVENTORY_OBJECTS,
    ORGANIZATION_INVENTORY_REFERENCES,
    ORGANIZATION_INVENTORY_RECEIPTS,
    ORGANIZATION_AUTH_DRAFTS,
    ORGANIZATION_AUTH_DRAFT_RECEIPTS,
    ORGANIZATION_AUTH_DRAFT_TESTS,
    ORGANIZATION_AUTH_CONNECTIONS,
    ORGANIZATION_AUTH_CONNECTION_ACTIVATIONS,
    ORGANIZATION_AUTH_ACTIVATION_PREFLIGHTS,
    ORGANIZATION_AUTH_LINK_COMPARISON_KEYS,
    ORGANIZATION_AUTH_LINKS,
    ORGANIZATION_AUTH_LINK_ATTEMPTS,
    ORGANIZATION_AUTH_DEVICE_ATTEMPTS,
    ORGANIZATION_AUTH_DEVICE_PROOFS,
    ORGANIZATION_AUTH_GOVERNANCE,
    ORGANIZATION_AUTH_CONNECTION_RECEIPTS,
    ORGANIZATION_INVENTORY_ACKS,
    ORGANIZATION_GROUPS,
    ORGANIZATION_GROUP_MEMBERS,
    ORGANIZATION_POLICIES,
    ORGANIZATION_GRANTS,
    ORGANIZATION_ACCESS_REQUESTS,
    ORGANIZATION_INVITATIONS,
    ORGANIZATION_OPERATION_RECEIPTS,
    ORGANIZATION_MEMBERSHIPS,
    ORGANIZATION_CREATION_RECEIPTS,
    ACCOUNT_OPERATION_RECEIPTS,
    ACCOUNT_PASSWORD_ATTEMPTS,
    ACCOUNT_ADMISSION_CAPABILITIES,
    ACCOUNT_PASSWORD_BOOTSTRAP,
    ACCOUNT_ENTRY_STATE,
    ACCOUNT_ENTRY_ADMISSION,
    ACCOUNT_REQUEST_CHALLENGES,
    HOSTED_PERSONAL_REGISTRATION_PROFILE,
    HOSTED_PERSONAL_SERVICES,
    HOSTED_PERSONAL_GRANTS,
    HOSTED_TEAM_BINDING_PROFILE,
    HOSTED_TEAM_BINDING_SERVICES,
    HOSTED_TEAM_BINDING_ATTEMPTS,
    ACCOUNT_USED_IDS,
    ACCOUNT_ID_RETENTION_GUARD,
    ACCOUNT_PASSWORD_PROBE_KEY,
    SYNC_WRITE_ADMISSION,
    SYNC_WRITE_ADMISSION_CLOCK,
    PAIRING_SESSIONS,
    PAIRING_SLOTS,
    PAIRING_ADMISSION,
    OPERATOR_REFRESH_FAMILIES,
    OPERATOR_REFRESH_TOKENS,
    OPERATOR_AUTH_ADMISSION,
    OPERATOR_DPOP_REPLAYS,
    DEPLOYMENT_OPERATORS,
    OPERATOR_CREDENTIALS,
    OPERATOR_SETUP,
    OPERATOR_CEREMONIES,
    ORGANIZATIONS,
    AUDIT_EVENTS,
    AUDIT_CHECKPOINTS,
    DEPLOYMENT_AUDIT_EVENTS,
    DEPLOYMENT_AUDIT_CHECKPOINTS,
    DEVICE_ACCESS_TOKEN_KEYS,
    OPERATOR_ACCESS_TOKEN_KEYS,
    DEVICE_AUTH_CHALLENGES,
    DEVICE_REFRESH_FAMILIES,
    DEVICE_REFRESH_TOKENS,
    DEVICE_DPOP_REPLAYS,
    DEVICE_AUTH_ADMISSION,
    SYNC_VAULTS,
    ORGANIZATION_SHARED_VAULTS,
    ORGANIZATION_SHARED_VAULT_RECIPIENTS,
    ORGANIZATION_SHARED_VAULT_ADMISSIONS,
    ORGANIZATION_SHARED_VAULT_KEY_EVIDENCE,
    SYNC_PERSONAL_VAULTS,
    SYNC_VAULT_MEMBERS,
    SYNC_VAULT_MEMBER_KEYS,
    SYNC_VAULT_RETIRED_EPOCHS,
    SYNC_OBJECTS,
    SYNC_OBJECT_VERSIONS,
    ORGANIZATION_SHARED_OBJECT_AUTHOR_EVIDENCE,
    SYNC_ACKS,
    ACCOUNT_KEY_BUNDLES,
    ACCOUNT_KEY_DEVICE_WRAPS,
    ACCOUNT_KEY_CERTIFICATES,
    ACCOUNT_KEY_REVOCATIONS,
    IDENTITY_ACCOUNTS,
    IDENTITY_DEVICES,
    PERSONAL_INVITATIONS,
    PERSONAL_ADMISSION,
    PERSONAL_INVITATION_ADMISSION,
    JOBS,
];

#[derive(Debug, Eq, PartialEq)]
struct ColumnShape {
    kind: LogicalType,
    nullable: bool,
    primary_key: bool,
}

#[derive(Debug, Eq, PartialEq, Ord, PartialOrd)]
struct IndexShape {
    name: String,
    columns: Vec<String>,
}

#[derive(Debug, Eq, PartialEq, Ord, PartialOrd)]
struct ForeignKeyShape {
    source_column: String,
    target_table: String,
    target_column: String,
}

#[derive(Debug, Eq, PartialEq)]
struct TableShape {
    columns: BTreeMap<String, ColumnShape>,
    foreign_keys: BTreeSet<ForeignKeyShape>,
    indexes: BTreeSet<IndexShape>,
}

type SchemaShape = BTreeMap<String, TableShape>;

fn sqlite_kind(table: &str, column: &str, declared: &str) -> Result<LogicalType, String> {
    let declared = declared.trim().to_ascii_uppercase();
    match (table, column, declared.as_str()) {
        ("identity_devices", "active", "INTEGER")
        | ("identity_accounts", "password_owned", "INTEGER")
        | ("sync_objects" | "sync_object_versions", "tombstone", "INTEGER")
        | ("sync_vaults", "rotation_pending", "INTEGER")
        | ("account_id_retention_guard", "maintenance", "INTEGER")
        | ("hosted_personal_grants", "canceled", "INTEGER") => Ok(LogicalType::Boolean),
        (_, _, "BLOB") => Ok(LogicalType::Bytes),
        (_, _, "TEXT") => Ok(LogicalType::Text),
        (_, _, "INTEGER") => Ok(LogicalType::Integer),
        _ => Err(format!("unsupported SQLite type {declared} for {table}.{column}")),
    }
}

#[cfg(feature = "postgres-integration")]
fn postgres_kind(table: &str, column: &str, declared: &str) -> Result<LogicalType, String> {
    match (table, column, declared) {
        ("identity_devices", "active", "boolean")
        | ("identity_accounts", "password_owned", "boolean")
        | ("sync_objects" | "sync_object_versions", "tombstone", "boolean")
        | ("sync_vaults", "rotation_pending", "boolean")
        | ("account_id_retention_guard", "maintenance", "boolean")
        | ("hosted_personal_grants", "canceled", "boolean") => Ok(LogicalType::Boolean),
        (_, _, "bytea") => Ok(LogicalType::Bytes),
        (_, _, "text") => Ok(LogicalType::Text),
        (_, _, "bigint") => Ok(LogicalType::Integer),
        _ => Err(format!("unsupported PostgreSQL type {declared} for {table}.{column}")),
    }
}

async fn sqlite_schema(pool: &SqlitePool) -> Result<SchemaShape, String> {
    let mut schema = BTreeMap::new();
    for table in TABLES {
        let rows = sqlx::query(
            "SELECT name, type, \"notnull\" AS not_null, pk FROM pragma_table_info(?) ORDER BY cid",
        )
        .bind(table.name)
        .fetch_all(pool)
        .await
        .map_err(|error| error.to_string())?;
        if rows.is_empty() {
            return Err(format!("SQLite table {} is missing", table.name));
        }
        let mut columns = BTreeMap::new();
        for row in rows {
            let name: String = row.try_get("name").map_err(|error| error.to_string())?;
            let declared: String = row.try_get("type").map_err(|error| error.to_string())?;
            let not_null: i64 = row.try_get("not_null").map_err(|error| error.to_string())?;
            let primary_key: i64 = row.try_get("pk").map_err(|error| error.to_string())?;
            let kind = sqlite_kind(table.name, &name, &declared)?;
            columns.insert(
                name,
                ColumnShape { kind, nullable: not_null == 0, primary_key: primary_key != 0 },
            );
        }
        let foreign_keys = sqlite_foreign_keys(pool, table.name).await?;
        let indexes = sqlite_indexes(pool, table.name).await?;
        schema.insert(table.name.to_owned(), TableShape { columns, foreign_keys, indexes });
    }
    Ok(schema)
}

async fn sqlite_foreign_keys(
    pool: &SqlitePool,
    table: &str,
) -> Result<BTreeSet<ForeignKeyShape>, String> {
    let rows = sqlx::query(
        "SELECT \"from\" AS source_column, \"table\" AS target_table, \"to\" AS target_column FROM pragma_foreign_key_list(?)",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .map_err(|error| error.to_string())?;
    rows.into_iter()
        .map(|row| {
            Ok(ForeignKeyShape {
                source_column: row.try_get("source_column").map_err(|error| error.to_string())?,
                target_table: row.try_get("target_table").map_err(|error| error.to_string())?,
                target_column: row.try_get("target_column").map_err(|error| error.to_string())?,
            })
        })
        .collect()
}

async fn sqlite_indexes(pool: &SqlitePool, table: &str) -> Result<BTreeSet<IndexShape>, String> {
    let rows = sqlx::query("SELECT name FROM pragma_index_list(?) WHERE origin = 'c'")
        .bind(table)
        .fetch_all(pool)
        .await
        .map_err(|error| error.to_string())?;
    let mut indexes = BTreeSet::new();
    for row in rows {
        let name: String = row.try_get("name").map_err(|error| error.to_string())?;
        let columns = sqlx::query("SELECT name FROM pragma_index_info(?) ORDER BY seqno")
            .bind(&name)
            .fetch_all(pool)
            .await
            .map_err(|error| error.to_string())?
            .into_iter()
            .map(|row| row.try_get("name").map_err(|error| error.to_string()))
            .collect::<Result<Vec<String>, String>>()?;
        indexes.insert(IndexShape { name, columns });
    }
    Ok(indexes)
}

#[cfg(feature = "postgres-integration")]
async fn postgres_schema(pool: &PgPool) -> Result<SchemaShape, String> {
    let mut schema = BTreeMap::new();
    for table in TABLES {
        let rows = sqlx::query(
            "SELECT column_name, data_type, is_nullable, EXISTS (SELECT 1 FROM information_schema.key_column_usage kcu JOIN information_schema.table_constraints tc ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema WHERE kcu.table_schema = c.table_schema AND kcu.table_name = c.table_name AND kcu.column_name = c.column_name AND tc.constraint_type = 'PRIMARY KEY') AS primary_key FROM information_schema.columns c WHERE table_schema = 'public' AND table_name = $1 ORDER BY ordinal_position",
        )
        .bind(table.name)
        .fetch_all(pool)
        .await
        .map_err(|error| error.to_string())?;
        if rows.is_empty() {
            return Err(format!("PostgreSQL table {} is missing", table.name));
        }
        let mut columns = BTreeMap::new();
        for row in rows {
            let name: String = row.try_get("column_name").map_err(|error| error.to_string())?;
            let declared: String = row.try_get("data_type").map_err(|error| error.to_string())?;
            let nullable: String = row.try_get("is_nullable").map_err(|error| error.to_string())?;
            let primary_key: bool =
                row.try_get("primary_key").map_err(|error| error.to_string())?;
            let kind = postgres_kind(table.name, &name, &declared)?;
            columns.insert(name, ColumnShape { kind, nullable: nullable == "YES", primary_key });
        }
        let foreign_keys = postgres_foreign_keys(pool, table.name).await?;
        let indexes = postgres_indexes(pool, table.name).await?;
        schema.insert(table.name.to_owned(), TableShape { columns, foreign_keys, indexes });
    }
    Ok(schema)
}

#[cfg(feature = "postgres-integration")]
async fn postgres_foreign_keys(
    pool: &PgPool,
    table: &str,
) -> Result<BTreeSet<ForeignKeyShape>, String> {
    let rows = sqlx::query(
        "SELECT source_attribute.attname AS source_column,
                target_relation.relname AS target_table,
                target_attribute.attname AS target_column
         FROM pg_constraint fk
         JOIN pg_class source_relation ON source_relation.oid = fk.conrelid
         JOIN pg_namespace source_schema ON source_schema.oid = source_relation.relnamespace
         JOIN pg_class target_relation ON target_relation.oid = fk.confrelid
         CROSS JOIN LATERAL unnest(fk.conkey, fk.confkey)
             AS key_pair(source_attnum, target_attnum)
         JOIN pg_attribute source_attribute
             ON source_attribute.attrelid = source_relation.oid
            AND source_attribute.attnum = key_pair.source_attnum
         JOIN pg_attribute target_attribute
             ON target_attribute.attrelid = target_relation.oid
            AND target_attribute.attnum = key_pair.target_attnum
         WHERE fk.contype = 'f' AND source_schema.nspname = 'public'
           AND source_relation.relname = $1",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .map_err(|error| error.to_string())?;
    rows.into_iter()
        .map(|row| {
            Ok(ForeignKeyShape {
                source_column: row.try_get("source_column").map_err(|error| error.to_string())?,
                target_table: row.try_get("target_table").map_err(|error| error.to_string())?,
                target_column: row.try_get("target_column").map_err(|error| error.to_string())?,
            })
        })
        .collect()
}

#[cfg(feature = "postgres-integration")]
async fn postgres_indexes(pool: &PgPool, table: &str) -> Result<BTreeSet<IndexShape>, String> {
    let rows = sqlx::query(
        "SELECT index_rel.relname AS name, attribute.attname AS column_name, index_data.indisunique AS unique_index FROM pg_class table_rel JOIN pg_namespace namespace_rel ON namespace_rel.oid = table_rel.relnamespace JOIN pg_index index_data ON index_data.indrelid = table_rel.oid JOIN pg_class index_rel ON index_rel.oid = index_data.indexrelid JOIN LATERAL unnest(index_data.indkey) WITH ORDINALITY AS key_data(attnum, position) ON TRUE JOIN pg_attribute attribute ON attribute.attrelid = table_rel.oid AND attribute.attnum = key_data.attnum WHERE namespace_rel.nspname = 'public' AND table_rel.relname = $1 AND NOT index_data.indisprimary ORDER BY index_rel.relname, key_data.position",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .map_err(|error| error.to_string())?;
    let mut indexes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let declared = TABLES.iter().find(|spec| spec.name == table).ok_or("unknown table")?;
    for row in rows {
        let name: String = row.try_get("name").map_err(|error| error.to_string())?;
        let unique: bool = row.try_get("unique_index").map_err(|error| error.to_string())?;
        if unique && !declared.indexes.iter().any(|index| index.name == name) {
            continue;
        }
        let column: String = row.try_get("column_name").map_err(|error| error.to_string())?;
        indexes.entry(name).or_default().push(column);
    }
    Ok(indexes.into_iter().map(|(name, columns)| IndexShape { name, columns }).collect())
}

fn compare_schema(actual: &SchemaShape) -> Result<(), String> {
    let expected_names: BTreeSet<_> = TABLES.iter().map(|table| table.name).collect();
    let actual_names: BTreeSet<_> = actual.keys().map(String::as_str).collect();
    if expected_names != actual_names {
        return Err(format!(
            "table set differs: expected {expected_names:?}, found {actual_names:?}"
        ));
    }
    for table in TABLES {
        let actual_table =
            actual.get(table.name).ok_or_else(|| format!("table {} is missing", table.name))?;
        let expected_columns: BTreeSet<_> =
            table.columns.iter().map(|column| column.name).collect();
        let actual_columns: BTreeSet<_> = actual_table.columns.keys().map(String::as_str).collect();
        if expected_columns != actual_columns {
            return Err(format!("column set differs for {}", table.name));
        }
        for column in table.columns {
            let actual_column = actual_table
                .columns
                .get(column.name)
                .ok_or_else(|| format!("column {}.{} is missing", table.name, column.name))?;
            if actual_column.kind != column.kind
                || actual_column.nullable != column.nullable
                || actual_column.primary_key != column.primary_key
            {
                return Err(format!("column shape differs for {}.{}", table.name, column.name));
            }
        }
        let expected_foreign_keys: BTreeSet<_> = table
            .foreign_keys
            .iter()
            .map(|foreign_key| ForeignKeyShape {
                source_column: foreign_key.source_column.to_owned(),
                target_table: foreign_key.target_table.to_owned(),
                target_column: foreign_key.target_column.to_owned(),
            })
            .collect();
        if expected_foreign_keys != actual_table.foreign_keys {
            return Err(format!("foreign-key shape differs for {}", table.name));
        }
        let expected_indexes: BTreeSet<_> = table
            .indexes
            .iter()
            .map(|index| IndexShape {
                name: index.name.to_owned(),
                columns: index.columns.iter().map(|column| (*column).to_owned()).collect(),
            })
            .collect();
        if expected_indexes != actual_table.indexes {
            return Err(format!("index shape differs for {}", table.name));
        }
    }
    Ok(())
}

fn table_source<'a>(source: &'a str, table: &str) -> Result<&'a str, String> {
    let lower = source.to_ascii_lowercase();
    let replacement = format!("{table}_next");
    let rename = format!("alter table {replacement} rename to {table};");
    let start = lower
        .match_indices("create table ")
        .filter_map(|(start, marker)| {
            let declaration = &lower[start + marker.len()..];
            let name_end = declaration.find(|c: char| c.is_ascii_whitespace() || c == '(')?;
            let name = &declaration[..name_end];
            (name == table || (name == replacement && lower[start..].contains(&rename)))
                .then_some(start)
        })
        .last()
        .ok_or_else(|| format!("CREATE TABLE {table} is missing"))?;
    let body_start = source[start..]
        .find('(')
        .map(|offset| start + offset + 1)
        .ok_or_else(|| format!("CREATE TABLE {table} has no body"))?;
    let body_end = source[body_start..]
        .find(");")
        .map(|offset| body_start + offset)
        .ok_or_else(|| format!("CREATE TABLE {table} has no terminator"))?;
    Ok(&source[body_start..body_end])
}

fn validate_migration_source(source: &str, postgres: bool) -> Result<(), String> {
    for table in TABLES {
        let body = table_source(source, table.name)?;
        for column in table.columns {
            let line = body
                .lines()
                .find(|line| {
                    line.trim_start().to_ascii_lowercase().starts_with(&format!("{} ", column.name))
                })
                .or_else(|| {
                    let marker = format!("alter table {} add column {}", table.name, column.name);
                    source
                        .lines()
                        .rev()
                        .find(|line| line.trim_start().to_ascii_lowercase().starts_with(&marker))
                });
            let line =
                line.ok_or_else(|| format!("{} is missing from {}", column.name, table.name))?;
            let normalized = line.to_ascii_lowercase();
            let type_marker =
                format!("alter table {} alter column {} type ", table.name, column.name);
            let declared_type = source
                .lines()
                .rev()
                .find(|line| line.trim_start().to_ascii_lowercase().starts_with(&type_marker))
                .unwrap_or(line)
                .to_ascii_lowercase();
            let kind_marker = match (postgres, column.kind) {
                (true, LogicalType::Bytes) => "bytea",
                (true, LogicalType::Integer) => "bigint",
                (true, LogicalType::Boolean) => "boolean",
                (_, LogicalType::Text) => "text",
                (false, LogicalType::Bytes) => "blob",
                (false, LogicalType::Integer | LogicalType::Boolean) => "integer",
            };
            if !declared_type.contains(kind_marker) {
                return Err(format!("{}.{} has the wrong type", table.name, column.name));
            }
            if !column.nullable && !normalized.contains("not null") {
                return Err(format!("{}.{} must be NOT NULL", table.name, column.name));
            }
        }
        for foreign_key in table.foreign_keys {
            let marker = format!("references {}", foreign_key.target_table);
            if !body.to_ascii_lowercase().contains(&marker) {
                return Err(format!("{} foreign key is missing", table.name));
            }
        }
        for index in table.indexes {
            let normalized = source.to_ascii_lowercase();
            if !normalized.contains(&format!("create index {}", index.name))
                && !normalized.contains(&format!("create unique index {}", index.name))
            {
                return Err(format!("index {} is missing", index.name));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RelationalStore, SqliteStore};
    use std::{path::PathBuf, time::Duration};

    const SQLITE_ORGANIZATIONS: &str =
        include_str!("../migrations/sqlite/20261007000000_organizations.sql");
    const SQLITE_AUDIT: &str = include_str!("../migrations/sqlite/20261008030000_audit_chain.sql");
    const SQLITE_DEPLOYMENT_AUDIT: &str =
        include_str!("../migrations/sqlite/20261020000000_deployment_audit.sql");
    const SQLITE_SYNC: &str = include_str!("../migrations/sqlite/20261007010000_sync.sql");
    const SQLITE_MEMBER_REMOVAL: &str =
        include_str!("../migrations/sqlite/20261008000000_shared_vault_member_removal.sql");
    const SQLITE_PERSONAL_VAULTS: &str =
        include_str!("../migrations/sqlite/20261008010000_personal_vaults.sql");
    const SQLITE_EPOCH_RETIREMENT: &str =
        include_str!("../migrations/sqlite/20261008020000_shared_vault_epoch_retirement.sql");
    const SQLITE_KEYS: &str =
        include_str!("../migrations/sqlite/20261007020000_account_key_bundles.sql");
    const SQLITE_JOBS: &str = include_str!("../migrations/sqlite/20261007030000_jobs.sql");
    const SQLITE_PERSONAL_ENROLLMENT: &str =
        include_str!("../migrations/sqlite/20261020010000_personal_enrollment.sql");
    const SQLITE_PERSONAL_ADMISSION: &str =
        include_str!("../migrations/sqlite/20261020020000_personal_admission.sql");
    const SQLITE_DEVICE_TOKEN_KEYS: &str =
        include_str!("../migrations/sqlite/20261020030000_device_token_keys.sql");
    const SQLITE_OPERATOR_TOKEN_KEYS: &str =
        include_str!("../migrations/sqlite/20261022060000_operator_token_keys.sql");
    const SQLITE_OPERATOR_SETUP: &str =
        include_str!("../migrations/sqlite/20261022000000_operator_setup.sql");
    const SQLITE_OPERATOR_ADMISSION: &str =
        include_str!("../migrations/sqlite/20261022070000_operator_admission.sql");
    const SQLITE_OPERATOR_SESSIONS: &str =
        include_str!("../migrations/sqlite/20261022080000_operator_sessions.sql");
    const POSTGRES_OPERATOR_SESSIONS: &str =
        include_str!("../migrations/postgres/20261022080000_operator_sessions.sql");
    const POSTGRES_OPERATOR_ADMISSION: &str =
        include_str!("../migrations/postgres/20261022070000_operator_admission.sql");
    const POSTGRES_OPERATOR_SETUP: &str =
        include_str!("../migrations/postgres/20261022000000_operator_setup.sql");
    const SQLITE_DEVICE_AUTHENTICATION: &str =
        include_str!("../migrations/sqlite/20261020040000_device_authentication.sql");
    const POSTGRES_ORGANIZATIONS: &str =
        include_str!("../migrations/postgres/20261007000000_organizations.sql");
    const POSTGRES_AUDIT: &str =
        include_str!("../migrations/postgres/20261008030000_audit_chain.sql");
    const POSTGRES_DEPLOYMENT_AUDIT: &str =
        include_str!("../migrations/postgres/20261020000000_deployment_audit.sql");
    const POSTGRES_SYNC: &str = include_str!("../migrations/postgres/20261007010000_sync.sql");
    const POSTGRES_MEMBER_REMOVAL: &str =
        include_str!("../migrations/postgres/20261008000000_shared_vault_member_removal.sql");
    const POSTGRES_PERSONAL_VAULTS: &str =
        include_str!("../migrations/postgres/20261008010000_personal_vaults.sql");
    const POSTGRES_EPOCH_RETIREMENT: &str =
        include_str!("../migrations/postgres/20261008020000_shared_vault_epoch_retirement.sql");
    const POSTGRES_KEYS: &str =
        include_str!("../migrations/postgres/20261007020000_account_key_bundles.sql");
    const POSTGRES_JOBS: &str = include_str!("../migrations/postgres/20261007030000_jobs.sql");
    const POSTGRES_PERSONAL_ENROLLMENT: &str =
        include_str!("../migrations/postgres/20261020010000_personal_enrollment.sql");
    const POSTGRES_PERSONAL_ADMISSION: &str =
        include_str!("../migrations/postgres/20261020020000_personal_admission.sql");
    const POSTGRES_DEVICE_TOKEN_KEYS: &str =
        include_str!("../migrations/postgres/20261020030000_device_token_keys.sql");
    const POSTGRES_OPERATOR_TOKEN_KEYS: &str =
        include_str!("../migrations/postgres/20261022060000_operator_token_keys.sql");
    const POSTGRES_DEVICE_AUTHENTICATION: &str =
        include_str!("../migrations/postgres/20261020040000_device_authentication.sql");
    const SQLITE_PERSONAL_INVITATION_ADMISSION: &str =
        include_str!("../migrations/sqlite/20261023010000_personal_invitation_admission.sql");
    const POSTGRES_PERSONAL_INVITATION_ADMISSION: &str =
        include_str!("../migrations/postgres/20261023010000_personal_invitation_admission.sql");
    const SQLITE_PAIRING_ADMISSION: &str =
        include_str!("../migrations/sqlite/20261024020000_pairing_admission.sql");
    const POSTGRES_PAIRING_ADMISSION: &str =
        include_str!("../migrations/postgres/20261024020000_pairing_admission.sql");
    const SQLITE_PAIRING_SESSIONS: &str =
        include_str!("../migrations/sqlite/20261024030000_pairing_sessions.sql");
    const POSTGRES_PAIRING_SESSIONS: &str =
        include_str!("../migrations/postgres/20261024030000_pairing_sessions.sql");

    const SQLITE_SYNC_WRITE_ADMISSION: &str =
        include_str!("../migrations/sqlite/20261025000000_sync_write_admission.sql");
    const POSTGRES_SYNC_WRITE_ADMISSION: &str =
        include_str!("../migrations/postgres/20261025000000_sync_write_admission.sql");
    const SQLITE_ACCOUNT_PASSWORD_PROBE_KEY: &str =
        include_str!("../migrations/sqlite/20261025020000_account_password_probe_key.sql");
    const POSTGRES_ACCOUNT_PASSWORD_PROBE_KEY: &str =
        include_str!("../migrations/postgres/20261025020000_account_password_probe_key.sql");
    const SQLITE_ACCEPTED_ACCOUNT_KEY_PUT: &str =
        include_str!("../migrations/sqlite/20261025030000_accepted_account_key_put.sql");
    const POSTGRES_ACCEPTED_ACCOUNT_KEY_PUT: &str =
        include_str!("../migrations/postgres/20261025030000_accepted_account_key_put.sql");
    const SQLITE_ACCOUNT_USED_IDS: &str =
        include_str!("../migrations/sqlite/20261025040000_account_used_ids.sql");
    const POSTGRES_ACCOUNT_USED_IDS: &str =
        include_str!("../migrations/postgres/20261025040000_account_used_ids.sql");
    const SQLITE_ACCOUNT_PASSWORD_BOOTSTRAP: &str =
        include_str!("../migrations/sqlite/20261025050000_account_password_bootstrap.sql");
    const POSTGRES_ACCOUNT_PASSWORD_BOOTSTRAP: &str =
        include_str!("../migrations/postgres/20261025050000_account_password_bootstrap.sql");
    const SQLITE_ACCOUNT_ENTRY_STATE: &str =
        include_str!("../migrations/sqlite/20261025060000_account_entry_state.sql");
    const POSTGRES_ACCOUNT_ENTRY_STATE: &str =
        include_str!("../migrations/postgres/20261025060000_account_entry_state.sql");
    const SQLITE_ACCOUNT_OPERATION_RECEIPTS: &str =
        include_str!("../migrations/sqlite/20261025070000_account_operation_receipts.sql");
    const POSTGRES_ACCOUNT_OPERATION_RECEIPTS: &str =
        include_str!("../migrations/postgres/20261025070000_account_operation_receipts.sql");

    const SQLITE_ACCOUNT_PASSWORD_LOGIN: &str =
        include_str!("../migrations/sqlite/20261025080000_account_password_login.sql");
    const POSTGRES_ACCOUNT_PASSWORD_LOGIN: &str =
        include_str!("../migrations/postgres/20261025080000_account_password_login.sql");
    const SQLITE_ORGANIZATION_MEMBERSHIPS: &str =
        include_str!("../migrations/sqlite/20261026000000_organization_memberships.sql");
    const POSTGRES_ORGANIZATION_MEMBERSHIPS: &str =
        include_str!("../migrations/postgres/20261026000000_organization_memberships.sql");
    const SQLITE_ORGANIZATION_UPDATE_TIME: &str =
        include_str!("../migrations/sqlite/20261026010000_organization_update_time.sql");
    const POSTGRES_ORGANIZATION_UPDATE_TIME: &str =
        include_str!("../migrations/postgres/20261026010000_organization_update_time.sql");
    const SQLITE_TEAM_LIFECYCLE: &str =
        include_str!("../migrations/sqlite/20261101000000_team_lifecycle.sql");
    const POSTGRES_TEAM_LIFECYCLE: &str =
        include_str!("../migrations/postgres/20261101000000_team_lifecycle.sql");
    const SQLITE_ORGANIZATION_INVENTORY: &str =
        include_str!("../migrations/sqlite/20261102000000_organization_inventory.sql");
    const POSTGRES_ORGANIZATION_INVENTORY: &str =
        include_str!("../migrations/postgres/20261102000000_organization_inventory.sql");
    const SQLITE_ORGANIZATION_USER_CA: &str =
        include_str!("../migrations/sqlite/20261103000000_organization_user_ca.sql");
    const POSTGRES_ORGANIZATION_USER_CA: &str =
        include_str!("../migrations/postgres/20261103000000_organization_user_ca.sql");
    const SQLITE_ACCOUNT_BROWSER: &str =
        include_str!("../migrations/sqlite/20261108000000_account_browser.sql");
    const POSTGRES_ACCOUNT_BROWSER: &str =
        include_str!("../migrations/postgres/20261108000000_account_browser.sql");
    const SQLITE_USER_CA_KRL: &str =
        include_str!("../migrations/sqlite/20261109000000_user_ca_krl.sql");
    const POSTGRES_USER_CA_KRL: &str =
        include_str!("../migrations/postgres/20261109000000_user_ca_krl.sql");
    const SQLITE_HOST_GRANTS: &str =
        include_str!("../migrations/sqlite/20261117000000_host_grants.sql");
    const POSTGRES_HOST_GRANTS: &str =
        include_str!("../migrations/postgres/20261117000000_host_grants.sql");
    const SQLITE_ACCESS_REQUESTS: &str =
        include_str!("../migrations/sqlite/20261117010000_access_requests.sql");
    const POSTGRES_ACCESS_REQUESTS: &str =
        include_str!("../migrations/postgres/20261117010000_access_requests.sql");

    const SQLITE_PASSWORD_CHANGE: &str =
        include_str!("../migrations/sqlite/20261117020000_account_password_change.sql");
    const POSTGRES_PASSWORD_CHANGE: &str =
        include_str!("../migrations/postgres/20261117020000_account_password_change.sql");
    const SQLITE_BROWSER_TOKEN_INDEXES: &str =
        include_str!("../migrations/sqlite/20261117030000_account_browser_token_indexes.sql");
    const SQLITE_AUTH_DRAFTS: &str =
        include_str!("../migrations/sqlite/20261123000000_organization_auth_drafts.sql");
    const POSTGRES_AUTH_DRAFTS: &str =
        include_str!("../migrations/postgres/20261123000000_organization_auth_drafts.sql");
    const SQLITE_AUTH_DRAFT_TESTS: &str =
        include_str!("../migrations/sqlite/20261123010000_organization_auth_draft_tests.sql");
    const POSTGRES_AUTH_DRAFT_TESTS: &str =
        include_str!("../migrations/postgres/20261123010000_organization_auth_draft_tests.sql");
    const SQLITE_AUTH_DRAFT_TEST_ADMISSION: &str = include_str!(
        "../migrations/sqlite/20261123020000_organization_auth_draft_test_admission.sql"
    );
    const POSTGRES_AUTH_DRAFT_TEST_ADMISSION: &str = include_str!(
        "../migrations/postgres/20261123020000_organization_auth_draft_test_admission.sql"
    );
    const SQLITE_AUTH_CONNECTIONS: &str =
        include_str!("../migrations/sqlite/20261123030000_organization_auth_connections.sql");
    const POSTGRES_AUTH_CONNECTIONS: &str =
        include_str!("../migrations/postgres/20261123030000_organization_auth_connections.sql");
    const SQLITE_AUTH_ACTIVATION_PREFLIGHTS: &str = include_str!(
        "../migrations/sqlite/20261123040000_organization_auth_activation_preflights.sql"
    );
    const POSTGRES_AUTH_ACTIVATION_PREFLIGHTS: &str = include_str!(
        "../migrations/postgres/20261123040000_organization_auth_activation_preflights.sql"
    );
    const SQLITE_AUTH_MEMBER_LINKS: &str =
        include_str!("../migrations/sqlite/20261123050000_organization_auth_member_links.sql");
    const POSTGRES_AUTH_MEMBER_LINKS: &str =
        include_str!("../migrations/postgres/20261123050000_organization_auth_member_links.sql");

    const SQLITE_AUTH_LINK_ADMISSION: &str =
        include_str!("../migrations/sqlite/20261123060000_organization_auth_link_admission.sql");
    const POSTGRES_AUTH_LINK_ADMISSION: &str =
        include_str!("../migrations/postgres/20261123060000_organization_auth_link_admission.sql");

    fn test_directory() -> PathBuf {
        let path = std::env::temp_dir().join(format!("scoplen-schema-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).expect("create isolated test directory");
        path
    }

    async fn remove_test_directory(path: PathBuf) {
        for attempt in 0..20 {
            match std::fs::remove_dir_all(&path) {
                Ok(()) => return,
                Err(error) if error.raw_os_error() == Some(32) && attempt < 19 => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => panic!("remove test directory {}: {error}", path.display()),
            }
        }
    }

    fn sqlite_migration_source() -> String {
        [
            SQLITE_ORGANIZATIONS,
            SQLITE_AUDIT,
            SQLITE_DEPLOYMENT_AUDIT,
            SQLITE_SYNC,
            SQLITE_KEYS,
            SQLITE_JOBS,
            SQLITE_MEMBER_REMOVAL,
            SQLITE_PERSONAL_VAULTS,
            SQLITE_EPOCH_RETIREMENT,
            SQLITE_PERSONAL_ENROLLMENT,
            SQLITE_PERSONAL_ADMISSION,
            SQLITE_DEVICE_TOKEN_KEYS,
            SQLITE_DEVICE_AUTHENTICATION,
            SQLITE_OPERATOR_SETUP,
            SQLITE_OPERATOR_TOKEN_KEYS,
            SQLITE_OPERATOR_ADMISSION,
            SQLITE_OPERATOR_SESSIONS,
            SQLITE_PERSONAL_INVITATION_ADMISSION,
            SQLITE_PAIRING_ADMISSION,
            SQLITE_PAIRING_SESSIONS,
            SQLITE_SYNC_WRITE_ADMISSION,
            SQLITE_ACCOUNT_PASSWORD_PROBE_KEY,
            SQLITE_ACCEPTED_ACCOUNT_KEY_PUT,
            SQLITE_ACCOUNT_USED_IDS,
            SQLITE_ACCOUNT_PASSWORD_BOOTSTRAP,
            SQLITE_ACCOUNT_ENTRY_STATE,
            SQLITE_ACCOUNT_OPERATION_RECEIPTS,
            SQLITE_ACCOUNT_PASSWORD_LOGIN,
            SQLITE_ORGANIZATION_MEMBERSHIPS,
            SQLITE_ORGANIZATION_UPDATE_TIME,
            SQLITE_TEAM_LIFECYCLE,
            SQLITE_ORGANIZATION_INVENTORY,
            SQLITE_ORGANIZATION_USER_CA,
            SQLITE_ACCOUNT_BROWSER,
            SQLITE_USER_CA_KRL,
            SQLITE_HOST_GRANTS,
            SQLITE_ACCESS_REQUESTS,
            SQLITE_PASSWORD_CHANGE,
            SQLITE_BROWSER_TOKEN_INDEXES,
            SQLITE_AUTH_DRAFTS,
            SQLITE_AUTH_DRAFT_TESTS,
            SQLITE_AUTH_DRAFT_TEST_ADMISSION,
            SQLITE_AUTH_CONNECTIONS,
            SQLITE_AUTH_ACTIVATION_PREFLIGHTS,
            SQLITE_AUTH_MEMBER_LINKS,
            SQLITE_AUTH_LINK_ADMISSION,
            include_str!(
                "../migrations/sqlite/20261123070000_organization_auth_link_comparison_keys.sql"
            ),
            include_str!("../migrations/sqlite/20261124000000_organization_shared_vaults.sql"),
            include_str!("../migrations/sqlite/20261124010000_shared_vault_key_evidence.sql"),
            include_str!("../migrations/sqlite/20261124020000_shared_object_author_evidence.sql"),
            include_str!("../migrations/sqlite/20261124030000_organization_auth_device_proofs.sql"),
            include_str!("../migrations/sqlite/20261125000000_organization_auth_governance.sql"),
            include_str!("../migrations/sqlite/20261208000000_hosted_personal_registration.sql"),
            include_str!("../migrations/sqlite/20261208010000_hosted_team_binding.sql"),
        ]
        .join("\n")
    }

    fn postgres_migration_source() -> String {
        [
            POSTGRES_ORGANIZATIONS,
            POSTGRES_AUDIT,
            POSTGRES_DEPLOYMENT_AUDIT,
            POSTGRES_SYNC,
            POSTGRES_KEYS,
            POSTGRES_JOBS,
            POSTGRES_MEMBER_REMOVAL,
            POSTGRES_PERSONAL_VAULTS,
            POSTGRES_EPOCH_RETIREMENT,
            POSTGRES_PERSONAL_ENROLLMENT,
            POSTGRES_PERSONAL_ADMISSION,
            POSTGRES_DEVICE_TOKEN_KEYS,
            POSTGRES_DEVICE_AUTHENTICATION,
            POSTGRES_OPERATOR_SETUP,
            POSTGRES_OPERATOR_TOKEN_KEYS,
            POSTGRES_OPERATOR_ADMISSION,
            POSTGRES_OPERATOR_SESSIONS,
            POSTGRES_PERSONAL_INVITATION_ADMISSION,
            POSTGRES_PAIRING_ADMISSION,
            POSTGRES_PAIRING_SESSIONS,
            POSTGRES_SYNC_WRITE_ADMISSION,
            POSTGRES_ACCOUNT_PASSWORD_PROBE_KEY,
            POSTGRES_ACCEPTED_ACCOUNT_KEY_PUT,
            POSTGRES_ACCOUNT_USED_IDS,
            POSTGRES_ACCOUNT_PASSWORD_BOOTSTRAP,
            POSTGRES_ACCOUNT_ENTRY_STATE,
            POSTGRES_ACCOUNT_OPERATION_RECEIPTS,
            POSTGRES_ACCOUNT_PASSWORD_LOGIN,
            POSTGRES_ORGANIZATION_MEMBERSHIPS,
            POSTGRES_ORGANIZATION_UPDATE_TIME,
            POSTGRES_TEAM_LIFECYCLE,
            POSTGRES_ORGANIZATION_INVENTORY,
            POSTGRES_ORGANIZATION_USER_CA,
            POSTGRES_ACCOUNT_BROWSER,
            POSTGRES_USER_CA_KRL,
            POSTGRES_HOST_GRANTS,
            POSTGRES_ACCESS_REQUESTS,
            POSTGRES_PASSWORD_CHANGE,
            POSTGRES_AUTH_DRAFTS,
            POSTGRES_AUTH_DRAFT_TESTS,
            POSTGRES_AUTH_DRAFT_TEST_ADMISSION,
            POSTGRES_AUTH_CONNECTIONS,
            POSTGRES_AUTH_ACTIVATION_PREFLIGHTS,
            POSTGRES_AUTH_MEMBER_LINKS,
            POSTGRES_AUTH_LINK_ADMISSION,
            include_str!(
                "../migrations/postgres/20261123070000_organization_auth_link_comparison_keys.sql"
            ),
            include_str!("../migrations/postgres/20261124000000_organization_shared_vaults.sql"),
            include_str!("../migrations/postgres/20261124010000_shared_vault_key_evidence.sql"),
            include_str!("../migrations/postgres/20261124020000_shared_object_author_evidence.sql"),
            include_str!(
                "../migrations/postgres/20261124030000_organization_auth_device_proofs.sql"
            ),
            include_str!("../migrations/postgres/20261125000000_organization_auth_governance.sql"),
            include_str!("../migrations/postgres/20261208000000_hosted_personal_registration.sql"),
            include_str!("../migrations/postgres/20261208010000_hosted_team_binding.sql"),
        ]
        .join("\n")
    }

    #[test]
    fn migration_pairs_match_the_logical_schema() {
        validate_migration_source(&sqlite_migration_source(), false)
            .expect("SQLite migration set matches schema");
        let postgres = postgres_migration_source();
        validate_migration_source(&postgres, true)
            .expect("PostgreSQL migration set matches schema");
        assert_invalid_postgres_generation_type_is_rejected(&postgres);
    }

    fn assert_invalid_postgres_generation_type_is_rejected(postgres: &str) {
        assert!(
            validate_migration_source(
                &postgres.replace(
                    "ALTER COLUMN credential_generation TYPE BYTEA",
                    "ALTER COLUMN credential_generation TYPE TEXT",
                ),
                true,
            )
            .is_err(),
            "an invalid final generation type must still fail",
        );
    }

    #[test]
    fn table_source_follows_completed_rebuilds_without_matching_temporary_tables() {
        let source = "CREATE TABLE example (value INTEGER NOT NULL);\n\
            CREATE TABLE example_next (value BLOB NOT NULL);\n\
            DROP TABLE example;\n\
            ALTER TABLE example_next RENAME TO example;\n\
            CREATE TABLE example_retained AS SELECT * FROM example;\n\
            CREATE TABLE example_next (value TEXT NOT NULL);";
        assert_eq!(table_source(source, "example").unwrap(), "value BLOB NOT NULL");
        assert!(table_source(source, "exam").is_err(), "table names must match exactly");
    }

    #[test]
    fn migration_schema_mismatch_fails_closed() {
        let result =
            validate_migration_source("CREATE TABLE organizations (id TEXT NOT NULL);", false);
        assert!(result.is_err(), "missing migration tables must be rejected");
    }

    #[tokio::test]
    async fn postgres_connection_rejects_malformed_urls() {
        let result = crate::PostgresStore::connect("not a PostgreSQL URL").await;
        assert!(result.is_err(), "malformed PostgreSQL URLs must fail before opening a pool");
    }

    #[tokio::test]
    async fn sqlite_migrations_match_the_logical_schema() {
        let directory = test_directory();
        let store =
            SqliteStore::open(&directory.join("scoplen.sqlite")).await.expect("open SQLite store");
        let schema = sqlite_schema(store.pool()).await.expect("inspect SQLite schema");
        compare_schema(&schema).expect("SQLite schema matches logical schema");
        store.pool().close().await;
        drop(store);
        remove_test_directory(directory).await;
    }

    #[tokio::test]
    async fn browser_migration_preserves_native_attempts_and_requires_browser_key_binding() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("owned migration database");
        for migration in
            crate::SQLITE_MIGRATIONS.iter().filter(|item| item.version < 20_261_108_000_000)
        {
            sqlx::raw_sql(&migration.sql).execute(&pool).await.expect("preceding migration");
        }
        sqlx::query("INSERT INTO account_password_attempts (attempt_digest,origin_digest,username,password_profile,password_salt,issued_at_ms,expires_at_ms) VALUES ($1,$2,'native-test',1,$3,1,120001)")
            .bind([1_u8; 32].as_slice()).bind([2_u8; 32].as_slice()).bind([3_u8; 16].as_slice())
            .execute(&pool).await.expect("retained native attempt");
        sqlx::query("INSERT INTO account_entry_admission (endpoint,kind,bucket_key,window_start_ms,attempts,failure_streak,last_admitted_ms,retire_at_ms) VALUES (1,1,$1,0,29,0,1,600001)")
            .bind([127_u8,0,0,1].as_slice()).execute(&pool).await.expect("retained admission debt");
        sqlx::raw_sql(SQLITE_ACCOUNT_BROWSER).execute(&pool).await.expect("browser migration");
        let retained: (i64, Option<String>) = sqlx::query_as(
            "SELECT purpose,browser_jkt FROM account_password_attempts WHERE attempt_digest=$1",
        )
        .bind([1_u8; 32].as_slice())
        .fetch_one(&pool)
        .await
        .expect("retained binding");
        assert_eq!(retained, (0, None));
        let debt: i64 =
            sqlx::query_scalar("SELECT attempts FROM account_entry_admission WHERE endpoint=1")
                .fetch_one(&pool)
                .await
                .expect("retained admission debt");
        assert_eq!(debt, 29);
        for (purpose, key) in [(1, None), (0, Some("A".repeat(43))), (1, Some("short".into()))] {
            let result = sqlx::query("INSERT INTO account_password_attempts (attempt_digest,origin_digest,username,password_profile,password_salt,issued_at_ms,expires_at_ms,purpose,browser_jkt) VALUES ($1,$2,'browser-test',1,$3,1,120001,$4,$5)")
                .bind([4_u8; 32].as_slice()).bind([2_u8; 32].as_slice()).bind([3_u8; 16].as_slice())
                .bind(purpose).bind(key).execute(&pool).await;
            assert!(result.is_err(), "invalid native/browser binding must fail");
        }
        sqlx::query("INSERT INTO account_password_attempts (attempt_digest,origin_digest,username,password_profile,password_salt,issued_at_ms,expires_at_ms,purpose,browser_jkt) VALUES ($1,$2,'browser-test',1,$3,1,120001,1,$4)")
            .bind([4_u8; 32].as_slice()).bind([2_u8; 32].as_slice()).bind([3_u8; 16].as_slice())
            .bind("A".repeat(43)).execute(&pool).await.expect("browser-bound attempt");
        pool.close().await;
    }

    #[cfg(feature = "postgres-integration")]
    #[tokio::test]
    async fn postgres_browser_migration_preserves_native_attempts_and_admission_debt() {
        let database = std::env::var("SCOPLEN_TEST_DATABASE_URL").expect("PostgreSQL fixture URL");
        let owner = sqlx::PgPool::connect(&database).await.expect("owned PostgreSQL pool");
        let schema = format!("account_browser_upgrade_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA {schema}"))
            .execute(&owner)
            .await
            .expect("isolated migration schema");
        let mut url = url::Url::parse(&database).expect("database URL");
        url.query_pairs_mut().append_pair("options", &format!("-csearch_path={schema}"));
        let pool = sqlx::PgPool::connect(url.as_str()).await.expect("isolated PostgreSQL pool");
        for migration in
            crate::POSTGRES_MIGRATIONS.iter().filter(|item| item.version < 20_261_108_000_000)
        {
            sqlx::raw_sql(&migration.sql).execute(&pool).await.expect("preceding migration");
        }
        sqlx::query("INSERT INTO account_password_attempts (attempt_digest,origin_digest,username,password_profile,password_salt,issued_at_ms,expires_at_ms) VALUES ($1,$2,'native-test',1,$3,1,120001)")
            .bind([1_u8; 32].as_slice()).bind([2_u8; 32].as_slice()).bind([3_u8; 16].as_slice())
            .execute(&pool).await.expect("retained native attempt");
        sqlx::query("INSERT INTO account_entry_admission (endpoint,kind,bucket_key,window_start_ms,attempts,failure_streak,last_admitted_ms,retire_at_ms) VALUES (1,1,$1,0,29,0,1,600001)")
            .bind([127_u8,0,0,1].as_slice()).execute(&pool).await.expect("retained admission debt");
        sqlx::raw_sql(POSTGRES_ACCOUNT_BROWSER).execute(&pool).await.expect("browser migration");
        let retained: (i64, Option<String>) = sqlx::query_as(
            "SELECT purpose,browser_jkt FROM account_password_attempts WHERE attempt_digest=$1",
        )
        .bind([1_u8; 32].as_slice())
        .fetch_one(&pool)
        .await
        .expect("retained binding");
        assert_eq!(retained, (0, None));
        let debt: i64 =
            sqlx::query_scalar("SELECT attempts FROM account_entry_admission WHERE endpoint=1")
                .fetch_one(&pool)
                .await
                .expect("retained admission debt");
        assert_eq!(debt, 29);
        for (purpose, key) in [(1_i64, None), (0, Some("A".repeat(43))), (1, Some("short".into()))]
        {
            let result = sqlx::query("INSERT INTO account_password_attempts (attempt_digest,origin_digest,username,password_profile,password_salt,issued_at_ms,expires_at_ms,purpose,browser_jkt) VALUES ($1,$2,'browser-test',1,$3,1,120001,$4,$5)")
                .bind([4_u8; 32].as_slice()).bind([2_u8; 32].as_slice()).bind([3_u8; 16].as_slice())
                .bind(purpose).bind(key).execute(&pool).await;
            assert!(result.is_err(), "invalid native/browser binding must fail");
        }
        sqlx::query("INSERT INTO account_password_attempts (attempt_digest,origin_digest,username,password_profile,password_salt,issued_at_ms,expires_at_ms,purpose,browser_jkt) VALUES ($1,$2,'browser-test',1,$3,1,120001,1,$4)")
            .bind([4_u8; 32].as_slice()).bind([2_u8; 32].as_slice()).bind([3_u8; 16].as_slice())
            .bind("A".repeat(43)).execute(&pool).await.expect("browser-bound attempt");
        pool.close().await;
        sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
            .execute(&owner)
            .await
            .expect("remove owned migration schema");
        owner.close().await;
    }

    #[cfg(feature = "postgres-integration")]
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn postgres_migrations_match_the_sqlite_logical_schema() {
        let Some(database_url) = std::env::var_os("SCOPLEN_TEST_DATABASE_URL") else {
            panic!("SCOPLEN_TEST_DATABASE_URL is required for the PostgreSQL integration test");
        };
        let database_url = database_url.to_str().expect("database URL is valid UTF-8");
        let postgres =
            crate::PostgresStore::connect(database_url).await.expect("open PostgreSQL store");
        let schema = postgres_schema(postgres.pool()).await.expect("inspect PostgreSQL schema");
        compare_schema(&schema).expect("PostgreSQL schema matches logical schema");
        postgres.ping().await.expect("PostgreSQL readiness succeeds");
        let migration_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
            .fetch_one(postgres.pool())
            .await
            .expect("read PostgreSQL migration history");
        assert_eq!(
            migration_count,
            i64::try_from(crate::POSTGRES_MIGRATIONS.iter().count()).unwrap()
        );
        postgres.pool().close().await;
        let reopened = crate::PostgresStore::connect(database_url)
            .await
            .expect("PostgreSQL migration replay is idempotent");
        let replay_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
            .fetch_one(reopened.pool())
            .await
            .expect("read replayed migration history");
        assert_eq!(replay_count, migration_count);

        let invalid_organization =
            sqlx::query("INSERT INTO organizations (id, name, created_at_ms) VALUES ($1, $2, $3)")
                .bind(vec![1_u8; 15])
                .bind("Invalid")
                .bind(0_i64)
                .execute(reopened.pool())
                .await;
        assert!(invalid_organization.is_err(), "the 16-byte organization id check must hold");
        let invalid_vault = sqlx::query("INSERT INTO sync_vaults (vault_id, kind) VALUES ($1, $2)")
            .bind(vec![1_u8; 16])
            .bind("unsupported")
            .execute(reopened.pool())
            .await;
        assert!(invalid_vault.is_err(), "the vault kind check must hold");
        let missing_parent = sqlx::query(
            "INSERT INTO sync_acks (vault_id, device_id, cursor, acknowledged_at_ms) VALUES ($1, $2, $3, $4)",
        )
        .bind(vec![1_u8; 16])
        .bind(vec![2_u8; 16])
        .bind(0_i64)
        .bind(0_i64)
        .execute(reopened.pool())
        .await;
        assert!(missing_parent.is_err(), "the vault foreign key must hold");
        let invalid_job = sqlx::query(
            "INSERT INTO jobs (id, kind, payload, available_at_ms, created_at_ms) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(vec![3_u8; 16])
        .bind("job")
        .bind(vec![0_u8; 1_048_577])
        .bind(0_i64)
        .bind(0_i64)
        .execute(reopened.pool())
        .await;
        assert!(invalid_job.is_err(), "the job payload limit must hold");

        let organization = uuid::Uuid::new_v4().into_bytes();
        sqlx::query("INSERT INTO organizations (id, name, created_at_ms) VALUES ($1, $2, $3)")
            .bind(organization.as_slice())
            .bind("PostgreSQL parity")
            .bind(1_i64)
            .execute(reopened.pool())
            .await
            .expect("insert PostgreSQL audit organization");
        let audit = reopened
            .append_audit_event(organization, b"postgres event", 1)
            .await
            .expect("append PostgreSQL audit event");
        assert_eq!(
            reopened.verify_audit_chain(organization).await.expect("verify audit"),
            audit.event_hash
        );
        let checkpoint = crate::AuditCheckpoint {
            organization_id: organization,
            sequence: audit.sequence,
            head_hash: audit.event_hash,
            signature: [4; 64],
            signed_at_ms: 2,
        };
        reopened.write_audit_checkpoint(&checkpoint).await.expect("write PostgreSQL checkpoint");
        let account = uuid::Uuid::new_v4().into_bytes();
        let key_update = crate::account_keys::AccountKeyBundleUpdate {
            revision: 1,
            device_wraps: vec![crate::account_keys::DeviceWrap {
                device_id: [7; 16],
                wrapped_ark: vec![7, 1],
            }],
            account_signing_key: vec![7, 2],
            account_kem_key: vec![7, 3],
            recovery_blob: vec![7, 4],
            signature: [7; 64],
        };
        assert_eq!(
            reopened
                .put_account_key_bundle(account, &key_update)
                .await
                .expect("put PostgreSQL account key"),
            crate::account_keys::AccountKeyBundlePut::Applied { revision: 1 }
        );
        reopened
            .replace_account_key_statements(account, &[vec![2], vec![1]], &[vec![3]])
            .await
            .expect("replace PostgreSQL account key statements");
        let key_bundle = reopened
            .get_account_key_bundle(account, [7; 16])
            .await
            .expect("get PostgreSQL account key");
        assert_eq!(key_bundle.wrapped_ark, vec![7, 1]);
        assert_eq!(key_bundle.certificates, vec![vec![1], vec![2]]);
        let job_id = uuid::Uuid::new_v4().into_bytes();
        reopened
            .enqueue_job(job_id, "postgres-parity", b"payload", 0)
            .await
            .expect("enqueue PostgreSQL job");
        let created_at_ms: i64 = sqlx::query_scalar("SELECT created_at_ms FROM jobs WHERE id = $1")
            .bind(job_id.as_slice())
            .fetch_one(reopened.pool())
            .await
            .expect("read PostgreSQL job creation time");
        let claimed = reopened
            .claim_job("postgres-worker", created_at_ms, 1_000)
            .await
            .expect("claim PostgreSQL job")
            .expect("PostgreSQL job is available");
        assert_eq!(claimed.id, job_id);
        reopened
            .complete_job(job_id, "postgres-worker", created_at_ms + 1)
            .await
            .expect("complete PostgreSQL job");
        sqlx::query("DELETE FROM sync_account_key_bundles WHERE account_id = $1")
            .bind(account.as_slice())
            .execute(reopened.pool())
            .await
            .expect("clean PostgreSQL account key");
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(organization.as_slice())
            .execute(reopened.pool())
            .await
            .expect("clean PostgreSQL parity organization");
        reopened.pool().close().await;
    }
}
