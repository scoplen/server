# Scoplen server

The self-hosted Scoplen server, host agent, administration CLI, and web-console workspace.
Scoplen is a Plystra project. This repository is licensed under AGPL-3.0-only.

## Status

Maturity: Exploration. Maintenance: Active. The repository baseline (roadmap V1) is complete. The
current binary provides role selection, validated TOML and `SPL_` environment configuration,
first-run deployment material, a single public listener, health/readiness/metrics endpoints, and
plain, file-based, or ACME TLS. The `api`, `worker`, and `edge` roles open the selected SQLite or
PostgreSQL database and apply forward migrations; readiness checks that database. The SQLite
storage layer has the first sync foundation: per-vault gap-free sequence allocation, atomic
compare-and-swap batches, current change and snapshot paging, acknowledgement cursors, and
bounded version reads. Its atomic worker retention pass keeps the current version plus at most
20 previous versions for 30 days. For an enrolled Personal vault, it verifies the complete signed
certificate/revocation set and current admission identities, then reads every device's ACK and
purges eligible tombstones in the same transaction. A missing ACK counts as zero; an inactive or
missing unrevoked identity disables early purging. Empty or unsupported membership, including
Shared/organization and bare Personal vaults, retains the 180-day tombstone policy. Invalid signed
state or an ACK ahead of the vault fails the pass without partial deletion. Purging removes all
retained versions of the tombstone and advances the purge horizon. The `scoplen-store` queue now
persists opaque jobs with bounded payloads, atomic claims, owner-checked leases, retry/failure
state, and expired-lease requeue; the `worker` role runs a 30-second heartbeat that requeues
abandoned leases.
Standalone `ca` and `gateway` roles do not open a database or generate Personal setup material.
New bootstrap material uses exclusive file creation and, on Unix, owner read/write permissions
(`0600`). Existing files are preserved; an incomplete CA pair requires recovery from the
operator's backup. Windows creates a missing data directory with a protected, inheritable DACL
for the server account, Local System and Administrators before opening storage. Existing
directories and private keys with unsafe or unsupported ACLs are rejected without changing
their permissions. This requires OS Windows PowerShell 5.1; see
[Windows data-directory permissions](docs/windows-data-directory.md) for provisioning and
recovery. Operators remain responsible for preventing untrusted parent-directory replacement.
The `scoplen-sync` crate now exposes a K-4 HTTP/CBOR router for a session handshake that lists
account-owned personal vaults and current shared-vault memberships with their rotation state,
shared-vault creation, key retrieval, epoch publication, and member addition and removal, plus
account key bundles, changes,
snapshots, version reads, object writes, acknowledgements, and the authenticated
`/sync/v1/notify` WebSocket. The notification adapter sends the D-75 method context, verifies the
strict binary CBOR token/proof message within ten seconds of opening, and acknowledges successful
authentication before any event. Both classic GET and HTTP/2 extended CONNECT are supported.
It fans out deterministic CBOR events through a caller-owned local hub. Committed object writes
publish a vault-advancement hint to connected devices that
still pass notification and vault-read authorization; notification delivery cannot roll back a
write, and clients can fall back to polling. SQLite delivers locally after commit; PostgreSQL
queues the hint in the mutation transaction and uses one LISTEN connection per API instance
for both local and remote delivery. Rolled-back transactions emit no hint. The router
requires an injected authenticator that binds DPoP proofs to the request method and
URI, authorizes vault, account-key, and notification operations, records the creator's initial
shared-vault membership and opaque epoch-1 key wrap, adds and removes members with historical
opaque wraps, commits account-key signatures and the complete certified, unrevoked recipient set,
and validates encrypted
envelopes before storage. The caller selects a SQLite or PostgreSQL store for the entire
authenticated router. The PostgreSQL path has been exercised through HTTP/CBOR against PostgreSQL
17. The API listener mounts the Personal session, account-key read and publication, vault-key read,
changes, snapshot, version read, signed object write, ACK, and notification routes. It verifies the enrolled
device token, exact method/path/ath DPoP proof, durable replay claim, current device certificate,
required scope, and Personal vault ownership. Before Shared vault admission, an enrolled Device
can use `GET /sync/v1/orgs/{org}/members/{membership}/key-publication` to read the current
public Account keys of an active teammate in the same Organization. The lookup requires
`sync:read` and returns one uncached CBOR publication.
After authentication and scope checks, absent and foreign Personal vault ids return the same
`404 sync.object_not_found` without exposing resource metadata. Writes verify the envelope
signature and current key epoch. Writes and ACKs recheck authorization inside the storage
transaction. Notifications
require `sync:read`, close at token expiry, and recheck current device/account authorization every
second and before sending events. State checks and event sends have bounded deadlines so stalled
storage or a non-reading peer cannot retain a subscription until token expiry. The listener and
committed writes use the same local hub on SQLite or PostgreSQL. PostgreSQL receipt and a bounded
64-hint dispatcher run as futures owned by the API listener; recipient authorization is bounded
to five seconds. LISTEN must complete before readiness and socket admission. An observed listener
gap, queue overflow, authorization outage or worker shutdown fences current connections with
1011; new connections during an outage also fail with 1011. Reconnect attempts use five-second
database deadlines and capped 100 ms to five-second backoff. Hints carry no object or key material,
are validated before dispatch and remain best effort: reconnect and pull changes, or poll every
60 seconds while unavailable. A lost COMMIT reply can still accompany a committed hint; the HTTP
result remains uncertain and must never trigger automatic batch replay. Shared-vault mutations
remain unmounted. The retired Personal invitation/enrollment and pairing entry points are
removed from the server, including their verifier, storage adapters, authorization and worker
maintenance. Historical migrations and tables remain intact and unused by runtime.

The Shared vault acceptance router retains an audit-signed author proof in the same
transaction as each object version. A current recipient can retrieve the exact proof at
`GET /sync/v1/vaults/{vault}/objects/{object}/versions/{sequence}/author` and verify
the retained version using the independently trusted writer and deployment keys.
The proof remains available to current recipients after the writer leaves and expires
with the version. The ordinary API listener requires the separate Shared vault activation gate
before serving this route.

Operator tokens retain the published inert legacy scope claim; it authorizes no current business
operation or Account/Device entry. Existing
Accounts and Devices keep authentication and sync. Native Account registration, exact
historical confirmation, password options/login and independent Device admission are mounted.
Password login supplies encrypted bootstrap and a Device-admission capability. A newly admitted
Device uses ordinary Device authentication before accessing Personal sync.
`scoplen-identity` retains the maintained
Operator passkey verifier. A separate SQLite/PostgreSQL
device access-token keyring stores an encrypted Ed25519 seed, exposes only public verification
keys, rotates the active key after 30 days with a seven-day verification overlap, and audits
creation and rotation in the same transaction. The API listener mounts
`POST /api/v1/auth/challenge`, `/api/v1/auth/device`, and `/api/v1/auth/refresh`, plus public
`GET /.well-known/jwks.json`. The store backs these routes with durable device challenge digests,
per-endpoint admission and cooldowns, same-transaction nonce consumption and token issuance,
absolute-expiry refresh families, single-use rotation and reuse revocation, and cross-instance
DPoP replay claims on SQLite and PostgreSQL. Native refresh uses a JSON credential; browser
refresh accepts only the scoped `HttpOnly` cookie with the exact trusted Origin and returns the
rotated credential only in `Set-Cookie`. Independent Operator authentication storage also
provides per-endpoint source, setup-digest, ceremony and verified-Operator admission, durable
DPoP replay claims, and audit-atomic setup finish cooldown updates on both databases.
The stores also provide discoverable Operator login with current passkey counter and backup-state
verification, atomic ceremony consumption and audited browser-session creation, independent
30-day refresh families, single-use cookie rotation and matching-token reuse revocation. Refresh
proofs are reverified and durably claimed within the rotation transaction. Current family,
Operator and credential authorization can be rechecked inside an administration mutation
transaction. Complete token JSON and the scoped secure cookie are validated before commit, and
an uncertain commit returns no session secrets. The API listener mounts the strict Operator
setup and login options/finish routes, and dispatches Operator browser refresh cookies to their
independent verifier and family store. The Operator console connects setup and fresh Passkey login, with explicit current-session server sign out distinct from
local tab locking. A dedicated Operator keyring uses
independent Ed25519 seeds, `operator-` key identifiers, and purpose-bound encrypted envelopes,
with the same audited 30-day rotation
and seven-day overlap. Public `GET /.well-known/operator-jwks.json` exposes only that keyring;
the device JWKS remains separate. Both routes return a non-cacheable 503 if key storage,
integrity, KMS validation, or a required audit write fails. Remaining console administration and
control-plane authorization remain roadmap work.

The Account password probe-key storage boundary provides independent random Kprobe initialization
and same-value KMS rewrapping on SQLite and PostgreSQL. It stores only a purpose-bound encrypted
key, serializes independent instances and commits every initialization/rewrap with deployment
audit before returning. Missing singleton state, invalid ciphertext or an incorrect KMS key fails
without generating a replacement. Database guards also reject clearing, deleting or replacing
an initialized singleton and changing its original creation metadata. Same-value KMS rewrapping
remains available. Restart and ordinary token-key rotation preserve Kprobe.
API startup initializes Kprobe before serving Account entry. Intentional Kprobe replacement is not exposed.

Account-entry admission and request-challenge storage is independent of Device and Operator
authentication. Its independent endpoint windows, cooldowns, bounded capacity and monotonic database
time survive restart and are shared by replicas. Challenges retain only digests, expire after
two minutes and can be consumed with business state and deployment audit in one transaction.
Bounded indexed maintenance removes expired transient state without discarding live debt.
The API mounts native request-challenge, registration, password options/login, Device-admission
and ordinary password-change routes. Each charges source before collecting the body and rejects browser credentials, queries
and untrusted Origin. Registration, password login, Device admission and password change share 16 concurrent proof
jobs without a waiting queue, bound body/precommit preparation, and never deadline-cancel an
attempted business COMMIT. A confirmed
submit returns 201; explicit exact confirmation returns 200 without granting session authority.
Unknown business commits require fresh-proof confirmation with the original payload and keys.

The `[accounts]` settings control new registration and the deployment-lifetime used-Account-id
ceiling. Their environment overrides are `SPL_ACCOUNTS_REGISTRATION_ENABLED` and
`SPL_ACCOUNTS_USED_ACCOUNT_ID_LIMIT`. Closing registration preserves exact confirmation.
API startup reserves existing Account ids and rejects retained-ceiling drift or damaged probe
state before listener admission; worker/edge-only processes do not initialize Account entry.
Capacity warnings contain fixed classes and aggregate counts only. Exhaustion blocks new
registrations while existing authentication/sync and confirmation retain their own checks.

A shared deployment can opt in to first Account registration using a one-use grant from a
registered hosting service. Scoplen checks the service credential's current generation when
issuing a grant and again when the client obtains and uses its registration challenge. Creating
the Account, first Device and Personal vault consumes the grant and records both receipts in one
transaction. An existing Account signs in and admits a new Device using native credentials, even
while the hosting service is unavailable. See the [deployment configuration](docs/architecture.md#hosted-personal-registration).

Durable password options and login coordinators strictly decode published requests, read the
already initialized probe key, and commit transient state and mandatory audits together.
Options retain the attempt/origin digests plus canonical username/profile/salt bindings for two
minutes, at most 168 application bytes per row.
Login compares the shared fixed-size verifier, consumes a matching attempt, validates the full
current signed bootstrap, and issues a five-minute digest-only admission capability after
confirmed commit. Unknown usernames use stable synthetic salt/verifier derivations. Capacity is
16,384 retained attempts, 4,096 capabilities, and four capabilities per Account. Rate rejection
preserves the attempt while retaining admitted quota debt. Preparation timeouts acknowledge
rollback; COMMIT is never cancelled. Account deletion cascades capabilities without deleting
permanent used-id digests. The existing once-per-second worker gate retires at most 100 indexed
due rows from each transient table. Password HTTP shares the registration proof-work limit,
strict native metadata and bounded zeroizing body handling. An unconfirmed options or login
commit returns no attempt, token or bootstrap. Account inactive-state
enforcement across all authenticated surfaces and complete V3 acceptance remain separate.

Account-key publication retains the complete accepted canonical signed K-4 PUT with its
serving projection and audit in the same transaction. The bounded storage reader requires exact
agreement with every current field, signature and wrap. Existing projection-only rows remain
without acceptance evidence; historical accepted evidence is preserved. Lower-level new revisions
for legacy Accounts invalidate prior evidence, and exact replay does not backfill it. This storage
prerequisite adds no Account password route or credentials to existing Accounts.

The initial password Account storage helper creates a new Account, active Device/certificate,
Personal epoch-one key, exact accepted K-4 PUT and generation-one credential in the caller's
SQLite/PostgreSQL transaction. Only the fixed verifier and public/encrypted bootstrap state are
stored. A creation-only ownership marker distinguishes legacy Accounts from damaged password
Accounts; missing credentials fail closed. Database guards prevent ownership conversion and
standalone deletion, and require credential generations to advance. Parent Account deletion cascades its
credential. The bounded current-snapshot reader validates complete signatures and recipients,
accepted evidence, root/ownership anchors and the supported Personal state. Other epochs,
pending rotation and root changes are unsupported. Only D-152's dedicated coordinator may
replace the password credential; current positive credential generations remain readable. Password Account key publication
preserves protected artifacts and existing wraps; lower-level new PUTs, independent statement
replacement and Personal recreation are rejected. Authorized exact publication replay remains
available. These helpers never commit, authorize an operation or issue a session/capability.
Their caller must atomically verify the live challenge and both possession proofs, enforce
deployment-wide Device/key freshness and admission, add the terminal receipt, consume protocol
state and append mandatory audit. A staged snapshot can be disclosed only after confirmed
commit. Complete V3 acceptance remains incomplete.

The registration storage coordinator owns strict structural decoding, decoded Device admission,
fresh challenge and Account/Device proofs, D-129 reservation, the complete new aggregate,
immutable receipt, challenge consumption and mandatory deployment audit in one business
transaction. The native HTTP adapter must first admit the actual source and enforce transport
metadata, its bounded proof permit and deadline. The coordinator preflights the complete JSON
response and checks the caller's deadline before COMMIT. Precommit expiry rolls back business
and makes a bounded mandatory failure-audit attempt. COMMIT itself is not canceled by this
deadline; the encoded response is disclosed only after confirmed commit.
An attempted new-business COMMIT without acknowledgement is an
unknown outcome; a later read cannot turn it into a rollback. Explicit `confirm` consumes a
fresh proof and confirms only the original receipt, even after Device revocation, current-root
changes or registration closure. It issues no session or current authority and cannot recreate
a deleted Account. A new `submit` never turns into historical confirmation.

The independent Device-admission coordinator claims a real password-login capability and fresh
challenge under the Account-entry and Account locks, then revalidates the complete current
bootstrap. Changed snapshot state invalidates that capability with a checked conflict; this
branch does not claim to have verified an old-root signature or select an Account quota.
Matching current state requires the additional Account signature, signed next K-4 PUT,
root-signed new certificate and fresh Device signing proof before Account quota admission.
Success adds exactly one active Device, certificate and wrap, preserving every old encrypted
root, recovery/password artifact, wrap, generation and Personal epoch. The complete next
snapshot, future login envelope, GET capacity and confirmation JSON are preflighted.
Receipt, challenge/capability consumption and mandatory audit commit together. Invalid proofs
keep the capability while consuming the challenged denial; rate rejection restores both
provisional claims. A confirmed unchanged capacity denial preserves the capability and rate
debt, consumes the challenge and requires a fresh challenge for an explicit retry.
Only a failed new-business COMMIT reports an unknown outcome. Explicit historical confirmation
uses the original receipt root and Device points, requires no current snapshot or capability,
and neither reactivates a Device nor repeats its success audit. Preparation rollback precedes a
separate five-second failure-audit preparation budget; attempted COMMIT is never cancelled.
Native `POST /api/v1/auth/accounts/device-admissions` composes this coordinator on both backends.
It shares the 16-job nonwaiting proof bound with registration/password login, validates actual-peer
source admission and native metadata before body collection, and limits the zeroizing encoded
body to 6,291,456 bytes. Its 15-second preparation deadline never cancels a store-owned COMMIT.
Confirmed new admission returns 201; exact historical confirmation returns 200. Public error
codes and change/retry flags preserve the coordinator's outcome, including unknown business
COMMIT results. Full inactive Account enforcement and complete V3 acceptance remain separate
work. The current schema does not represent active/suspended Account state.

Native `POST /api/v1/auth/accounts/password-changes` changes a known current password from an
existing enrolled Device. Obtain a fresh capability through the ordinary native password login,
then sign the exact D-152 payload with the current Account root and that same active, admitted,
unrevoked Device. The Account transaction rechecks the complete snapshot and exact successor
generation. It atomically replaces only the password salt, verifier, encrypted password ARK
wrapper and generation, with one immutable receipt and deployment success audit. Account roots,
K-4 bundle/revision, Device certificates/wraps, recovery material, Personal objects/epochs and
Organization state remain unchanged. Both capability consumers serialize the same one-use claim.

Existing native Device sessions and synchronization remain eligible. Older Account-browser
access and refresh credentials fail their existing current-generation check; sign in again with
the new password. This operation does not remove a Device or rotate the ARK, and a copied old
wrapper is not made cryptographically unusable. Recovery and browser password-change UI remain
separate work. The schema still has no Account-wide active/suspended state.

The new route shares strict native metadata, the 16-job proof bound and 15-second preparation
budget. Its encoded request is at most 16,384 bytes, protected CBOR 8,192 bytes and success JSON
1,024 bytes. Confirmed new changes return 201; fresh-proof, null-capability `confirm` returns 200
only for the original receipt. Retain the exact payload/signature after `auth.commit_outcome_unknown`;
a new password login or matching generation cannot confirm that operation. Historical confirmation
survives later password changes or Device revocation, grants no present authority and adds no
success audit. Account deletion removes the receipt.

The forward migrations preserve populated credentials, capabilities, challenges, rate debt,
original receipts and browser-family/token children. Credential generations use fixed-width
unsigned storage on both backends; initial registration remains generation one. Stop old writers
before upgrading, retain the matching deployment backup, and use the existing SQLite migration
snapshot/offline recovery procedure if an upgrade fails. Mixed-version writers are unsupported.

Receipts retain the exact request digest, original ids, canonical original Device public points,
Account signing root, committed key revision or credential generation and trusted time: 275 application bytes each, at most 65,536
per Account, deleted with that Account. No encrypted bundle, verifier or bearer is copied into
them. Deployment-wide Device freshness covers retained receipts and all current certificates,
revocations and admission rows, including legacy Accounts and cross-role SEC1 equivalence.
Without a legacy canonical-key index, it streams bounded artifacts across retained state with
constant application memory; work grows with total statements. The HTTP deadline and bounded
proof concurrency remain necessary. Legacy statement replacement shares the global singleton
before Account locks. Registration and Device admission share these immutable receipt/freshness
helpers; storage coordinator completion does not establish complete V3 acceptance.

Account-id retention has a separate SQLite/PostgreSQL storage boundary. Explicit initialization
reserves existing Account ids before enabling registration and durably admits a ceiling (default
1,048,576). Each retained row contains only the shared domain-separated digest. Database guards
preserve it after ordinary Account deletion. The registration transaction helper serializes a
new digest with the caller's business state, receipt and audit; it does not commit independently.
Explicit audited maintenance can raise the ceiling without eviction. Capacity pressure is returned
as non-identifying counters, and exhaustion does not change database readiness. This boundary is
not yet mounted as registration, an operator maintenance API or a warning-delivery mechanism.

The worker retires expired Device, Operator and Account-browser credentials in one atomic transaction
per 30-second heartbeat, independently of later authentication requests. For each kind it
locks at most 16 expired families, removes at most 256 digests and removes only empty expired
families. Further work waits for another heartbeat; a heavily rotated family cannot cause an
unbounded cascading deletion. Unexpired families and spent digests, including revoked families,
remain intact until absolute expiry. Expiry is rechecked after family locks, shutdown cancels
a blocked pass, and logs contain only confirmed counts or fixed failures. This retirement
reuses database pages; it does not vacuum or promise a smaller database file. Each pass also
removes at most 256 expired Account-browser access digests. An expired browser family remains
until its refresh digests are gone and every original access expiry has passed, so eligible
fresh-proof logout confirmation retains its original lifetime.
The API also mounts native `POST /api/v1/auth/accounts/requests/challenge`. Independent durable
Account-entry source admission runs before reading the body. Strict shared JSON and HTTP
metadata validation reject browser credentials, query parameters and mismatched origins.
Decoded Device admission, challenge capacity, independent random attempt/nonce digests and
response preflight share one transaction; unconfirmed commits disclose no challenge. Responses
are non-cacheable, without cookies or CORS grants. The worker retires expired challenges and
idle admission rows in bounded indexed batches. This challenge route creates no Account or
Device and grants no login or sync authority. The separate registration/password/admission
handlers compose their own protocol coordinators.

The Rust protocol consumers, route-contract CI and generated console API types use the same
published revision pinned in [Cargo.toml](Cargo.toml). The server consumes `scoplen-api`, `scoplen-crypto` and `scoplen-model`,
and uses the same revision for the reviewed `ssh-key` scalar-decoding fix.
D-151 supplies shared CSV preparation, typed atomic import messages and the thin browser export.
D-153 adds the shared Direct OpenSSH preparer and its browser export; both source choices use
the same typed atomic import operation.
D-150 adds the six shared single-Host access-request operations, exact Device/browser scopes,
bounded codecs and request-access rule generation. The API mounts the complete request workflow
on SQLite and PostgreSQL, including atomic finite-Grant approval and independent worker expiry.
The Account Console provides My requests, Approvals and ordinary request-access rules.
D-148 corrects composed SSH transport loss in `scoplen-ssh`, which this workspace does not
consume. This pin adds no server SSH reconnect behavior.
All six published native Account-entry endpoints are mounted on SQLite and PostgreSQL.
The sync service retains encrypted object envelopes without reading their Credential fields.
Server-hosted SSH and agent execution remain separate roadmap work.

The `scoplen-store` crate now provides a backend-neutral object
storage boundary with local filesystem and S3-compatible implementations, including bounded key
validation and streaming/multipart operations; database-backed roles initialize the configured
backend and include it in `/readyz`. Shared/organization membership-aware purge orchestration, higher wire ceilings and
other route body limits, control, gateway, and remaining console administration are still
roadmap work. The audit crate and SQLite/PostgreSQL stores provide bounded canonical-event SHA-256
hashing, same-transaction append helpers, durable checkpoints, and chain verification for separate
organization and deployment audit chains. The worker signs advanced verified heads at most hourly
with an independent Ed25519 seed; deployment signatures use their own domain. Event producers,
checkpoint export, and retention wiring remain open. The storage crate also validates and redacts
a local 32-byte deployment key-file backend behind the `KeyManagementService` trait; cloud KMS,
PKCS#11, column encryption, and external KMS runtime wiring remain open. Database-backed role
preparation loads and validates the local backend before startup. Bootstrap also creates the
independent `audit-signing.key`; `storage.kms.backend = "local"`, `storage.kms.key_file`, and
`storage.kms.audit_key_file` are configurable in TOML or via `SPL_STORAGE_KMS_*` environment overrides.
For a stale object-write batch, the sync adapter returns every conflicting object in request order
with its current change or an explicit absent value. If a stored change cannot be encoded within
the K-4 bounds, it returns `503 sync.storage_unavailable` instead of an incomplete conflict body.
Authenticated change, snapshot, object-version, account-key, and vault-key reads also return
`503 sync.storage_unavailable` when persisted data cannot form a valid complete response; malformed
caller input retains its request error and no partial success body is sent.
Object writes and business-state ACK commits return that same status and code with `changed: true`
and `retryable: false` when COMMIT was attempted without a confirmed result. A confirmed precommit
failure, or failure to close an idempotent ACK no-op, uses `changed: false` and `retryable: true`.
Clients keep their local edits and keys, do not advance a cursor from an uncertain response, and
pull current state for merge/CAS reconciliation before another object write instead of replaying
the batch automatically. SQLite deferred-commit failures and PostgreSQL committed writes and ACKs
with deliberately withheld acknowledgements cover these paths through the HTTP/CBOR adapter.
The SQLite and PostgreSQL sync stores enforce configured current-object, shared-vault-per-account,
and member-per-vault cardinality limits in mutation transactions. Defaults are 100,000 current
objects per vault (including tombstones), 1,000
shared vault memberships per account, and 1,000 accounts per shared vault. The K-4
session advertises these limits. Quota rejection returns `413 sync.quota_exceeded` without changing
state. Member limits cannot exceed 1,000 because epoch publication requires one key wrap per member
and the current wire codec accepts at most 1,000 wraps. The authenticated K-4 router enforces configured
per-device write rates in durable SQLite/PostgreSQL token buckets shared across API instances
and restarts, and advertises those same values in the
session (defaults: 50 requests per second, burst 200). An exhausted bucket returns
`429 sync.rate_limited` and `Retry-After`. The router also enforces configured envelope bytes,
batch object count, and encoded batch bytes, advertises those bounds in the session, and returns
`413 sync.invalid_request` for an oversized write before changing state. These three bounds may be
lowered from their defaults; the current K-4 codec and SQLite store prevent raising them.
Account-key updates, shared-vault epoch publication, and member addition each enforce their fixed
4 MiB K-4 request bound before collecting the body and return `413 sync.invalid_request` when
oversized. Shared-vault creation enforces its fixed 64 KiB wrap plus 256-byte encoded-body bound
the same way. The session handshake enforces its fixed 4 KiB request limit before collecting the
body and returns `413 sync.invalid_request` for an oversized request. Member removal and epoch
retirement reject any non-empty request body with a CBOR `400 sync.invalid_request` problem before
changing state. Acknowledgements collect at most 17 bytes, the maximum canonical `{cursor: uint}`
encoding, and reject larger bodies with a CBOR `400 sync.invalid_request` problem after authorization.
Change-feed and snapshot reads accept at most 37 query bytes for canonical `after` and `limit`
parameters, rejecting longer queries with a CBOR `400 sync.invalid_request` problem after
authorization. A read cursor below the purge horizon or ahead of the vault sequence returns a
CBOR `410 sync.cursor_expired` problem so the client can restart full reconciliation; an ACK cursor
ahead of the sequence remains `400 sync.cursor_ahead`. These limits are not session-advertised write
settings. Other route body limits remain roadmap work.
The SQLite and PostgreSQL stores atomically provision one personal vault per account with an opaque
ARK-wrapped initial key. Both scope personal-key reads to the owner and list the account's personal
vault and current shared memberships. The authenticated K-4 vault-key route delivers that key only
to its owner using the shared `{keys}` response shape on either backend. Existing Device authentication uses these primitives; Personal vault-key rotation remains open.
Both stores also atomically create a shared vault with its admin membership and epoch-one wrap,
list current shared memberships in vault-id order, and return only a member's non-retired wraps.
Both stores publish the next epoch for exactly the current member set, add members with every
served wrap, remove members and their wraps while marking rotation pending, and retire older
epochs only after current objects no longer reference them. Mutations enforce the fixed key
response count and size bounds before commit.
The storage crate also carries a parallel PostgreSQL migration set and a logical schema check
against the SQLite set. The API, edge, and worker roles can select PostgreSQL with
`storage.backend = "postgres"` and `storage.database_url`; the listener's `/readyz` checks the
selected database and object store. Worker queue, sync-retention, account-key, audit, account-scoped
vault-list, and personal-vault key queries use PostgreSQL. PostgreSQL also supports atomic CAS
batches with gap-free vault sequences, current change and full-reconciliation snapshot pages from
one read transaction, bounded retained-version reads, and monotone device acknowledgements. The
runtime passes the configured object limit to that writer. The injected sync HTTP adapter selects
SQLite or PostgreSQL consistently for all K-4 routes; the API listener mounts the Personal
operations described above and the current authorized Organization view described below.

Shared-vault key epochs have a bounded retirement path: the authenticated sync adapter accepts
`POST /sync/v1/vaults/{vault}/epochs/{epoch}/retire`, and the SQLite store records retirement
markers, keeps validated key epochs on object history, removes retired wraps atomically, and
rejects writes that reference a retired epoch. Retirement is idempotent and refuses the newest
served epoch or any epoch still referenced by a current object.
Epoch publication and member addition also check that every affected member's complete key
response remains within the fixed 64 non-retired epoch and 4 MiB encoded-response bounds. A
mutation that would exceed either bound returns `413 sync.quota_exceeded` without changing state;
retiring an older epoch after re-encryption or using smaller wraps can free capacity.
Account-key bundle updates and certificate/revocation replacement also check every resulting
device-specific `GET /sync/v1/keys` response against the fixed 4 MiB CBOR limit inside the same
account transaction. An update that would exceed it returns `413 sync.quota_exceeded` without
changing the bundle or statements. Statements may precede the first bundle; that bundle must pass
the same check before it becomes visible.
PostgreSQL account-key GET reads the bundle, device wrap, certificates, and revocations from one
read-only repeatable-read snapshot, so concurrent rotations cannot splice separate versions into
a response.
The production Personal `PUT /sync/v1/keys` retains the initially authenticated account, device,
exact certificate and DPoP key binding while receiving the bounded body. The SQLite write
transaction or PostgreSQL account lock rechecks that binding and current authorization, verifies
the current account-root signature and complete certified-minus-revoked recipient set (including
inactive admission rows), and commits revision CAS, all wraps, projected responses and a deployment
audit event together. It serializes with account identity/statement changes.
The original token must remain valid after lock acquisition and before COMMIT, for new updates
and exact replays alike; a slow body or lock wait cannot extend its authorization lifetime.
Authenticated exact replay compares the complete stored signed request before checking a new
signature. It makes no second mutation or audit, including after a later signing-root change.
Changed bytes at the current revision return `409 sync.conflict`.
A confirmed rollback returns `503 sync.storage_unavailable` with `changed: false` and
`retryable: true`; an unconfirmed new-update COMMIT returns the same code with `changed: true`
and `retryable: false`. A replay read transaction has no mutation even if its close fails.
Retain the exact pending bytes and local keys, verify GET state first, and recover explicitly with
fresh DPoP; only a successful response to those exact bytes confirms publication. GET's projection
does not establish exact replay. Publication does not replace public signing/KEM roots or implement
ARK rotation or device revocation workflows.

## Choosing native teams or enterprise identity

For a personal workspace or a small team, use native Accounts, Devices, invitations,
membership, access policies and encrypted sharing. These workflows run on your Scoplen
deployment. You can start a team this way and consider enterprise identity later.

To distribute the public audit verification key used for Shared vault receipts, run the
following on the deployment host, using the deployment's exact public HTTPS origin.

```text
splctl audit verification-key --config spl-server.toml --origin https://team.example.com
```

Send the origin and the one-line public key to the recipient over an independently
authenticated channel. The command reads the existing signer and can run while the server is
stopped. Keep the audit signing file on the host.

For an Organization that needs corporate sign-in or directory provisioning, the optional
integration uses your existing EvenRel instance. Its administrator manages upstream
SAML or OIDC connections and SCIM provisioning there. Scoplen remains responsible for
team membership, vault keys and permission to access each SSH resource.

The current CLI supports two preparation steps:

1. Use the exact HTTPS issuer, including its path, up to 2,048 UTF-8 bytes. Both commands
   reject user information, a query, a fragment, backslashes, whitespace and control
   characters. Keep the same spelling and trailing slash throughout registration.
   For a private CA, add
   `--ca-certificate deployment-ca.pem`. Exit 0 confirms that the instance advertises
   the supported human sign-in profile.

   ```text
   splctl auth check-instance --issuer https://auth.example.org
   ```

2. Generate the registration fields offline from your server's public origin. Give the
   JSON to the EvenRel application administrator. It specifies the exact callback, code
   flow, S256 PKCE, `openid` scope and confidential client authentication. The application
   profile calls for private visibility, human login enabled and an empty business
   permission manifest.

   ```text
   splctl auth registration-settings --config spl-server.toml --issuer https://auth.example.org
   ```

To save a proposed instance, sign in to the Console as an Organization Owner or
Administrator, select the team, then open **Settings → Connect EvenRel**. Enter the
Auth instance's issuer URL and choose **Save draft**. Return to the same team to review
the saved address. To replace it, review and cancel the current generation before saving
another address. The Console labels the draft as untested.

Open **Application registration details** below the saved draft and copy the callback and
OIDC settings for your Auth administrator. The Console derives them from the verified team
session's HTTPS origin and the issuer as saved, including its path and trailing slash.
The same settings are available through `splctl auth registration-settings`.

Once the confidential application is registered and the deployment trusts the issuer,
sign in with the Scoplen Account password as the team's Owner. Under **Organization
connection**, choose **Read connection status**. With the saved draft, enter the exact
client ID, secret and Auth Space ID. Start verification, open Auth sign-in in a second
tab, then return and check verification. Review the verified issuer, client and Space
before activating or replacing the connection. The original password sign-in must still
be within five minutes when starting and confirming. The active revision remains in use
until the Owner confirms the verified replacement.

For a different issuer, have the deployment operator admit its HTTPS origin and CA,
then register the callback generated for that exact issuer. A confirmed change of issuer,
client ID or selected Auth Space retires existing external links. Members keep their native
team access and can verify a new link using the flow below.

Review and confirm **Suspend connection** to pause an active revision. If activation or
suspension reports an unconfirmed result, keep the initiating tab open and choose
**Recover original result** while the original session remains eligible. Use **Read
connection status** to see the current revision. A lost start response can leave a
candidate active for up to five minutes. Wait for expiry before starting again if its ID
is unavailable.

With an active connection, an existing member can link their own identity. Open
**Team settings → Your team identity link**, check the current link, and start identity
verification. Open the provider in a new tab and complete its sign-in. Return to the
initiating tab, check verification, and choose **Confirm identity link**. Start and
confirm within five minutes of the original Scoplen password sign-in. If confirmation
is unconfirmed, keep the original tab open and choose **Recover original confirmation**
while that sign-in remains eligible.

Members can remove their association with **Unlink identity → Confirm removal**.
A current Owner can open the active member in **Members**, check the named identity
link, then choose **Withdraw member link → Confirm removal**. Removal leaves native
membership and its access policy in place and invalidates the withdrawn link's device
sign-ins.

After linking, use **Device sign-in → Show enrolled devices** in the same settings.
Select the device that will request SSH certificates and start from a fresh Scoplen
password sign-in. Sign in at the provider in a separate tab, then check the result
in the original tab. Each device requires its own proof. The result displays when
the evidence expires.

A team can require a recent verified sign-in when it issues a certificate for a Host.
Add a Cedar rule scoped to the selected Host. For example, replace the example UUID
with that Host's ID to require authentication within the last five minutes:

```cedar
forbid(principal, action == Action::"connect", resource == Host::"019a0000-0000-7000-8000-000000000001")
when {
    !(context has sso_age_seconds) ||
    (context has sso_age_seconds && context.sso_age_seconds > 300)
};
```

The restriction applies when requesting a certificate or recovering the original
issuance result. Already issued certificates follow their existing expiry and
revocation rules. Online Auth governance and provider-driven offboarding have separate
setup and acceptance.

Deployment operators can prepare `[[enterprise_identity.trusted_issuers]]` entries with
the exact issuer, the approved IPv4 or IPv6 CIDRs, and an optional `ca_certificate` PEM
bundle. Use identical entries on all API replicas. Run `spl-server --validate-config`
to check these settings locally. For a local issuer or governance endpoint under
`localhost`, the Server resolves the name locally. Allow the exact address
`127.0.0.1/32` or `::1/128` as appropriate. The certificate must cover the
configured hostname. The browser test still requires the server-side provider
exchange and callback. Server application logs omit HTTP and TLS wire traces, including
when trace-level logging is enabled.

For an optional governance deployment, admit the authorization server plane in a separate
`[[enterprise_identity.trusted_server_planes]]` entry. Set `issuer` to the exact reviewed
login issuer, `origin` to its canonical HTTPS server-plane origin without a trailing
slash, `addresses` to the allowed CIDRs, and `ca_certificate` to a PEM file if required.
Run `spl-server --validate-config` on the same settings used by all API replicas.

In the team Console, open **SSH certificate governance** in the Auth connection panel.
Read the current status, then review the selected Auth Space and enter its dedicated
application API key to require Auth for certificate issuance. Changes require a current
Owner who signed in to Scoplen with their password within the last five minutes. If the
login connection is replaced or suspended, read the governance status again. The
requirement stays in effect until an Owner verifies a new key or explicitly removes it.

An Owner with a native Account-browser session and `auth-governance:manage`
can read or change `/api/v1/orgs/{org}/auth-governance`. Enable it with a `PUT` containing
the reviewed active login `connection_revision` and a dedicated Auth `api_key`. Use
`If-None-Match: *` for initial enablement and the current strong `If-Match` for
replacement. The server verifies the reviewed installation before saving the encrypted
key. Both new certificate requests and recovery of a previous result require live Auth
permission for every target Host. A login revision change retires the key and keeps the
requirement armed pending review. To disable it, send `DELETE` with the current ETag.
Both writes require the exact browser Origin and a native password sign-in within
five minutes. After an uncertain write, read the current setting before resubmitting.

API clients use `/api/v1/orgs/{org}/auth-connection-draft`. Use a Device or Account-browser session with
`auth-drafts:manage` and a fresh DPoP proof. Current Organization policy must permit the
operation. A browser mutation also needs the deployment's trusted Origin.

| To | Request | Result |
|---|---|---|
| Save the proposed issuer | `POST` with `If-None-Match: *`, a UUIDv7 `Idempotency-Key`, and `{"data":{"issuer":"https://auth.example.org"}}` | `201` with the draft and its strong ETag |
| Resume setup | `GET` | `200` with the current draft and ETag, or `404` when an authorized administrator has no draft to review |
| Cancel the reviewed draft | `DELETE` with that strong ETag in `If-Match` and a fresh UUIDv7 `Idempotency-Key` | `204` with an empty body |

On `412`, read the draft again before choosing whether to replace it. After an uncertain
write, its original writer can confirm the exact request within 24 hours using the same key
and a fresh proof. A later `GET` reports the current generation. Scoplen can save and
cancel drafts while the issuer is offline. Native teams continue to use their existing
sign-in and access policies. Organization binding, a linked browser
login and external governance have separate setup and acceptance.

In the team's **Audit** timeline, filter **Resource** by
`auth_connection_draft:<generation>` to review who saved or cancelled that draft.
The same filter works after a replacement is saved. The audit record contains the
generation and the writer's Account and Device or browser-family ID.

The connection management API uses `GET /api/v1/orgs/{org}/auth-connection` to read
the current revision, or returns `404` when the slot is empty. An Owner uses an
Account-browser session with `auth-connection:manage`, a fresh DPoP proof, and current
Organization policy permission. To suspend an active revision, send an empty `POST` to
`/api/v1/orgs/{org}/auth-connection/suspend` with the trusted Origin, its strong
`If-Match` tag, and a UUIDv7 `Idempotency-Key`. Suspension works during an issuer
outage and retires the installed credential. Native team access continues. After an
uncertain response, submit the exact original request with a fresh proof in the
original browser family within 24 hours to recover the original result. Use GET to
read the current revision.

With a saved issuer draft and a registered confidential client, the same Owner can
stage a connection through `POST /api/v1/orgs/{org}/auth-connection/activations`.
Supply the draft generation, client credentials and selected Space in the JSON body.
Use `If-None-Match: *` for an empty slot or the strong current `If-Match` tag for a
replacement. The original password sign-in must still be within five minutes.
Only one start per browser family can contact the issuer at a time, even when the
requests reach different API instances. A failed discovery allows an explicit retry.
Retain the response cookie in the original browser and open the one-time authorization
URL in a second tab. Read the candidate on the initiating tab. Only an explicit empty
`POST /activations/{attempt}/confirm` under the connection path installs a verified
candidate. Confirm using the same condition, a new UUIDv7 idempotency key, the original
browser family and fresh native password proof. The original writer can recover an
uncertain confirm with the same request and a new DPoP proof while its authority and
password proof remain current. An authenticated `DELETE /activations/{attempt}`
abandons the candidate. Member linking and enforcement of selected external governance
have separate setup and acceptance.

Before enabling managed operations, use the deployed Auth server-plane origin and a dedicated API
key. Use the client ID and Space from the reviewed Organization connection. The key needs by-ID
subject assertions and only `auth.authz:check`, restricted to that exact Space without descendants.
The application must have an active Space-wide installation there.

```sh
splctl auth check-governance --server-origin https://auth-server.example.org \
  --client-id "$AUTH_CLIENT_ID" --space-id "$AUTH_SPACE_ID" < "$AUTH_KEY_FILE"
```

`AUTH_KEY_FILE` is the path to the protected key supplied by the deployment operator. For a private
CA, add `--ca-certificate` with its PEM path. A successful preflight prints the application,
installation and Space IDs.

To check a specific Host before enabling certificate governance, add `--probe-host "$HOST_ID"`.
Supply two lines on standard input, the dedicated API key and the `usr_…` account ID from the
reviewed human sign-in. The Host ID is the lowercase UUIDv7 from the selected Organization. In
Auth, register `scoplen.ssh:issue_certificate` and grant it to the test account's human member in
the selected Space. The probe checks that exact Host and Space online and includes `decision_id`
on success. It leaves team policy and certificate issuance unchanged.

Repeat `--probe-host` to review several Hosts in one call. The command checks up to
100 distinct Hosts in the order supplied and prints their decision IDs only when Auth
allows every Host. A partial, refused or unavailable result returns a failure without a
decision report.

## Repository shape

The Cargo workspace contains the server supervisor and one crate boundary for each server role.
`web/console` is the frontend used by current Server CI, containers and offline
delivery. It provides separate native Account and deployment Operator sessions.
`scoplen/console` owns the independent native frontend. Server owns the public API,
same-origin asset serving and packaging. `deploy/` and `docs/` hold the deployment
inputs and operational guides. [Workspace ownership](https://github.com/plystra/scoplen-docs/blob/main/02-workspace-and-repositories.md)

## Personal container trial

Follow [the Personal container procedure](docs/personal-container.md) for the source-built
single-node Compose entry. It builds and carries the native Console, persists SQLite and keys
in a private Docker volume, and serves direct HTTPS using an external certificate matching the
configured DNS name and public port. The runtime is distroless and non-root; ordinary setup uses
the one-time Operator setup link, fresh Passkey sign-in, and explicit server sign out. Deployment and
release gates remain Incomplete; this entry does not establish signed release artifacts,
physical Passkey interoperability, or every `all`-role workflow.
Account-owned team creation is disabled by default. Set the existing
`SPL_ORGANIZATIONS_ALLOW_CREATION=true` deployment variable and recreate the service to opt in;
existing membership discovery, exact creation confirmation and name settings remain available
when disabled.
Creating a team preserves Personal data and does not grant Operator access. Named-account
invitations, member administration and dissolution use the Device-authenticated API described
below. Organization assets and current policy-filtered views are available through the native
Device API. Shared vaults and remaining administration remain separate roadmap work.
The disposable container check registers two independent password Accounts. Each signs in and
admits a fresh Device, refreshes its native session, creates and conditionally renames its own
team, and verifies encrypted Host synchronization in both directions through public HTTPS.
It then verifies each Account's shared password Credential in both directions between its two
Devices, preserving the Host and rejecting the other Account's snapshot and version reads.
Captured stale ETags are rejected; unchanged-name saves preserve the complete Resource.
Each Account discovers only its own team, and foreign GET/PATCH attempts must return the same
404 problem as absent teams, apart from request ids. Neither refusal may disclose an ETag.
Both owners then reread their exact team Resources, confirm the original creation requests,
and decrypt their unchanged Personal Hosts. The same native consumer retains both Devices'
credentials in memory across the real service restart, refreshes the original credentials,
and repeats the team and Personal isolation checks. Separate content-free team and restart
receipts require these completed checks; the Account receipt and integration descriptor remain
unchanged. It also runs a populated pre-migration SQLite database through the
current image, then starts a matching old server against an explicit offline snapshot recovery.
It also exercises the encrypted offline archive through create, verify and fresh-volume restore,
preserving original keys, objects, Account/Device authority and encrypted state across another
persistent restart. See [backup and restore](docs/operations.md) for the supported SQLite/local
filesystem profile and its matching-build, original-origin and external-TLS requirements.
The separate online check keeps submitting encrypted public Device writes during capture,
restores a consistent pre/post-marker state onto another fresh volume, and checks original
Device authentication, decryption and team isolation across a further actual restart.
The same check runs native `splctl doctor` against the container's configured public HTTPS
origin, verifies fixed successful findings, stopped-service failure and restart recovery,
and checks that the diagnostic inputs and absent local deployment state remain unchanged.
See the procedure for running the bundled or native CLI against a deployment.

For a new single-node PostgreSQL deployment, follow the
[PostgreSQL container procedure](docs/postgres-container.md). Its Compose override uses the
same server image and HTTPS configuration, waits for its digest-pinned database to be healthy,
and retains the database and server keys in separate volumes without publishing a PostgreSQL
host port. This provides an alternative new deployment; it does not migrate an existing SQLite
database or complete high availability, MinIO or backup/restore.

## Native Console assets

Run `pnpm --dir web/console install --frozen-lockfile`,
`pnpm --dir web/console prepare:browser`, and `pnpm --dir web/console build` before starting an
API-role development server. Preparing the shared browser package requires Rust 1.99.0, its
`wasm32-unknown-unknown` target, wasm-bindgen-cli 0.2.129, and a native C toolchain. Linux also
requires Clang and LLVM (`llvm-ar`). Preparation downloads the exact published proto source
revision used by the console API types, builds its Rust WebAssembly package, and verifies the
tool pins, source provenance and asset hashes. The ignored result is cached in
`web/console/.browser`; development, typecheck and build commands verify it without invoking
Cargo. `SCOPLEN_BROWSER_CARGO_CONFIG` may name an existing Cargo configuration to copy into the
temporary source archive; CI and container builds use the published configuration directly.

The console build emits hashed scripts, styles, WebAssembly, local font files, their redistribution
licenses, and a bounded SHA-256 manifest in `web/console/dist`. The asset check rejects embedded
CSS data URLs so that the build can load under the API role's CSP. The API role serves `/`, `/setup`,
`/operator`, `/join-team` and `/bind-team` plus only manifest-listed assets,
with a strict CSP, Trusted Types, no inline scripts, no-store and no-referrer policies. It loads
verified bytes once at startup; rebuild and restart after changing the assets.

`console.assets_dir`, overridden by `SPL_CONSOLE_ASSETS_DIR`, defaults to `web/console/dist`
relative to the process working directory. For an installed deployment, configure the absolute
directory shipped by the package. Packaging must include the built directory. A missing or
invalid build returns a clear 503 from console entry paths; API, health and readiness remain
independent. An edge-only process has no console routes. The console requires its configured
HTTPS origin and a current browser with WebCrypto, Web Locks, Workers and WebAssembly. Operator
access additionally requires passkeys. The Vite development
server is `pnpm --dir web/console dev`; it does not provide an API proxy or bypass these guards.

Console API types are copied unchanged from the exact published proto revision by
`node scripts/sync-console-contract.mjs`; `--check` verifies the pinned artifact. After a pin
upgrade, run the synchronizer and `prepare:browser` before checking the console; do not hand-edit
generated API types or browser provenance. Browser-key
interoperability uses a public fixture generated by
`node web/console/scripts/generate-dpop-fixture.ts` and verified by the existing Rust DPoP
verifier. Unit credential stubs exercise only controller boundaries. Physical passkey creation,
cross-browser authenticator interoperability, TLS deployment and release packaging require
separate verification.

For integration with an independent `scoplen/console` build, build that repository
with Bun and point `SPL_CONSOLE_ASSETS_DIR` at its absolute `dist/` directory before
starting the API role. The production Server loader checks the same manifest limits
and serves the result at the deployment HTTPS origin. The Dockerfile builds
`server/web/console` and installs the output in `/app/console`. Offline Personal
delivery carries that image. CI currently runs the pnpm frontend in this repository.
Default package adoption of the independent frontend is tracked under V11.
[Independent build commands](https://github.com/scoplen/console/blob/main/README.md)

### Hosted Team binding

For an isolated Team runtime, configure `[hosted_team]` with its opaque `allocation_id`
and one `[[hosted_team.services]]` entry per registered hosting origin. Keep each entry's
`generation` and `enabled` state consistent across API replicas. Enable a service with
the unpadded base64url SHA-256 digest of its 32 random credential bytes. The hosting
service sends the original bytes as an unpadded base64url `sph_` bearer credential.
Supply the credential through the hosting service's secret channel.

Keep a disabled registration in the configuration with a higher generation and no
`credential_digest`. Advance the generation when rotating, disabling or re-enabling
a service. Startup rejects an omitted or stale registered entry and an attempt to
reuse the same database for a different deployment origin or allocation. A fresh
deployment without the profile keeps ordinary native Account and Organization flows.

Select a build of the independent `scoplen/console` that implements `/bind-team` via
`SPL_CONSOLE_ASSETS_DIR`. Start the binding in the hosting service and use its native
Console link. Sign in with a native password Account, select the Organization you
own, review the hosting service, tenant and allocation, then confirm. Return to the
hosting service to complete the association. New browser sessions acquire
`hosting:bind` when a registered service is enabled. Confirmation and redemption
check current native Owner authority. The Attempt, approvals and receipt share the
original five-minute expiry.
[Binding wire contract](https://github.com/plystra/scoplen-docs/blob/main/08-control-plane-api.md#223-confirm-a-hosted-team-organization-binding-d-177)

The Account team console includes an Audit view for sessions with `audit:read` and current
`view_audit`. It offers recorded-field search, sequence paging, event details and explicit
contiguous range verification. Unknown historical metadata remains visibly unknown. The view
separates a verified hash chain from included checkpoint coverage and identifies the unsigned
suffix of the selected interval. Console controller tests, type/lint checks and production
asset builds do not establish rendered Console or native desktop acceptance; those checks and
the complete administration gates remain separate roadmap work.

## Development

For independent Personal integration tests, build the registered
`personal_live_bootstrap` example and follow [the disposable HTTPS fixture procedure](docs/live-personal-fixture.md).
It prepares a private localhost TLS configuration, then performs real public Operator
setup/login/logout and retired-route absence against the production server. Its separate
`verify-account` command verifies password registration, independent Device admission and
bidirectional encrypted Host and shared password Credential sync, and foreign-Account Credential
read refusal, without seeding identity tables. SQLite is the default; PostgreSQL takes
a private disposable-database configuration. The caller owns the server process and database.

The maintained WebAuthn verifier builds vendored OpenSSL. Install Perl and a native C toolchain
before running Cargo: MSVC Build Tools and Strawberry Perl on Windows, Xcode Command Line Tools
on macOS, or the usual C compiler, Make and Perl packages on Linux. Put `perl` on `PATH` (the
Strawberry default is `C:\Strawberry\perl\bin`). NASM is optional on Windows; the vendored build
automatically disables assembly when NASM is unavailable.

The SQLx 0.8.6 SQLite driver is vendored with only its native dependency pinned to
`libsqlite3-sys =0.39.1`, which bundles SQLite 3.54.1 and fixes RUSTSEC-2026-0459. Its Rust
sources are unchanged. [The patch record](vendor/PATCHES.md) lists verified upstream sources,
licenses and removal criteria. Cargo and the production container use the same path patch;
do not replace the bundled engine with an older system SQLite.

Windows startup also requires the OS Windows PowerShell 5.1 executable and .NET filesystem
access-control APIs for permission admission. A missing or restricted runtime stops startup
with an actionable error; existing ACLs are never silently repaired.

SQL migrations use LF line endings on every platform. SQLx embeds and hashes the exact SQL
bytes, so keep the repository's migration attributes when creating a checkout. A database made
by an earlier build with different migration bytes can fail with a checksum mismatch; retain
the matching build and back up its data before rebuilding the database. Do not edit historical
SQL or recorded migration checksums to bypass the failure.

Before running the checks, set `SCOPLEN_BUILD_REVISION` to the full current Git revision:
`export SCOPLEN_BUILD_REVISION=$(git rev-parse HEAD)` in a POSIX shell, or
`$env:SCOPLEN_BUILD_REVISION = git rev-parse HEAD` in PowerShell. The offline archive tests
require this build identity, as do release archives; CI supplies it automatically.

```text
cargo fmt --all -- --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets --all-features -- -D warnings
pnpm --dir web/console install --frozen-lockfile
pnpm --dir web/console prepare:browser
pnpm --dir web/console lint
pnpm --dir web/console typecheck
pnpm --dir web/console test
pnpm --dir web/console build
node scripts/sync-console-contract.mjs --check
```

For a local configuration check:

```text
cargo run -p scoplen-server -- --validate-config
```

TOML parse diagnostics identify the configuration file and give fixed guidance to check syntax
and value types, without rendering parser source snippets.

To diagnose a configured deployment through its public HTTPS origin:

```text
cargo run -p scoplen-ctl --bin splctl -- doctor --config spl-server.toml
```

The configuration file must exist; normal `SPL_` overrides still apply. The command validates
configuration and selected roles, then requests `/healthz` and `/readyz` using system certificate
trust. For a private deployment CA, add `--ca-certificate deployment-ca.pem`; this adds trust
without disabling certificate or hostname verification. CA input is limited to 64 KiB and 16
PEM certificates. No redirects, environment proxies or automatic retries are used. Each request
has a ten-second total deadline, a three-second connection timeout and a five-second read timeout;
response bodies are limited to 1,024 bytes. The CLI reports fixed `PASS`, `FAIL` and `NOT CHECKED`
findings without printing configuration values or network response bodies. Exit 0 means all
included checks passed, exit 1 means a check failed, and invalid CLI usage exits 2.

This first diagnostic slice reads configuration and optional CA files without opening storage,
generating keys or starting the deployment. Readiness covers only dependencies checked by the
existing endpoint. The remaining diagnostics are explicitly reported as unchecked, including
external reachability, ACME management, clock offset, storage and KMS probes, backups, schema
and agent compatibility, and console parity. Complete administration and diagnostics remain
roadmap work.

Run `cargo run -p scoplen-server -- --help` for role selection and configuration options. The
Personal defaults bind to `127.0.0.1:8443` and use a local data directory. A reverse proxy may
terminate TLS and select `tls.mode = "plain"`; direct TLS uses `tls.mode = "files"` with a PEM
certificate and key. `tls.mode = "acme"` obtains and renews a Let's Encrypt TLS-ALPN-01
certificate for `server.public_host`, using the contact in `tls.acme_email`. ACME account keys and
certificates are cached below `server.data_dir/acme-cache`; keep the data directory in protected
operator storage. The `tls.acme_production` setting defaults to `true`; set it to `false` only when
testing against the Let's Encrypt staging directory.

TLS-ALPN-01 requires external port 443, even when the local listener uses another port.
Set `server.public_host` to a canonical lowercase DNS name, canonical IPv4 address, or
unbracketed canonical IPv6 address. `server.public_port` (or `SPL_SERVER_PUBLIC_PORT`) is the
externally reachable HTTPS port, defaulting to 443; it is independent of the local
`server.listen_port`. The server validates the resulting canonical HTTPS origin at startup and
uses it for generated setup links. Port 443 is omitted from those links; a different external
port is included. Invalid or ambiguous public hosts fail `--validate-config` and startup.
When first-operator setup is pending, `server.public_host` must be a DNS name with valid HTTPS.
Once a setup entitlement exists, the `api`, `worker`, and `edge` roles compare the configured
origin with its durable origin before creating local key, CA, or object-storage material. They
refuse startup if `server.public_host` or `server.public_port` changes. Restore the original
configuration before restarting. Completed setup does not authorize an origin change; a
separate identity-preserving migration procedure is required and is not yet available. An
IP-literal origin can be used only when it already exactly matches the retained completed origin.
Only the first API initializer discloses a one-hour setup link through local terminal output,
after its digest and audit are durably committed. Protect that output: the link is not logged,
written to `setup-link.txt`, or recoverable from the database. Other replicas, restarts, edge
and worker roles preserve the existing pending expiry without printing or replacing its secret.
To replace a lost or expired pending link explicitly on the server host, run:

```text
cargo run -p scoplen-ctl --bin splctl -- bootstrap --reissue-pending --config spl-server.toml
```

The command uses the local database and configured KMS, invalidates prior setup ceremonies,
and discloses the replacement only after confirmed commit. Completed setup never reopens,
including after operator revocation. A result with an unknown commit outcome discloses no link;
use the deliberate local reissue action only if setup remains pending.

The storage service supports current-family Operator logout through `logout_operator` on both
databases. Its caller verifies the Operator access token, exact Origin and token-bound DPoP,
durably claims the proof and charges source admission before invoking the mutation. The store
serializes with refresh and other protected mutations, checks current credential/family state,
the stored ES256/P-256 public key and time, and atomically revokes that family with one
deployment audit. A fresh eligible retry
can confirm an already revoked family without producing general authorization evidence. It
retains all refresh digests until normal expiry maintenance and preserves every other family.
An unconfirmed revocation commit requires explicit fresh-proof confirmation while the original
access token remains valid. The public HTTP route and console behavior are described below.

The storage service verifies real ES256 passkey registration and discoverable assertions with
the maintained WebAuthn core under the configured exact origin/RP, required residency and UV,
and `none` attestation policy. SQLite and PostgreSQL atomically persist the first operator,
credential, permanent setup completion, ceremony consumption and deployment audit. The API
listener mounts `POST /api/v1/auth/operator/setup/options` and `/api/v1/auth/operator/setup/finish`.
Both require the exact trusted Origin, a fresh browser DPoP proof and the setup secret, with
durable source/private admission and replay claims. Invalid outer requests or wrong proof keys
leave a ceremony usable; a failed embedded WebAuthn check consumes that ceremony with its audit
but preserves the setup entitlement. Successful registration returns only the Operator id,
without a token or cookie. An uncertain finish returns `auth.commit_outcome_unknown`; retain the
passkey and attempt fresh login before explicitly returning to pending setup.
`POST /api/v1/auth/operator/login/options` accepts exactly `{}` and returns discoverable passkey
options without enumerating credentials. `/api/v1/auth/operator/login/finish` consumes the
assertion ceremony and creates an independent Operator session with only the browser four-field
token response and a scoped `HttpOnly; Secure; SameSite=Strict` refresh cookie. Both require the
same exact Origin and fresh DPoP proof as setup. `POST /api/v1/auth/refresh` accepts that Operator
credential only in the cookie with the exact Origin and `{}` body; it rotates the credential
inside the proof/replay/session/audit transaction. Wrong proof keys or reused DPoP proofs cannot
revoke a family. Authenticated matching-token reuse revokes it. Native JSON refresh remains a
device-only surface. An uncertain login or refresh commit returns no token or cookie and must
restart passkey login with a fresh ceremony. The Operator console implements first-passkey setup, fresh discoverable sign-in and explicit
server sign out through these public APIs. It scrubs the setup fragment immediately, keeps its non-extractable P-256 proof key and
access token only in memory, and never exports private key material. Reloading requires passkey
login; it does not try an old refresh cookie with a new proof key. Refresh is serialized using
Web Locks. Unknown setup outcomes retain the passkey and offer sign-in; unknown login/refresh
outcomes restart login. Lock this tab clears its in-memory sign-in; it does not revoke
the server session.

`POST /api/v1/auth/operator/logout` accepts exactly `{}` as complete UTF-8 JSON of at most
256 bytes. It requires exactly one trusted HTTPS Origin, including its port, the retained
unexpired Operator access token and a fresh token-bound ES256 DPoP proof. The route does not
read or change refresh cookies; the console sends `credentials: "omit"`. Source admission
allows 30 attempts per minute; only a transaction-current Operator/family binding selects the
independent ten-per-minute Operator bucket. SQLite and PostgreSQL serialize current-state
validation, family revocation and its deployment audit. Confirmed success returns exactly
`{"revoked":true}`; an eligible fresh-proof retry can confirm the same already-revoked family
without another revocation audit. Other browser sessions and existing Device credentials remain valid.
All responses omit `Set-Cookie` and use no-store/no-cache/no-referrer headers.

An unknown logout commit returns `503 auth.commit_outcome_unknown` with `changed: true` and
`retryable: true`. A lost or invalid response has the same unresolved console state. The console
retains the original proof key and access token for an explicit fresh-proof retry while that
token remains unexpired. It never refreshes or replays logout automatically, and a later login
does not settle the old family's outcome. Only strict server confirmation clears credentials;
Lock this tab can discard them locally while clearly leaving server sign out unconfirmed.
Same-tab operations are serialized and local locking fences late responses.

Enrolled devices can request a 120-second challenge, sign it with their registered P-256 key,
and receive a ten-minute DPoP-bound access token and a single-use refresh credential. The API
listener returns no-store JSON and RFC 9457 problems. Device and refresh admission is durable
across API instances; a verified spent-token reuse revokes its 30-day family. A refresh response
whose commit cannot be confirmed requires a new device challenge instead of retrying the old
credential. `GET /.well-known/jwks.json` publishes only the active and unexpired overlap public
token keys. Source-admission and device-refresh storage failures emit a warning correlated
with the problem's request id, a static operation phase and error category, and elapsed
milliseconds. SQLite busy/locked errors and closed or timed-out connection pools have distinct
categories; raw database errors, credentials and proofs are excluded. The device-refresh phases
distinguish source admission, keyring loading and the refresh transaction. A controlled SQLite writer
timeout returns `auth.storage_unavailable` without consuming the refresh credential; this
coverage does not establish the cause of the unresolved native post-reopen refresh failure.
Unknown commit outcomes retain their separate non-retryable device-challenge recovery.
`GET /api/v1/accounts/me` accepts an enrolled Device or a current Account-browser family with
the exact `account:read` scope. It rechecks the original actor inside the read transaction:
Account, Device, proof key, certificate publication and revocation for a Device; Account,
credential generation and the original unexpired, unrevoked family for a browser. It returns
only the caller's bounded account Resource.
The HTTP ETag equals the stable strong body tag; responses disable caching and preserve
`email: null` for legacy Accounts without email. Stored email is returned exactly when valid;
missing or corrupt state and storage failures disclose no profile. The read permits an omitted
Origin; every supplied Origin must match the deployment exactly. GET bodies are rejected.
Profiles currently have no mutation endpoint, so both timestamps come from persisted identity
time. Profile mutation and email verification remain separate work.
`GET /api/v1/accounts/me/devices` remains Device-only with exact `account:read` and returns the
complete signed certificate and revocation snapshot for that account. Each artifact is at most
64 KiB, their combined decoded size is at most 4 MiB, and the JSON response is at most 6 MiB.
The read transaction rechecks caller admission and verifies every stored signature, account
binding and device-id uniqueness; inactive peer identity rows do not remove signed statements.
Missing key state, corrupt collections and capacity failures return a non-cacheable 503 without
partial data. The read accepts no body, query, `Idempotency-Key` or `If-Match`, and returns no ETag
or pagination fields. Names and platforms remain signed account claims. Remaining device
lifecycle mutations remain separate work. The protected Personal
sync subset above also uses these Device credentials.

Existing password Accounts can use an independent same-origin browser API without enrolling
a browser as a Device. Production console sign-in and team workflow acceptance remain separate
roadmap outcomes. The Account-browser authentication endpoints are:

| POST path | Request | Successful response |
| --- | --- | --- |
| `/api/v1/auth/accounts/browser/password/options` | `{"username":"..."}` | Fixed profile-one options |
| `/api/v1/auth/accounts/browser/password/login` | `{"attempt_id":"...","auth_secret":"..."}` | Four-field browser session and scoped refresh cookie |
| `/api/v1/auth/accounts/browser/refresh` | `{}` and exactly one Account refresh cookie | Rotated browser session and scoped refresh cookie |
| `/api/v1/auth/accounts/browser/logout` | `{}` and the original opaque access token | `{"revoked":true}` |

Every endpoint requires the exact deployment Origin and a fresh DPoP proof. Options/login share
the native password source, username, verified-Account and outstanding-attempt budgets. Each
attempt is bound to its purpose, original browser proof key and Origin. Browser password
consumers derive AuthSecret with the published Rust/WebAssembly adapter in a one-use Worker;
raw passwords are not part of these HTTP requests. Browser login returns no Personal keys,
encrypted bootstrap or Device admission.
Initial browser registration, password recovery and password reset are unsupported.

Browser credentials use independent `ab1_` access and `ar1_` refresh profiles. Access lasts ten
minutes and a family expires thirty days after the original login. Only confirmed login/refresh
commits disclose credentials. Refresh uses only `__Secure-spl-account-refresh`, with `HttpOnly`,
`Secure`, `SameSite=Strict` and `Path=/api/v1/auth/accounts/browser/refresh`; it never selects an
Operator or native Device session. Spent-token reuse revokes only the matching browser family.
Current-session checks and refresh retain each family's stored, canonical browser scope ceiling;
an upgrade does not grant existing families newly added permissions. A fresh password login
receives the current initial ceiling. Unknown, duplicated or unordered stored scopes are denied.
Unconfirmed login/refresh commits return no credentials and require a fresh password sign-in.

Logout ignores cookies and never sets or clears one. It revokes only the original family,
with its audit, and an eligible fresh-proof retry can confirm that terminal result without
another revocation audit. An unknown logout commit has `changed: true, retryable: true` and
retains the original proof key/access token only for explicit confirmation before expiry.
Discarding local credentials does not confirm server sign out.

Account-browser access is restricted to Account profile and the team administration, Host,
HostGroup, AccessProfile, Route, Group, Policy and read-only audit routes described below. Protected business
requests use the opaque token and a token-bound fresh proof with `credentials: "omit"`.
Every supplied Origin must match; mutations require it. Browser sessions cannot access Personal
or Shared sync, Device/key APIs, CA administration or certificate issuance, and cannot execute SSH.

`GET /api/v1/orgs/{org}/audit-events` reads the team's immutable audit timeline. Both enrolled
Devices and Account-browser sessions need exact `audit:read`, current active membership and
the current Cedar `view_audit` permission. Owner and Security auditor have built-in permits;
Administrator, Approver and Member need an explicit policy. Existing refresh families keep
their original scope ceilings; obtain a fresh Device exchange or password login for audit access.
Pages use descending sequence positions, with at most 500 events and a continuation cursor
only when another matching event exists. The finite AND filter supports recorded actor Account,
primary resource, action, outcome and inclusive/exclusive millisecond time bounds. Historical
unknown bodies remain events with unknown metadata. Reads disclose validated identifiers and
stored hashes, without raw event bodies, account names or credentials, and never rewrite history.

`GET /api/v1/orgs/{org}/audit-events/verify?from_sequence=1&to_sequence=10` verifies a contiguous
interval against original event bytes, hash links and every included checkpoint using the
deployment's independent audit key. Each request allows 4,096 selected events and 16 MiB of
original bytes, including the immediate predecessor. Oversized requests return 413 without
partial results. An integrity failure returns the first failed sequence and only the preceding
verified count; storage failures return 503. Successful hash verification and checkpoint coverage
are distinct: a range without an included checkpoint has no signature-coverage claim, even if
it may have been checkpointed later. Adjacent verified ranges join only through equal boundary
hashes. Neither GET accepts a body, `If-Match`, `Idempotency-Key` or cookie authentication; both
require a fresh token-bound DPoP proof and return no-store/no-cache responses without cookies.
Audit export and external archive verification remain separate work.

`POST /api/v1/orgs`, `GET /api/v1/orgs` and `GET /api/v1/orgs/{org}` provide team creation and
the caller Account's current active memberships on SQLite and PostgreSQL. Creation is disabled
by default; enable it with `[organizations] allow_creation = true` in TOML or
`SPL_ORGANIZATIONS_ALLOW_CREATION=true`. This policy affects only new creation. Each creation
atomically persists the team, its sole initial `owner`, an organization audit event and a
24-hour receipt. Supply one UUIDv7 `Idempotency-Key` and retain the original request for retry.
An exact replay returns the current Resource without duplicating the team or audit, including
after creation is disabled. An unknown commit requires confirmation with that same key and
payload during the original receipt lifetime. Worker maintenance removes at most 100 expired
receipts per heartbeat and preserves teams, memberships and audit events.
Discovery uses the current Account membership rather than an asset permission. It returns only
the team name and the caller's own membership, ordered by team id with bounded cursor pages.
Absent, foreign and inactive memberships share the same 404 response. Device authentication and
refresh include every current active team in the JWT `org` snapshot; existing refresh families
keep their original scope ceiling, so a fresh Device exchange is needed for the new
`orgs:create`, `orgs:read` and `orgs:write` scopes. Creating a team preserves the Account and its
Personal vault.

`PATCH /api/v1/orgs/{org}` changes only the team name. Send `{"data":{"name":"Operations"}}`
with `orgs:write` and the exact current Resource ETag in one strong `If-Match` header. Current
Account, the original authenticated actor and tenant Membership are checked inside the transaction; the canonical Cedar
`manage_organization` action permits the current Owner or Administrator. Other built-in roles
cannot rename a team, and creation policy does not disable name settings. A missing precondition
returns 428, a malformed one returns 400, and an authorized stale edit returns 412. Read the
current Resource and review another edit after a conflict. An unchanged name with a matching
ETag returns the current Resource without changing its time or audit. A changed name, durable
update time and attributable organization audit commit together. All team projections retain
the later Organization/Membership update time. An unknown PATCH commit returns 503 with
`changed: true, retryable: false`; read the team before another explicit edit, without automatic
mutation replay. This is independent of original-key creation confirmation. Current stored
team policies also apply to name and member administration.

The team lifecycle API uses `teams:manage` for administration and `teams:join` for the named
recipient's preview/acceptance and self-leave. Both current Account-browser families and enrolled
Devices can use these routes. Obtain a fresh Device session when an existing native refresh
family lacks these scopes. All paths below retain `/api/v1/orgs/{org}`:

| Path | Operations |
| --- | --- |
| `/invitations` | POST invitation creation and GET administrative pagination |
| `/invitations/{invitation}` | GET authorized preview and conditional DELETE revocation |
| `/invitations/{invitation}/accept` | POST named-recipient acceptance |
| `/members` | GET administrative pagination |
| `/members/{membership}` | GET member, conditional PATCH roles/status, conditional DELETE removal or self-leave |
| `/dissolve` | POST Owner-authorized dissolution |

Creation takes `invitation_id`, an existing canonical `recipient_username`, built-in `roles`
and the shared protocol's `password_verifier`. Generate the invitation's separate eight-symbol
password through the shared Rust generator and derive that verifier with the deployment origin, Organization
and invitation ids. The server retains only the verifier. Share the public
`/join-team#organization=...&invitation=...` link and the password separately. The `/join-team`
entry serves configured production console assets for the named Account's sign-in, review and
explicit acceptance with the separate password. Complete shipped-console acceptance remains a
separate roadmap outcome. Another Account cannot preview
or accept the invitation, even with its password. Invitations expire after 24 hours; five
incorrect matching-recipient password attempts lock acceptance. An administrator can revoke
a pending or locked invitation. A lost password cannot be retrieved; revoke and issue a new one.

Creation and acceptance require the original UUIDv7 `Idempotency-Key` and no `If-Match`.
Creation confirmation rechecks current administrative permission and returns the current
Invitation Resource. Acceptance takes exactly `{"password":"..."}` and returns an immutable
receipt. An exact acceptance replay returns that historical receipt after current Device or
Account-browser authentication, including after removal or dissolution; it never restores membership.
Both retain the original 24-hour confirmation deadline. Source and authenticated Account
admission allow 30 and ten attempts per minute respectively, independently per mutation kind,
using the existing bounded durable admission store.

Member PATCH takes complete `roles` and `status` (`active` or `suspended`) and the exact
Member Resource ETag in `If-Match`. DELETE takes that ETag; an active or suspended member
can leave its own membership, and only an active caller may instead use its current
Organization Resource ETag. Self-leave grants no directory or asset-reading permission.
Only an Owner can grant Owner or modify an
existing Owner. Suspending, demoting or removing the final active Owner conflicts. Restore
suspended membership through authorized PATCH; a removed member needs a fresh named
invitation. Equal-value PATCH and repeat authorized removed-state DELETE add no audit event.

Dissolution requires an active Owner, current Cedar permission, the exact Organization ETag,
an original UUIDv7 operation key and `{"organization_id":"..."}` matching the path. One
transaction disables the team, revokes memberships and pending invitations, increments its
tenant revision, and retains final audit and a 24-hour historical receipt. Retrying with the
same Account, key, body and original If-Match confirms that receipt without requiring a now
inactive team. Personal Accounts, Devices, keys, encrypted inventory and other teams remain
usable. Installed remote host trust needs separate removal; dissolution does not edit sshd.

Host Grants let an administrator give one current member permission to connect to one Host
as an exact remote user. In the Account Console, open **Host Grants**, choose **Create Grant**,
select the member and Host with the component selectors, and enter the remote user and exact
UTC start/end times such as `2030-01-01T09:00:00Z`. Choose **No expiry** for an open-ended Grant.
Review the permission before saving. Host visibility remains a separate access rule; a Grant
alone cannot make a hidden Host visible.

Device and Account-browser API clients use GET/POST `grants` and GET/PUT/DELETE `grants/{id}`
under `/api/v1/orgs/{org}`. Reads require `policies:read` and current `view_policy`; changes
require `policies:write` and current `manage_policy`. POST is
`{"id":"<UUIDv7>","data":{"membership":"<Membership UUIDv7>","host":"<Host UUIDv7>","remote_user":"deploy","valid_from":"2030-01-01T09:00:00Z","valid_until":null}}`
with an original UUIDv7 `Idempotency-Key`. PUT sends the complete `data` with the current
strong `If-Match`; DELETE sends no body with that ETag. Request and individual Resource limits
are 4,096 bytes. List pages use ascending UUID cursors and a limit of 1..500, default 50.

Future Grants wait for their start; expired Grants remain readable until withdrawn. Replacing
equal values changes nothing. After an uncertain POST, keep the Console view open and explicitly
confirm the original creation; switching views or signing out discards its in-memory confirmation
data. Confirmation returns the original Resource even if a later replacement or withdrawal
changed current state. It never recreates a Grant. A stale or unconfirmed PUT/DELETE requires
refreshing and reviewing current values before another edit.

Suspension, removal, self-leave and dissolution withdraw affected Grants atomically. Restore or
rejoin requires a fresh Grant; an old id cannot be reused. Unwithdrawn Grants, including scheduled
and expired ones, block deletion of their referenced Host until withdrawn or retargeted.
Grant changes appear in the team's Audit timeline with the actual Device or browser-family actor.
The first profile covers named Memberships and Hosts; group subjects remain separate work.

Single-Host access requests let an eligible member ask for a finite Grant for an exact Host,
remote user, duration (1..86,400 seconds) and reason. The Account Console provides **My requests**
and **Approvals**, with explicit review, Approve/Deny/Cancel and Refresh. Active surfaces refresh
every 60 seconds. The ordinary rule editor can permit request_access over selected Hosts;
visibility and approval authority remain independent. The requester cannot approve their own
request, including as Owner. An approval creates one finite Grant without requiring broad policy
management permission. Denial, cancellation and worker expiry create no Grant or view change.

API clients use POST `access-requests/check` with `{"data":{"host":"<Host UUIDv7>",
"remote_user":"deploy","duration_seconds":120,"reason":"Scheduled maintenance"}}`. Check
returns only `{"allowed":true|false}` and creates nothing. POST `access-requests` adds the
original UUIDv7 `id` and `Idempotency-Key`; GET lists with required `view=mine|approvals`, and GET
`access-requests/{id}` reads current persisted state. POST `{id}/decisions` sends
`{"decision":"approve"|"deny"}`; POST `{id}/cancel` sends no body. Both transitions require
the original strong `If-Match` and UUIDv7 operation key. Required scopes are
`access-requests:write` for check/create/cancel, `access-requests:read` for lists/reads and
`access-requests:decide` for decisions, plus current tenant and policy authority.

Requests expire exactly 24 hours after creation, including fractional seconds. The deadline
blocks late actions even before worker maintenance updates persisted status. Pending requests
block Host deletion; terminal history alone does not. Keep an uncertain operation's original
writer, key, payload and ETag for explicit confirmation. Confirmation returns original bytes
without recreating a withdrawn Grant. Historical approval is not current connection authority;
normal certificate acquisition and current policies/Grants still apply. Console API/SSR checks
and builds do not establish rendered/native interaction or real request-to-SSH acceptance.

The initial Organization user-CA API supports POST/GET `certificate-authorities` and GET
`certificate-authorities/{id}`. Creation requires `ca:write`, current `manage_ca` permission,
one UUIDv7 `Idempotency-Key` and exactly
`{"id":"<UUIDv7>","data":{"kind":"user","backend":"local"}}`. One independent Ed25519
user CA is active per team. Its seed stays encrypted under the deployment KMS key with
immutable Organization/CA binding. Reads require `ca:read` and current membership; public CA
metadata and its SHA-256 fingerprint supply no asset access or connection authority.

POST `certificates` requires `certificates:issue` and the shared D-88 JSON request:
`public_key`, one of `hosts` or `host_groups`, `remote_user` and `ttl_seconds`.
The current enrolled Device, Account, Membership and independent view/connect permission for
every selected Host are checked inside the Organization transaction. HostGroup issuance also
requires that group's visibility and a nonempty current Host selection. This initial unmanaged
path evaluates `route_kind="direct"`; unknown SSO freshness is absent, and hardware-backed
Device claims are not inferred. Policies requiring unestablished facts deny issuance.
If any enabled team policy can match `connect` and observes `context.source_ip`, this initial
path denies issuance and original-receipt confirmation with `policy.denied`. Disable or remove
that rule to use ordinary certificate issuance. Parsed policy inspection includes presence
and whole-context observations; comments, string literals and non-connect policies do not
trigger the restriction. Address-constrained certificates remain separate work.

Explicit `hosts` selectors can use current Grants for connect authority; `host_groups` selectors
use ordinary policies alone. Applicable Grants are alternatives, and an independent ordinary
permit keeps its ordinary lifetime. A multi-Host request takes the earliest effective Host bound.
The initial certificate profile also caps validity at the effective Grant expiry, at 1,800 seconds,
and at a shorter requested lifetime. Withdrawing or replacing a Grant stops future issuance
under the removed permission. Already disclosed certificates retain their signed expiry and
existing SSH sessions continue; member-scoped KRL behavior below remains unchanged.

The initial certificate profile permits PTY plus the Organization extension. It adds no forwarding or
plain-username principal. Returned user certificates contain only the selected scoped Host or
HostGroup principals and the Account/Device-bound key id. Install the displayed public CA and
the exact scoped principal mapping in the remote user's OpenSSH configuration, and validate
with `sshd -t` before reload. A user CA does not replace remote host-key verification.

Issuance requires an original UUIDv7 `Idempotency-Key` and no `If-Match`. The positive uint64
serial, issued Resource, receipt and Organization audit commit together. Only a confirmed
commit discloses the certificate. Original-key confirmation within 24 hours rechecks current
authority and returns the original certificate without extending its lifetime. Unknown commits
require explicit confirmation; they never trigger automatic issuance replay. Suspending or
removing a member, self-leave and dissolution atomically revoke that Account's unexpired serials
with the member state, tenant revision, notifications and audit. Restore/rejoin preserves old
serial revocation; a new authorized connection gets a new serial, including with the same key.
Exact confirmation of a revoked issuance returns `409 certificate.revoked`, without a certificate.
Each CA permits 100,000 unexpired issued certificates, including revoked ones. An exact nonrevoked
receipt returns before this cap; a new issuance at capacity returns `413 certificate.quota_exceeded`
without consuming a serial, certificate, receipt or issuance audit. Both problems have
`changed: false, retryable: false` and require another explicit connection after reviewing access
or waiting for certificates to expire.

Current Devices with `ca:read` and active team membership can download the complete unsigned
OpenSSH KRL from `GET /api/v1/orgs/{org}/certificate-authorities/{id}/krl`. It accepts no body,
query, `If-Match` or `Idempotency-Key`. Success is raw `application/octet-stream` with `no-store`,
`Pragma: no-cache` and a request id; there is no Resource, ETag or partial response. Reads preserve
the persisted snapshot's version/time/bytes. Missing or damaged snapshots fail closed. Removed
or suspended members and dissolved teams return 404; browser and Operator credentials grant
no download authority. Dissolution preserves a final KRL but grants no subsequent member read.
Install the downloaded file as the owned Host's `RevokedKeys`, validate with `sshd -t`, and
start a fresh handshake to verify enforcement. Download alone does not distribute it to Hosts
or terminate existing SSH sessions. Automatic KRL delivery, Host CAs, rotation and remote
signers remain separate work.

For upgrade, stop older writers before starting this version; mixed old/new writers are unsupported.
The paired forward migrations preserve historical Resources and receipts. Before API admission,
one transaction verifies every stored certificate's CA signature, serial and Account/Device/team
binding, reads its actual signed expiry and initializes complete snapshots. Currently inactive
or absent memberships and dissolved teams contribute their known unexpired serials. Corrupt,
incomplete or over-cap state stops activation without partial changes; a valid over-cap store
can retry after natural expiry. Historical remove-and-rejoin epochs cannot be reconstructed.
Keep the matching pre-upgrade database, deployment keys and object backup for offline recovery.

For disposable OpenSSH acceptance, set `SCOPLEN_KRL_ACCEPTANCE_DIRECTORY` to a new directory,
run `cargo test --locked -p scoplen-server --lib user_ca_krl_download_over_verified_tls`, then
run `node scripts/check-user-ca-krl.mjs <directory>/sqlite`. The test exports synthetic keys,
real issued certificates and KRL bytes downloaded through verified HTTPS. After team suspension,
it also uploads, reads, verifies and acknowledges a signed encrypted Personal Host, preserving
the other team's KRL and denying foreign Personal reads. The script creates
an isolated Docker fixture, installs the downloaded file as `RevokedKeys`, validates sshd
configuration, and checks fresh revoked/fresh same-key/other-member/other-CA/Personal handshakes.
It removes only its labeled container/image. PostgreSQL uses the same test with
`--features postgres-integration`, an owned `SCOPLEN_TEST_DATABASE_URL`, and `<directory>/postgres`.

Team inventory uses the server-readable `hosts`, `access-profiles`, `routes`, `host-groups`,
`trust-records`, `snippets` and `gateway-networks` collections under `/api/v1/orgs/{org}`.
Each supports GET list/item, POST create, conditional PUT replacement and conditional DELETE.
Use `inventory:read` or `inventory:write` and current Cedar permission. POST takes
`{"id":"<UUIDv7>","data":{"fields":{...}}}` with one original `Idempotency-Key`;
PUT takes `{"data":{"fields":{...}}}` and the exact original `If-Match`. These named fields
are typed projections of the shared object model, without caller-supplied clocks or origins.
The server assigns TrustRecord attribution. Credentials, authenticated-proxy secrets and
Personal credential fallback cannot be stored in this inventory. References must resolve to
independently readable objects in the same team; an active reference prevents target deletion.
Equal replacements and original-create confirmations add no revision, sequence or audit.
Account browsers can author Host, HostGroup, AccessProfile, Route and Snippet objects. Their K-1
writer is the genuine server-generated browser-family UUID, with no fabricated Device. Inventory
and Group/Policy create receipts bind the `account-browser` writer kind and original family;
refresh within that family can confirm them, while another login family or Device conflicts.
Native writer ids and receipt bytes remain unchanged. Team lifecycle receipts remain Account-bound.

In the Account Console, open a team and choose **Snippets** to list, inspect, create, edit or
delete shared command templates. The editor supports the typed name, template, optional folder,
text tags and variable definitions. Text, Integer and Choice may have defaults; Integer defaults
remain canonical signed 64-bit decimal strings, and Choice defaults must belong to the distinct
choices. Secret variables have no stored default. This page edits the library only: runtime
values and command execution belong to the desktop app. Grant visibility through an ordinary
**Access rules > Create simple rule > View** selection; Snippet visibility grants no connection
permission.

Original create confirmation remains in memory for the same current Account/team/browser family,
including same-family refresh, until its original 24-hour deadline. A new login cannot confirm it.
Discarding an unresolved operation requires confirmation and a current review before another edit.
Lost or unverifiable PUT/DELETE replies and stale versions require **Refresh and review** before
another explicit edit; the Console never substitutes a new ETag or replays those writes.
Unsupported schemas or fields cannot become editable complete replacements. API, static-component
and packaged WASM checks remain distinct from rendered keyboard, focus and narrow-layout acceptance.

`POST /api/v1/orgs/{org}/inventory/imports` creates 1..100 new Direct Hosts and their default
Logins in one transaction. Prepare UTF-8 CSV with the exact header
`name,address,port,username,login_name` through the shared parser; empty port means 22 and
empty Login name is omitted. The reviewed JSON rows include one new Host and AccessProfile
UUIDv7 per row. Submit them with one original UUIDv7 `Idempotency-Key`. Names and endpoints
may repeat; this operation never replaces an existing asset or accepts credentials, commands
or arbitrary fields. Current permissions, all paired references, unused ids, quota, ordered
sequences and per-object audit commit together with one view revision. Success returns only
the original ordered id pairs; ordinary GET supplies current Resources. Preserve the exact
request and key after an unknown commit and explicitly confirm with a fresh proof. Confirmation
requires the same writer, including the original browser family across refresh, and adds no
objects, sequences, revision, audit or notification. Cloud imports remain separate work.

In the Account Console, open a team and choose **Hosts > Import Hosts**, then choose CSV or
OpenSSH configuration. CSV preserves the exact header and field rules above. OpenSSH reads one
explicitly selected UTF-8 file of at most 1 MiB with at most 100 literal Host candidates. It
prepares only Host, HostName, User and Port; User must be supplied in the file. Include/Match
or malformed syntax reject the file. Applicable unsupported options block their candidate;
identity, proxy, command and trust settings are never transferred. Every Ready or Blocked
outcome is shown. No Host is selected by default: review all outcomes and explicitly select
Ready Hosts before **Import N hosts**. The selected subset retains source order and receives
one frozen set of ids and an original operation key. Neither preparation performs a network
lookup, runs OpenSSH or connects to a Host; only typed rows reach the server.

Successful imports refresh the ordinary Hosts list. If the outcome
is unknown, this tab retains the original rows and operation for explicit confirmation within
24 hours. Changing teams, locking, signing out or reloading discards that local intent; review
current inventory before preparing another import. Confirmation does not prove current asset
contents or access.

`groups` and `policies` use the same Resource, pagination and conditional-write conventions.
Groups contain current Membership ids and are managed through `teams:manage` and
`manage_members`. Policy reads use `policies:read`; policy writes use `policies:write` and
`manage_policy`. One policy Resource stores one schema-valid Cedar policy and an `enabled`
boolean. Every explicit reference is checked against the owning team. Enabled stored policies
join the immutable built-ins and tenant guards for current decisions. Removing or suspending
a member clears its group associations; reactivation does not restore those associations.
A stored policy reference prevents deleting its group until that policy is removed or edited.
Time-dependent inventory visibility is outside this initial policy profile.

Sync sessions expose each current team's immutable vault and current `view_revision`.
Pull `/sync/v1/vaults/{vault}/view?revision={revision}&after=0&limit=100`, then continue with
the returned cursor and the same revision. Each returned K-1 object has independent current
`view_inventory` permission; readable references never grant dependency access. Stage the
whole view before replacing local team inventory. A revision change returns
`409 sync.view_changed` and requires a new descriptor and a restarted complete pull.
The configured sync read payload and complete-body budgets also bound these pages. A smaller
nonempty prefix retains its continuation cursor; if the first eligible object cannot fit,
the request returns `503 sync.storage_unavailable` without skipping that object.
Organization ACKs include both `view_revision` and `cursor`; ordinary changes/snapshot reads
return `409 sync.read_only`. Version history also requires current object visibility, including
retained versions of deleted objects. Deleted objects stay absent from live inventory and views.
An unconfirmed Organization ACK returns `503 sync.storage_unavailable` with
`changed: true, retryable: false`; refresh the view before acknowledging again.
Authoring commits publish content-free team view hints, and queued delivery rechecks current
membership. All of these paths preserve the Account's independent encrypted Personal vault.

Unconfirmed creation, acceptance or dissolution commits return
`organization.commit_outcome_unknown` with `changed: true, retryable: true`; explicitly retry
only the captured original operation with a fresh proof during its original receipt lifetime.
Other unconfirmed team mutations have `retryable: false`: refresh and review before another
explicit edit. Missing receipts or matching current state cannot prove an earlier rollback.

Server integration tests seed real signed legacy Account/Device artifacts directly into owned
SQLite and PostgreSQL fixtures, then exercise passkey setup, fresh Operator login, public
device challenge/token exchange, authenticated account-profile and device-statement reads,
Personal session/key reads, encrypted signed host write, download verification/decryption, and
durable ACK. They use the production API router and verify its deployment audit chain.
Independent actual HTTP fixtures additionally register a new password Account, log in, admit a
fresh Device, authenticate that Device and read its same-Account K-4 bundle and Personal session
on both databases. Desktop two-device acceptance, cross-surface inactive Account enforcement
and complete V3/I1 acceptance remain separate roadmap work.

PostgreSQL tests use `SCOPLEN_TEST_DATABASE_URL` for disposable databases. The device-token
keyring suite intentionally leaves a corrupt encrypted seed after checking fail-closed behavior.
Run Personal sync authentication and certified-signature limit tests in a separate database,
as CI does; both Personal suites use the same test deployment key and may share that database.
Operator HTTP quota fixtures set both the exhausted count and a fresh full window, clearing
failure cooldowns so quota-before-parsing assertions remain valid across minute boundaries.

The D-164 deployed-issuer acceptance cases use disposable EvenRel deployments over
certificate-verified HTTPS. Register a confidential human-login client for each issuer's
exact Scoplen callback with the test router origin `https://example.com`.
Pass the path of a private JSON fixture in `SCOPLEN_ACCEPTANCE_ISSUER_FIXTURE`.
Its `primary` and `replacement` objects each carry `issuer`, `ca_certificate` (PEM path),
`allowed_address` (CIDR), `space_id`, `client_id`, `client_secret`, and `sqlite` and `postgres`
objects. Each store's object contains distinct `owner` and `member` password Accounts,
each with `email` and `password`. Supply two independently deployed issuers for cross-issuer
acceptance. To exercise same-issuer replacement, use distinct clients and test Accounts on one issuer.
Use an owned disposable database in `SCOPLEN_TEST_DATABASE_URL`.

Set `outage_marker` to an unused path in the fixture's private directory. Run the replacement
issuer under a fixture supervisor. When the test creates the outage marker, stop that issuer
and make its discovery endpoint unreachable or return 502/503.
When the marker is removed, restart the same issuer with its original address, TLS
configuration and database. The tests wait for both transitions.

```sh
cargo test -p scoplen-server --lib --features postgres-integration deployed_issuer_native_boundary -- --ignored --test-threads=1
```

The cases exercise the public Auth interaction API and Scoplen's mounted callback. The
original browser family verifies a draft test before explicitly activating the connection.
The linked member starts a Device sign-in while the original revision and member link are
active. The Owner verifies and confirms the replacement, then retrieves the original
activation receipt while the replacement remains current. The member keeps native access,
links a new identity and starts a separate Device sign-in. The original issuer's callback
is rejected and its attempt becomes inaccessible. The new attempt stays pending until the
replacement issuer verifies it. The Device ceremony requests OIDC `max_age=43200` and
requires a signed authentication time.
The member explicitly unlinks the new identity. The Owner suspends the connection during the
replacement issuer outage, recovers the same result in the original browser family,
and confirms a separate family can read the current revision without replaying its receipt.
A fresh native Account login, Device access, scoped audit, JWKS and retired endpoint boundaries
are checked during the outage on SQLite and PostgreSQL. Hosted login
navigation and the full managed-access profile have separate acceptance.

Run `postgres_deployed_issuer_recovers_unconfirmed_activation` with the same Cargo options
and the `replacement` issuer to rehearse a lost PostgreSQL commit acknowledgement.
After verifying the login with the deployed issuer, Scoplen commits the confirmation but the
original browser receives `organization.commit_outcome_unknown`. During the issuer outage a
second browser family suspends the connection. Only the original family can recover its
confirmation with the exact request and idempotency key. Recovery returns the activation
receipt, leaves the suspension current, and preserves native access.

To run the governed certificate cases against the primary disposable issuer, install the
registered confidential application in two independent Auth Spaces. Configure a dedicated server-plane
key and a SCIM directory for each Space. For each store, use distinct activation and linked
human Accounts. The linked Account must initially have one active directory-managed human
member authorized for SSH certificate issuance in that Space.

Set `SCOPLEN_ACCEPTANCE_GOVERNANCE_FIXTURE` to a private JSON file. Its `server_plane` is
the trusted local HTTPS server-plane origin, and `ssh_image` is the local image built with
`scripts/Dockerfile.krl-acceptance`. Both `primary` and `secondary` contain `space_id`,
`api_key`, `directory_id`, `directory_token`, and separate `sqlite` and `postgres`
objects. Each object contains `activation_login`, `login` (both with `email` and
`password`), and the linked Account's `scim_user_id`.

In the primary Space, use the public members API to create an unbound human member for
each store. Leave these extra members without grants or group memberships. Put a
`binding_admin` object at the root of the same fixture with these fields:

- `principal_origin` is the canonical `https://localhost[:port]` origin of the issuer's
  principal plane. Its certificate must be valid for localhost with the issuer's test CA.
- `sqlite` and `postgres` each contain `member_id` for the extra member and `user_id`
  for that store's primary linked Auth Account, plus `admin_login` (email and password),
  `admin_member_id` and the Base32 `totp_secret` for a separate disposable administrator
  with binding list, create and revoke authority. Obtain identifiers through the public
  members and member-bindings APIs. Reserve one administrator and factor per store.
  The test signs in through the principal plane, selects that administrator's member
  when rotating the refresh token before each operation, and signs out after revocation.

```sh
cargo test --locked -p scoplen-server --lib --features postgres-integration deployed_issuer_governs_team_certificates -- --ignored --test-threads=1
```

The test adds a one-hour UTC binding after a request-specific step-up, checks refusal of
both the recorded receipt and a fresh issuance, then revokes that binding after a second
step-up. The original member can then recover the receipt and obtain a new certificate.
Each run generates its Scoplen deployment and Account keys. The SSH and SFTP probes use
the private key matching the fresh public key in the certificate request.
SCIM deactivation withdraws the final binding. The independent governed and native teams
continue to recover receipts and issue certificates throughout the binding changes.
When certificate admission returns a retryable, no-change rate limit, the test waits
for the reported `Retry-After` and retries the same operation ID once.
Use fresh disposable fixtures or restore the primary directory users and revoke any
remaining extra binding through the public APIs before repeating a failed run.

To check governance from the shipped Owner Console, use the same disposable Auth
fixtures and point `SCOPLEN_ACCEPTANCE_CONSOLE_ASSETS` at the built Console `dist`
directory. Set `SCOPLEN_ACCEPTANCE_CHROMIUM` to a local Chromium executable and
`SCOPLEN_ACCEPTANCE_PLAYWRIGHT_MODULE` to the absolute path of the test runner's
`playwright-core/index.mjs`. Use Node 24. The browser maps the test origin to its
private loopback listener and uses the certificate pin for that fixture.
The test defaults to the bundled Console's browser check. When testing an
independent Console build, set `SCOPLEN_ACCEPTANCE_OWNER_CONSOLE_SCRIPT` to
the absolute path of its reviewed `scripts/check-governance-console.mjs`.
The script receives disposable credentials on standard input. Use only a
trusted local script matched to the assets under test.

```sh
cargo test --locked -p scoplen-server --lib --features postgres-integration sqlite_deployed_issuer_owner_console -- --ignored --test-threads=1 --nocapture
```

To exercise the human consent boundary, set `SCOPLEN_ACCEPTANCE_AGENT_FIXTURE`
to a private JSON file with an `issuer` object matching the primary issuer
fixture and a `credential` with the disposable Agent's `member_id` and
`access_token`. Create the Agent through Auth's public APIs in that issuer's
selected Space and exchange its key for an access token for the default Auth
application audience. The test confirms the Agent's identity through UserInfo,
checks that human OIDC consent refuses that credential, then completes the same
authorization request through the linked human's normal sign-in.

```sh
cargo test --locked -p scoplen-server --lib --features postgres-integration deployed_issuer_rejects_agent_consent -- --ignored --test-threads=1
```

Run `deployed_issuer_scopes_device_proof_to_team` with the same Cargo options and the
`SCOPLEN_ACCEPTANCE_ISSUER_FIXTURE` file for two independent HTTPS issuer origins.
Both teams require a recent linked sign-in under local Cedar policy. The same Account
and enrolled Device can obtain a certificate in the first team after sign-in there.
The second team refuses issuance while its own sign-in is pending, then issues only
after that team verifies sign-in through its configured issuer. Both cases verify the
first certificates against their respective team CAs and recover the first team's
original receipt after the second team's sign-in.

The SQLite database is `scoplen.sqlite` in `server.data_dir`; migrations run before SQLite-backed
roles start, and a migration failure stops startup. Before a pooled SQLite connection becomes
available to another request, any remaining tracked transaction is rolled back; failed cleanup
discards the connection. A deterministic cancellation test covers SQLx's acknowledged custom-BEGIN
validation window, subsequent source admission and rollback failure. This separate cancellation
defect does not establish the cause of the unresolved native post-reopen refresh failure.
The server and local `splctl` mutations retain a shared lock on the private
`server.data_dir/deployment.lease` file through their process lifetime. An offline operation must
first obtain an exclusive lock, so stop every server and local mutation process before copying
deployment state. Do not delete or replace the lease file to bypass an occupied lock. On shutdown,
the server fences notification connections and allows up to 10 seconds for requests, role tasks and
database pools to drain. If that deadline expires, it cancels remaining tasks and reports a fatal
error while retaining the lease until the host process exits. A caller embedding the server library
must exit its process after this error before attempting an offline operation. A raw SQLx pool
obtained outside the server's admission path does not participate in this lease protocol.
API, edge, and worker roles may instead use
PostgreSQL by setting `storage.backend = "postgres"` and `storage.database_url` (or
`SPL_STORAGE_DATABASE_URL`). Use `sslmode=verify-full` to verify the database server's certificate
and hostname. Set `sslrootcert` to the PEM CA file for a private database CA. The URL hostname
must match the database server certificate. Local plaintext PostgreSQL remains supported.
Object storage is initialized alongside the database for
database-backed roles. The default `storage.object.backend = "filesystem"` stores below
`server.data_dir/objects`; an S3-compatible backend can be selected with the nested S3 settings
in `spl-server.example.toml` or their `SPL_STORAGE_OBJECT_*` environment overrides. `/readyz`
checks both the database and the configured object-storage backend.
Set the three `[sync]` cardinality values in `spl-server.example.toml` or override them with
`SPL_SYNC_MAX_OBJECTS_PER_VAULT`, `SPL_SYNC_MAX_SHARED_VAULTS_PER_ACCOUNT`, and
`SPL_SYNC_MAX_MEMBERS_PER_SHARED_VAULT`. Values must be positive; object and account limits must fit
SQLite's signed count range, and the member limit must be at most 1,000.
Set `sync.write_requests_per_second` and `sync.write_burst` in the same file, or use
`SPL_SYNC_WRITE_REQUESTS_PER_SECOND` and `SPL_SYNC_WRITE_BURST`. Both values must be positive. The
mounted Personal sync router uses the validated write-rate settings across independent API
instances and restarts sharing the database, on plain HTTP, configured-certificate TLS and
ACME TLS listeners. Each authorized object POST charges one attempt in a short transaction
before collecting its body; malformed, oversized or conflicting requests do not refund it.
Reads, ACKs and key operations are independent. Replicas must use the same rate/burst settings.
After changing configuration, a stored bucket refills under its old policy before the new
policy can take effect; pending transitions return retryable `503 sync.storage_unavailable`.
Database time is sampled after the device lock. Integer fractional balances preserve the
complete positive unsigned range; native clocks have millisecond SQLite and microsecond
PostgreSQL precision, so a configured rate is a ceiling rather than guaranteed throughput.
Backward time grants no refill; an exhausted response's `Retry-After` includes a future origin.
At most 16 indexed retirement candidates are examined per admission. Only fully refilled state
with another 60 seconds of inactivity can retire, and deletion retains a monotonic clock
watermark in the same transaction so rollback of database time cannot recreate early refill.
Admission storage/clock/state errors, including a counter COMMIT with an unconfirmed result,
return `503 sync.storage_unavailable`, `changed: false`, `retryable: true`: no object write
has been dispatched. The server does not automatically repeat admission. Upgrade all API
replicas before relying on durable enforcement; older binaries still have process-local buckets.
Set `sync.max_envelope_bytes`, `sync.max_batch_objects`, and `sync.max_batch_bytes` in the same file,
or use `SPL_SYNC_MAX_ENVELOPE_BYTES`, `SPL_SYNC_MAX_BATCH_OBJECTS`, and
`SPL_SYNC_MAX_BATCH_BYTES`. Each must be positive and fit the platform; limits may be raised or
lowered from the defaults of 266,240 bytes, 500 objects, and 4,194,304 encoded bytes respectively.
The checked assignment bound `9 + 29 * max_batch_objects` must also fit. The same deployment
limits govern the HTTP request, durable SQLite/PostgreSQL admission, complete ordered receipts,
and request-bound conflicts. Batch bytes include the complete CBOR request, not just payloads.
The complete conflict cap remains 128 MiB; an unencodable conflict returns
`503 sync.storage_unavailable` with no partial results or object mutations.

Read budgets are separate: `sync.max_read_envelope_bytes` and `sync.max_read_body_bytes`, or
`SPL_SYNC_MAX_READ_ENVELOPE_BYTES` and `SPL_SYNC_MAX_READ_BODY_BYTES`. Their defaults are 266,240
payload bytes and 266,295,039 complete encoded response bytes. Select adequate read budgets when
raising write limits, and retain them when lowering write limits so previously stored objects
and history remain readable. Changes and snapshots return the longest eligible prefix that fits
the budgets, with `more = true` and the last returned sequence as the cursor when shortened. If
the first entry cannot fit, or complete unpaged history cannot fit, the read returns
`503 sync.storage_unavailable`; it does not expire a cursor or advance stored state. Exact size
checks precede response encoding and payload copies. The production reader first loads at most
1,001 metadata rows, including the pagination lookahead, validates the entire requested source
page and selects its prefix using exact CBOR sizes. Only approved payload rows then enter Rust,
through a sequence- and length-guarded query in the same database snapshot. Version history first
checks all retained metadata and its complete encoded size, then loads all approved payloads or
fails before a payload query. Complete history remains at most 21 entries. The internal raw
storage primitives retain their storage-only semantics; HTTP exclusively uses explicit bounded
reads. Key and notification limits remain independent.

The configurable-limit forward migration preserves current objects, retained versions, epochs,
signers, timestamps, foreign keys, uniqueness and indexes while moving the envelope upper bound
into validated storage admission. SQLite rebuilds the two leaf tables inside the migration
transaction; allow temporary disk space for the copy. Before the first pending migration on an
existing SQLite schema, startup creates a consistent standalone snapshot, including committed
WAL pages, in `scoplen.sqlite.migration-snapshots/` beside the database. It verifies SQLite and
foreign-key integrity before publishing a private `pre-migration-<UUIDv7>.sqlite` file and keeps
the three newest completed snapshots. Ordering stays monotonic against retained snapshot ids
after a clock rollback. Fresh empty databases and already-current databases create
no snapshot. Failed snapshot creation, verification, or retention blocks migration. A persistent
`scoplen.sqlite.migration.lock` serializes startup; leave that file in place.
Another startup waits up to five seconds for the lock, then stops without applying migrations
if it is still held. Let the active startup finish before retrying.

Each failed migration rolls back its own transaction and prevents startup; earlier migrations
from the same startup may already have committed. The snapshot retains the schema before any of
those steps. There is no automatic downgrade or replacement of the live database. Recovery uses
an offline copy of the snapshot, the matching old server image, and the unchanged deployment
keys and local objects; stop every writer before recovery and never reuse newer WAL/SHM files
with an older database. Retention only removes recognized completed snapshots beyond the newest
three. Unrecognized files and interrupted `.partial` files remain for operator inspection.
Unix snapshot directories/files are created with mode 0700/0600; Windows inherits the admitted
private data-directory ACL and refuses unsafe existing snapshot ACLs at startup.

## Security

See [SECURITY.md](SECURITY.md). The SQLite database, generated deployment keys, CA keys, and setup
links are private deployment material; keep the data directory out of source control and unprotected
backups. Copying only `scoplen.sqlite` while the server is running is not a consistent backup in WAL
mode. Upgrade snapshots contain database material and need the same protection. They do not
include object files, deployment/CA/audit keys, external key paths, or certificates. Preserve a
consistent complete deployment backup before upgrading. Use [the `splctl backup`
procedure](docs/operations.md) for encrypted SQLite/local-filesystem archives. Default creation
is offline; explicit `backup create --online` supports stable local files with plain/static-files
TLS while database requests continue. ACME and any managed cache path are refused online.
Both profiles use the matching build, complete age archive and explicit fresh-directory restore.
Worker can schedule daily local archives with disabled-by-default `[backup]` settings:
UTC `daily_utc`, a private `directory` and `passphrase_file`. It persists one current-day job,
renews ownership during capture and limits each date to three claims with five-minute failed-
attempt delays. See [daily backup operation and recovery](docs/operations.md#schedule-daily-local-archives)
for enable/restart behavior, fixed status events and unconfirmed publication. PostgreSQL
archives and S3 archive storage remain roadmap work.
