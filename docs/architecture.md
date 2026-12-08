# Server architecture

`spl-server` is a single process with role selection. The role names are `api`, `worker`, `ca`,
`edge`, and `gateway`; `all` expands to those roles in a stable order. The process loads one TOML
configuration, applies non-empty `SPL_` environment overrides, and validates local invariants.
It creates first-run material when a database-backed role is selected, then starts the selected
roles. Standalone `ca` and `gateway` roles do not open a database or create Personal setup material.

The public listener is one TCP port. In `plain` mode it is intended to sit behind a trusted TLS
terminator. In `files` mode it terminates TLS itself and advertises `h2`, `http/1.1`, and
`spl-gw/1` through ALPN. In `acme` mode it obtains and renews a certificate through Let's Encrypt
TLS-ALPN-01, persists the ACME account and certificate cache below the data directory, and uses
the same ALPN set for application connections. The gateway protocol is reserved for the managed
data-path gate and is not accepted by the baseline listener yet.
The file-certificate listener explicitly selects Rustls's AWS-LC provider and supported default
TLS versions, so dependencies enabling a second provider cannot make startup panic or change its
provider through process-global state.

The trusted public HTTPS origin comes from canonical `server.public_host` and external
`server.public_port`, independently of the local `server.listen_port`. The shared K-3 origin
validator rejects ambiguous hosts before startup. Bootstrap uses this origin for setup links;
incoming Host and forwarding headers do not determine it.
For every database-backed role, startup reads the retained Operator setup origin before creating
object storage or local key and CA material. A mismatch with the effective public host and port
stops startup without replacing the entitlement or disclosing the retained origin. The API role
also rechecks the origin inside its setup initialization transaction. Explicit local reissue can
replace only a pending entitlement; completed setup requires an identity-preserving migration
procedure before its origin can change.

The Rust protocol consumers, route validation and generated Console API types use the same
exact Proto revision. This workspace consumes `scoplen-api`, `scoplen-crypto` and
`scoplen-model`, with the reviewed `ssh-key` scalar-decoding fix pinned to the same revision.
[Cargo manifest](../Cargo.toml) · [Console synchronizer](../scripts/sync-console-contract.mjs)

The pinned contracts include Account password, Device admission and Organization inventory,
plus bounded immutable Organization audit queries, range verification and typed named-member
Host Grants. D-150 adds shared single-Host access-request codecs, exact Device/browser scopes,
the request-access rule generator and the Audit `access_request` kind. Production storage,
HTTP routes, worker expiry and Console wiring remain separate consumer implementation work.
The Console accepts the closed Audit `grant` kind. It removes retired
Personal invitation/enrollment and pairing formats. Consuming these
contracts alone grants no authority; the native Account-entry adapters mount all five endpoints.

D-181 mounts the registered hosting service start and redemption routes and the native
Account-browser review and approval routes. An optional profile binds one isolated
allocation and deployment origin to registered service generations. The Account-entry
clock serializes registry changes, attempts, receipts and expiry across API replicas.
Approval locks the current browser family and Owner Membership and commits its
Organization audit. Redemption rechecks the retained family, Account, Membership and
Cedar policy and commits its deployment audit before disclosing a receipt. The receipt
proves the selected native Organization to the separately authorizing hosting service.
[Hosted Team binding status](https://github.com/plystra/scoplen-docs/blob/main/17-implementation-roadmap.md#official-global-hosting)

Organization audit reads reuse the transaction-current Account actor, active tenant/Membership
and Cedar graph used by inventory. The exact `audit:read` operation map does not imply
`view_audit`; only current policy grants it. List reads stream descending sequence positions,
validate mandatory row metadata before shared AND filtering and retain unknown historical
body metadata without changing hashed bytes. Range verification first admits the selected
original-byte total, including its immediate predecessor, then streams at most 4,096 selected
events. It validates sequence gaps, original-byte hashes/links and every included checkpoint
with the verification key explicitly passed from the prepared independent audit signer.
The current Organization read lock and final actor recheck bound both surfaces to the same
authorized transaction. Responses report first failure or the highest included checkpoint and
its uncovered suffix; no cursor, background verification job or result receipt is persisted.

The server stores encrypted object envelopes
without inspecting Credential fields. D-121 interactive SSH authentication and D-148 composed
transport loss belong to `scoplen-ssh`, which this workspace does not consume. The independent
pin upgrade establishes no server SSH reconnect behavior. Server SSH execution and host-agent
integration remain separate roadmap work.

The baseline exposes `/healthz`, `/readyz`, and `/metrics`. Logs are JSON tracing events; secret
material is written only under the configured data directory and is never included in request
responses or logs.

Device-refresh storage warnings carry only the request id, the fixed endpoint, an operation
phase (`source_admission`, `keyring`, or `refresh_transaction`), a static error category and
elapsed milliseconds. Admission receipt is a debug event with the same request id. Storage
classification discards the original database error and distinguishes SQLite busy/locked,
pool timeout and pool closure from other database failures. No SQL text, URL, proof, token or
submitted content is logged. These events locate future failures without changing HTTP
responses or automatically replaying refresh credentials after an uncertain commit.
SQLite uses a five-second busy timeout; WAL permits readers while an unrelated writer holds
its reservation, but another writer can still fail before source admission is committed.
Controlled HTTP contention and admission-cancellation tests cover those boundaries. They do
not identify the cause of the observed native post-reopen refresh failure.
The SQLite pool also rolls back a remaining tracked transaction before returning a connection to
the idle queue, discarding it if cleanup fails or it remains in a transaction. SQLx 0.8.6 acknowledges
a custom `BEGIN IMMEDIATE` before asynchronously validating its handle; cancellation in that
window can leave an open transaction without a constructed `Transaction` guard. A controlled
worker/acknowledgement regression reproduces that separate defect and checks same-connection
reuse, failed-cleanup replacement, queued-rollback ordering and subsequent real source admission.
No business operation is retried or detached, and unknown refresh commit recovery is unchanged.
For a private diagnostic run, `RUST_LOG=info,scoplen_server::device_auth=debug` includes
admission receipt; storage warnings are already visible at the default info level.

The API role loads the native Account and Operator Console from `console.assets_dir`, defaulting to
`web/console/dist` relative to the working directory, with `SPL_CONSOLE_ASSETS_DIR` as an override.
Server CI, the Dockerfile and the offline Personal image build and package this in-tree
frontend. A build from the independent `scoplen/console` repository can be selected through
the same asset directory. The Server owns the public API and validation and serves both
bundles on its deployment origin. [Console delivery contract](https://github.com/plystra/scoplen-docs/blob/main/12-server-architecture.md#7-web-console)
The production build records explicit paths, byte lengths and SHA-256 hashes. Startup reads only
bounded manifest files inside the canonical directory, validates all bytes, and holds them in
memory. Fixed entry paths `/`, `/bind-team`, `/join-team`, `/operator` and `/setup` and listed `/assets/*` files have a strict same-origin
CSP, Trusted Types, no-store, no-referrer and nosniff headers. There is no arbitrary filesystem
fallback. A missing or invalid build disables only the console with an actionable 503; the
API and readiness checks continue independently. Edge-only listeners have no console routes.

The entry flow uses public generated OpenAPI types. At `/` or `/join-team`, the native Account
signs in with its password and team requests use current membership and Cedar authorization.
The Operator flow uses public types for setup, fresh passkey login, browser
refresh before initial sign out and current-family logout. It scrubs the setup fragment before making requests,
keeps its non-extractable proof key and access token in memory, and never resumes an old cookie
after reload with a newly generated key. Web Locks serialize refresh. Unknown business outcomes
require explicit recovery without automatic replay; locking a tab clears local session material.
The UI uses local Inter, Lora and JetBrains Mono fonts without third-party requests.

`scoplen-identity` exposes the maintained Operator passkey verifier. Retired Personal
invitation/enrollment and pairing modules, routes, privileges and worker cleanup are absent.
Historical schema and data remain intact and unused by runtime. Existing Devices continue to
use public authentication and Personal sync. Native Account registration/password/admission HTTP
is mounted; complete independent password-entry acceptance remains incomplete.
Legacy sync tests directly seed real signed artifacts only into owned fixture databases.

First-run material is created exclusively and flushed before success. On Unix, new files have
owner read/write permissions from creation, before any secret is written. Existing files,
including symlink destinations, are never overwritten. An incomplete CA pair requires operator
recovery; bootstrap does not replace its surviving file. Windows permission admission runs
before database/object-storage initialization and at the public bootstrap entry. New data
directories receive a protected DACL at creation; existing directories, custom key parents and
private key files are inspected without repair. Only ordinary server-account/System/Administrators
allow entries and matching trusted ownership are accepted, with inheritable server full control
for directories. Reparse points, NULL DACLs and unsupported ACLs fail closed. A fixed hidden,
noninteractive OS Windows PowerShell 5.1 process uses .NET access-control APIs and a 15-second
deadline; paths are data and child output is discarded. See
[Windows data-directory permissions](windows-data-directory.md). Parent-directory write and
replacement safety remains the operator's responsibility.

The relational storage boundary supports SQLite or PostgreSQL for `api`, `worker`, and `edge`.
SQLite roles open `server.data_dir/scoplen.sqlite`, enable WAL and foreign keys on pooled
connections, and apply embedded forward migrations before generating first-run material.
PostgreSQL roles use `storage.database_url` and apply the parallel migrations before generating
first-run material. The migrations establish the organization table plus the sync storage
foundation: vault counters,
current opaque object envelopes, retained version rows, per-device acknowledgement cursors, the
account key-bundle tables, and per-organization audit events and signed checkpoints. Account key
artifacts remain opaque at this boundary; the store
scopes wrapped-ARK reads to the authenticated device and applies atomic revision replay rules.
Personal account-key publication retains the original certificate and DPoP binding while receiving
the body. Its required authenticator commit hook reauthorizes inside the account transaction,
verifies the current root signature and complete certified-unrevoked recipients, and atomically
applies the revision, all wraps, response bounds and business audit. SQLite uses BEGIN IMMEDIATE;
PostgreSQL shares the exclusive account lock with statement replacement, and locks
the identity rows against account/device changes. Exact replay reauthorizes and compares all
signed bytes, without a new signature check or audit. New-update COMMIT uncertainty has
`changed: true`, `retryable: false`; confirmed rollback and replay-close failures have no business
mutation. There is no public-root replacement, ARK rotation or revocation workflow in this route.
Both new publication and replay retain trusted token expiry and check its validity after lock
acquisition/current identity loading and immediately before COMMIT.
The SQLite sync store allocates a contiguous sequence range inside a write transaction, checks
every compare-and-swap base before changing state, and exposes current change and
full-reconciliation snapshot pages without interpreting envelope bytes. Both relational stores
validate deployment-selected envelope/count/complete CBOR request-byte limits before mutation;
the HTTP adapter uses the same D-91 limits for requests, ordered assignments and complete
request-bound conflicts. The conflict cap stays at 128 MiB; encoding failure returns 503 without
truncation. D-93 read payload/body budgets are configured independently, preserving access to
retained larger data after write limits decrease. Changes and snapshots select the longest
encodable prefix from at most 1,001 metadata rows, including lookahead. Shared structural
validation covers the full requested source page before prefix selection; exact CBOR size checks
precede the sequence- and length-guarded payload query. Metadata and selected payloads share one
SQLite read transaction or PostgreSQL read-only repeatable-read snapshot, and loaded rows must
match admitted metadata. Complete history is admitted from at most 21 metadata rows before any
payload query. An unencodable first entry or complete history returns 503; history is never
truncated. HTTP exclusively calls the bounded store interfaces and validates the encoded response
through the shared codecs. The raw internal store interfaces retain storage-only semantics.
History counts and key and notification resource bounds remain fixed and independent. An additive
forward migration replaces the old envelope ceiling with a nonempty check, preserving all data
and relational constraints; SQLite rebuilds both leaf tables transactionally and PostgreSQL
replaces the checks.
Both relational stores
atomically provision one personal vault and its opaque wrapped key per account, scope key reads to
the owner, and list the account's personal vault and current shared memberships. Both stores
atomically create a shared vault with its admin membership and epoch-one wrap, enforce the
per-account shared-vault quota, and read only a member's non-retired wraps. PostgreSQL also
serializes CAS batches on the vault row, enforces its configured object limit, assigns gap-free
sequences, serves current changes and full-reconciliation snapshots from read-only repeatable-read
transactions, reads up to 21 retained object versions, and stores monotone device ACKs.
Both stores serialize epoch publication, member addition/removal, and epoch retirement with vault
writes. PostgreSQL member addition also takes the account quota lock used by vault creation before
locking the vault, so concurrent joins across vaults cannot exceed the account limit. Historical
wraps cascade when a member is removed, and retired epochs stay unavailable to new writes.
A migration error
prevents startup. `/readyz` queries the database and returns 503 when the query fails. The API
listener mounts existing Device authentication, Operator setup/login/refresh/logout and
the authenticated Personal sync subset. The injected sync router selects one SQLite or PostgreSQL
backend for its account-key, object-sync, and shared-vault operations.
The production Personal authorizer returns the same `404 sync.object_not_found` for absent or
foreign vault ids after current-device authentication and route-scope checks. It applies to
vault keys, changes, snapshots, versions, object writes and ACKs; authentication, scope and
storage failures retain their separate responses.
Object POST admission uses a separate short transaction before body collection. The store owns
the validated rate settings and fixed-point arithmetic; the HTTP layer reexports those settings
and advertises them in the session. SQLite reserves the writer before sampling database time. PostgreSQL
upserts the device bucket to serialize first insertion and existing debt before sampling
`clock_timestamp()`. Admission does not hold account/vault locks or keep the bucket lock through
body validation and business mutation. A failed or unconfirmed admission transaction dispatches
no business write and has `changed: false`, `retryable: true`.
Retirement uses an indexed, fixed set of at most 16 fully refilled idle candidates. PostgreSQL
skips locked rows inside that set without finding replacement candidates. Candidate locks precede
the singleton retirement-clock update, which commits atomically with deletion. Ordinary
admission only reads that clock through a non-locking query. Preserved clock history prevents a
deleted bucket from gaining early refill after database time rolls backward. Fixed-width
big-endian bytes preserve positive `u64` settings and exact `u128` balances/horizons in both
backends; no floating-point or signed count narrowing participates in rate admission.
It delegates authentication, signature verification, membership, and policy decisions to the
service. Notification events are encoded by `scoplen-api` and delivered only to authenticated
device subscriptions through a process-local broadcast hub. SQLite publishes after a committed
write. PostgreSQL queues content-free hints inside the mutation transaction and uses schema-scoped
`LISTEN`/`NOTIFY` for both local and cross-instance delivery. An owned listener and bounded
64-hint dispatcher recheck current recipient authorization with five-second deadlines. Startup
awaits LISTEN; readiness fails while it is unavailable. Observed gaps, queue overflow,
authorization outages, and worker shutdown fence current sockets with 1011; sockets opened
during an outage also fail with 1011. Fresh LISTEN restores admission after bounded reconnect
attempts. Hints remain best effort and clients reconcile or poll after interruption. A parallel
PostgreSQL migration set is checked against the SQLite logical schema in tests.
`scoplen-store` also exposes a backend-neutral object
storage boundary for local filesystem and S3-compatible stores, with validated keys and streaming
or multipart access. Database-backed roles initialize the configured object backend at startup and
`/readyz` checks its reachability alongside the relational database. The durable job queue stores
bounded opaque payloads, claims jobs with owner-checked leases, records retries, and requeues
expired leases; the `worker` role runs this cleanup from a 30-second heartbeat.
The same heartbeat retires at most 100 expired team-creation receipts using their expiry
index. It does not delete organizations, memberships or their audit events. Team creation and
current-membership discovery use the enrolled Device/DPoP boundary with transaction-current
Account admission. A creation transaction inserts the organization, the initial active owner
membership, its organization audit and its Account-scoped 24-hour idempotency receipt together.
SQLite uses its writer transaction; PostgreSQL locks the creating Account before checking the
receipt. An unconfirmed business commit returns an explicit unknown outcome and can only be
confirmed with the original key and payload before receipt expiry. Current membership is
checked again for replay. Discovery projects only the caller's active membership, independently
of asset authorization, while authentication and refresh sign the complete current team set.
The explicit `organizations.allow_creation` policy defaults to false and does not close
discovery, receipt confirmation or name settings.

Name-setting transactions load the current verified Account/Device and active tenant
Membership, then evaluate canonical `manage_organization` before comparing the caller-specific
strong `If-Match`. They use the
canonical built-ins, enabled persisted policies and a trusted current tenant entity graph.
Local group associations are loaded from current active Memberships; suspension/removal clears
those associations in the same transaction. An identical name is a no-op. A change atomically writes name,
Organization update time and attributable organization audit. A forward migration initializes
retained Organization update times from creation times; read/list/create confirmation/PATCH
all project the later Organization/Membership time. Lost PATCH commit acknowledgement requires
an explicit read and reviewed edit, with no idempotency receipt or automatic retry; creation
keeps its independent original-key confirmation. Exact `orgs:write` is required, and refresh
families keep their original scope ceiling. Inventory writes, local groups and persisted
policies use that same current graph, immutable Organization vault ownership, atomic audit
and view revision. The revision-fenced complete authorized view supplies independent object
visibility, with current visibility also protecting retained history after deletion; live reads
and complete views exclude deleted objects. Shared vault authorization
retains its own roadmap outcome.

Named-member Host Grants have five typed management routes for both genuine Device and
Account-browser actors. The store checks transaction-current `view_policy`/`manage_policy`
before protected preconditions, resolves only active same-team Membership/live Host references,
and retains the real writer in original 24-hour creation receipts and Audit events. Equal-field
replacement is a no-op. Committed changes atomically publish the authorization/view revision
and Audit event before content-free notification. Withdrawal keeps the globally used id and
original receipt; current loaders exclude it. Membership suspension/removal/self-leave and
dissolution withdraw Grants in their existing transaction, without extra Grant Audit fan-out.
Restore and original-create confirmation cannot revive them. Unwithdrawn Host references block
Host deletion even before or after the validity interval.

Only explicit Host certificate selectors load Grants. The shared connect helper preserves the
complete current Cedar graph and independent inventory visibility. Applicable Grants supply
alternative connection permissions; an ordinary independent permit remains uncapped by Grants.
The earliest finite per-Host cap bounds the signer's original requested expiry and existing
1,800-second ceiling. HostGroup issuance never loads or passes Grants. Original certificate
request and receipt bytes remain unchanged; confirmation rechecks current authority and returns
the exact original certificate. Withdrawing a Grant stops future issuance under it, while
disclosed certificates expire normally and existing sessions continue.

Single-Host access requests use six typed Device/Account-browser routes and the published
recursive codecs. Check evaluates only the exact Host, duration and reason against current
request_access and independent visibility. Creation repeats that evaluation inside the tenant
transaction. Own history retains opaque submitted ids; other reads and the unexpired pending
approval inbox require current complete approve_access routing, target visibility and a
non-self requester. No directory or view_policy permission is required. Cancellation withdraws
only the caller's own pending intent without requiring fresh Host visibility or eligibility.

Mirrored forward migrations retain immutable requester Account/original Membership/Host/input,
exact millisecond-preserving 24-hour deadlines, terminal status, decision and original Grant
interval history. Same-team references, globally used ids, bounded response bytes and indexes
protect tenant integrity, mine/approval lists and expiry work. Pending requests block Host
deletion; terminal history alone does not. Existing Account deletion and tenant retention apply.

Decisions recheck the original requester's active Membership, current Account, live visible
Host and exact original request eligibility. Approval needs no manage_policy permission: one
transaction creates one new finite D-147 Grant for the original member/Host/username, floors
approval time to a whole Unix second, checks the exact requested interval, persists the
request/decision and 24-hour original receipt, advances the Organization revision and appends
the attributable request and Grant events. Only that confirmed approval sends the existing
content-free Organization notification. Deny/cancel append one event and receipt without a
Grant or revision. Reads preserve persisted status and never expire requests opportunistically.
The 30-second worker independently examines at most 100 indexed overdue pending candidates,
locks each owning Organization, rechecks its deadline/status and commits one system expiry
event. Shutdown can cancel a blocked pass; only confirmed counts are logged.

Current caller authority precedes protected ETags and original receipts. Receipt binding
includes trusted origin, Account, actual Device/browser family, method/path, original If-Match
and canonical payload. Explicit original confirmation returns exact successful bytes without
recreating requests, decisions or withdrawn Grants. Failed preparation rolls back; an
unconfirmed attempted COMMIT requires explicit original-operation confirmation and is never
automatically replayed.

The Account Console has My requests and current Approvals surfaces, explicit review and
Approve/Deny/Cancel, deadline-aware actions, original-operation confirmation, and a 60-second
refresh while either surface is active, including empty inboxes. Session/team changes fence
late results. The ordinary rule editor supports request_access over selected Hosts. Console
evidence comprises 99 Node/SSR tests, lint/typechecking, the official published archive browser
artifact/provenance and a 24-asset production build. Component/HTTP evidence does not establish
rendered keyboard/focus or narrow-window behavior, native desktop interaction, or the genuine
cross-repository request-to-certificate-to-SSH/SFTP acceptance.

The initial Organization user CA is a separate local Ed25519 signer in `scoplen-ca`.
`scoplen-store` owns encrypted custody, current authority and transaction completion. One
Organization-owned CA row stores the public Resource and a versioned XChaCha20-Poly1305 seed
envelope bound to the Organization and CA ids under the deployment key. Corruption or a
wrong deployment key fails issuance without generating replacement trust. Public CA reads
require current membership but do not imply inventory or connection permission.

CA creation and D-88 issuance use the Organization authority lock and current Device/Account
verification. Issuance reuses the canonical Cedar graph for each live visible Host, actual
Device and peer address, exact remote user, trusted current time and the direct route kind;
unobserved SSO freshness is omitted. HostGroup selectors require a visible nonempty group
and independent authorization of every currently selected Host. The initial certificate
profile caps TTL at 1,800 seconds and adds only PTY and the Organization extension.
The current enabled, non-deleted policies are inspected through the shared parsed-policy
helper. Any connect policy observing source IP, including whole-context observations, denies
new issuance and exact confirmation before serial, certificate, receipt or issuance-audit
mutation. Disabling/removing that policy restores ordinary authorization; this path does not
translate Cedar conditions into certificate address constraints.
The seed remains private to the signer; HTTP exposes only validated public metadata or the
D-90 Resource after its serial, certificate, original-key receipt and audit commit together.
Exact confirmation rechecks current authority and returns the original certificate, including
its original expiry. No new issuance is inferred from an uncertain commit. CA rotation,
remote signers, host certificates and KRL distribution remain separate roadmap work.

Worker retention scheduling visits every vault through strictly increasing id pages of at most 1,000
entries on SQLite and PostgreSQL. Each sweep captures its greatest id before paging, defers
later appended ids, and restarts from the beginning on the next heartbeat to discover ids
inserted behind its cursor.
Shutdown can interrupt an active retention sweep; unfinished durable jobs keep their existing
deduplication, lease and retry behavior. Retention jobs use the same SQLite/PostgreSQL transaction
for Personal ownership, complete bounded signed certificates/revocations, current admission
identities, ACKs, tombstone/history deletion and the purge horizon. The signed set is validated
once and at most 1,000 unrevoked identities are streamed and checked in device-id order; each
identity's current certificate/root/account binding and P-256
proof-key thumbprint use the same verifier as device authentication. Missing ACKs count as zero.
Inactive or missing unrevoked identities cannot shrink the signed set: they disable early
purging, as do empty sets, unsupported vault kinds and absent enrollment state. Those vaults
retain the 180-day policy. Invalid signed state, mismatched current identities and ACKs ahead of
the vault fail atomically and retain the job for retry. SQLite begins
with its writer lock. PostgreSQL discovers the candidate owner, takes the shared seed-0 account-key
lock, locks current identity and ownership rows, then locks the vault and rechecks ownership before
reading ACKs. This serializes with exclusive account-key publication and follows the
account-before-vault order used by authenticated ACKs and object writes. The raw caller-supplied
floor primitive and the worker entry share their backend's transaction-local purge SQL.
Shared/organization membership-aware purging remains open. API/edge PostgreSQL
startup and listener readiness are available; remaining shared-sync router mounting,
application-level column encryption, control-plane audit event producers, and other worker jobs
remain roadmap work.
The storage boundary defines a redacted local deployment-key-file backend behind a KMS trait;
cloud adapters, column encryption, and external KMS readiness remain open. Database-backed role
preparation loads and validates the local backend before startup. Bootstrap creates an independent
Ed25519 `audit-signing.key`; the worker writes hourly idempotent checkpoints for advanced audit
heads. `storage.kms.backend`,
`storage.kms.key_file`, and `storage.kms.audit_key_file` are also available through the documented
TOML and environment configuration. Audit retention/export integration remains open.

Account-id retention is independent of Account rows and normal device authorization. A forward
migration creates a digest-only table and an uninitialized deployment guard. Before registration
can use the storage helper, explicit initialization reserves every current Account id in pages
of at most 256 rows, under a database writer/guard lock, and admits one durable ceiling with its
audit. PostgreSQL also locks the legacy Account table during that initial reservation. A failure
rolls back the entire reservation; unsupported legacy ids require recovery rather than omission.
Repeated initialization requires the same ceiling and preserves an explicit maintenance state.
Guard writes serialize final-slot admission and reject stale PostgreSQL repeatable-read snapshots
before a retained-count decision. SQLite checks byte storage explicitly and scans the first
legacy-id page without a type-dependent lower sentinel.
The helper must be called before Account/vault locks in the same transaction as verified
registration, its receipt and audit. It uses the published shared digest, adds no permanent
Device, vault or operation-id collection, and never commits independently. Ordinary Account
deletion cannot cascade into the retained set. Maintenance quiesces new registration writers;
audited ceiling increases preserve every digest. These storage methods grant no operator
authorization and expose no new HTTP route. API preparation and the registration adapter compose
them under the configured ceiling with aggregate capacity warnings. [Offline deployment
archives](operations.md) preserve this retained state with the SQLite database and local keys;
scheduled, PostgreSQL and remote backup profiles remain separate roadmap work.

Initial password Account persistence is a transaction-local storage prerequisite. The caller
passes a validated public registration payload and trusted origin/time to the backend helper.
It reserves the D-129 digest before Account/vault locks, then inserts the new Account, active
Device, Personal epoch-one projection, original signed certificate, exact signed K-4 PUT and
generation-one credential. Every required insert must affect one row. Only the authentication
verifier, public metadata and encrypted artifacts are stored; no raw AuthSecret, login capability,
receipt or session is created. Existing legacy Accounts are never converted or upserted.

`identity_accounts.password_owned` is fixed at creation: migration defaults existing Accounts
to false and the new helper explicitly inserts true. Guards reject later conversion or rollback;
SQLite replacement also cannot replace an existing password Account or convert a legacy Account.
The credential row is immutable apart from same-value locking updates, cannot attach to a legacy
Account and cannot be removed while its parent exists. Parent Account deletion cascades this
ordinary-lifetime state, independently of the permanent used-id digest. A missing password row
under a true ownership marker is an integrity/storage failure, never a legacy fallback.

The current reader obtains the shared PostgreSQL seed-0 account-key lock, versions the password
row before reading mutable artifacts, and uses bounded SQL projection and complete signed
statement readers. Stale repeatable-read/serializable snapshots fail at the row version fence.
It requires exact accepted PUT/projection agreement, all signatures and recipients, the original
public roots and Personal ownership anchors, generation/profile one, Personal epoch one and no
pending rotation. Other states have no complete supported historical-key representation and
fail closed. The shared snapshot encoder applies the full aggregate and encoded bounds. It
validates public bindings and artifact formats; it cannot decrypt opaque wraps to prove equal
plaintext ARKs. Clients still perform the published password opening and freshness checks.

Production K-4 publication classifies authorized exact replay before unsupported-transition
checks. A new revision on a password Account validates its full current bootstrap and keeps
encrypted Account roots, recovery material and the complete Device-wrap set byte-for-byte
unchanged. Its accepted PUT and audit remain atomic. Unsupported changes map to the existing
`409 sync.conflict` with `changed:false` and `retryable:false`; ordinary revision conflict remains
retryable. Lower-level new revisions cannot clear password acceptance evidence, independent
statement replacement is rejected, and the Personal provisioning helper cannot repair missing
password ownership with an arbitrary replacement wrap. Legacy Accounts retain ordinary behavior.

These helpers never COMMIT or authorize registration/login. Their caller must verify the live
challenge and Account/Device possession proofs, enforce durable admission and deployment-wide
Device/key freshness, preflight the complete protocol response, add its immutable receipt,
consume the relevant protocol state and append mandatory audit in the same transaction.
Every error requires whole-transaction rollback. Never disclose staged snapshot bytes before
confirmed commit; later absence supplies no negative receipt after an uncertain outcome.
Full V3 acceptance remains incomplete.

Account-entry admission uses independent fixed-window state for the five native endpoints.
A singleton writer lock serializes new bucket/challenge capacity and advances a durable
database-time high-water mark before any business or deployment-audit lock. Username keys
use the published Kprobe derivation; only verified credentials, receipts or capabilities may
select an established Account bucket. Device ids need only pass structural decoding, so
unknown identities receive the same quotas. A worker may retire at most 100 indexed due rows
per table per second, preserving live fixed-window counts and cooldown debt at capacity.
Request challenges persist only domain-separated attempt/nonce/origin digests and fixed
bindings. Their transaction-local claim consumes a live attempt before authenticating bindings;
wrong canonical bindings or nonce must commit a denial audit. Successful finish requires
the coordinator's complete proof/signature validation and same-transaction business state.
Exact historical confirmation consumes only its new challenge and adds no duplicate success
audit. Expiry after waiting or before commit requires rollback of staged business state and
a separately confirmed denial audit. Storage helpers alone expose no Account-entry route.

The native Account request-challenge HTTP route uses its own shared durable admission state.
It charges the actual peer before body collection, then rejects duplicate scalar metadata,
forbidden credentials/query, unsupported media/encoding and a mismatched supplied Origin.
The published strict JSON reader runs before any challenge lookup. Device admission never
queries Account existence. Storage preflights the bounded response and persists only independent
attempt/nonce digests with trusted origin, kind, intent, operation and Device bindings. No
response secret is disclosed before confirmed commit. Source and private rate rejections have
mandatory deployment audit; audit failure overrides a reportable denial. Responses carry the
fixed no-store/no-cache profile, without cookies or CORS. Unsupported methods return the same
bounded problem format. The worker calls indexed admission/challenge retirement with shutdown
cancellation; storage serializes cleanup frequency and time across replicas. Challenge issuance
alone creates no Account, Device, password credential, session or sync authority. Separate native
registration/password/admission adapters own the remaining public entry operations.

The registration coordinator accepts only the native encoded body after the HTTP adapter's
source/transport/concurrency admission. It uses the published structural decoder before
claiming a challenge, commits decoded Device admission separately, then acquires the shared
Account-entry singleton before D-129, Account and audit locks. Both proofs are verified within
the business transaction. A savepoint rolls back aggregate/retention changes on a checked
namespace or quota denial while retaining the proof claim for mandatory denial audit.
Success commits aggregate, immutable receipt, challenge consumption and audit together; its
complete response is encoded before the final expiry/audit check and immediate COMMIT.
The caller supplies a monotonic precommit deadline. Deadline expiry explicitly rolls back
staged work and permits up to five seconds for mandatory fixed failure audit; unavailable
audit overrides denial as storage failure. The deadline is checked again immediately before
COMMIT, and never wraps or cancels an already attempted business COMMIT.
An error from that new-business COMMIT remains `auth.commit_outcome_unknown`; no readback
changes the outcome. A failed confirmation COMMIT is storage-unavailable with no business change.

`account_operation_receipts` retains at most 65,536 fixed records per Account, each 275
application bytes and below the 512-byte bound. Global operation and Device uniqueness, fixed
lengths, immutable contents and Account deletion lifetime are guarded in both backends.
Confirmation constant-time compares the exact request digest and verifies the unchanged
original Account signature and fresh Device possession against the receipt's original public
keys. It requires explicit `confirm`, never current Device authorization or enabled registration,
never emits a second success event and cannot fall through to creation after receipt deletion.

Registration and Device admission check Device ids and both canonical 65-byte P-256 points
across current certificates, revocations, admission rows and retained receipts, across all Accounts. Receipt
lookups are indexed. Legacy certificate/admission state has no canonical-point index: one SQL
stream at a time projects only 1..65,536-byte blobs, rejects bad types/sizes before transfer and
holds no accumulated result set. Work is linear in total retained statements; application memory
is independent of row count, apart from fixed driver prefetch. Native proof concurrency and
deadlines are operational bounds, not evidence of a large-deployment performance gate. Legacy
statement writers take the same singleton before Account locks, and transaction-local bootstrap
creation requires its caller to hold it and enforce freshness. No permanent Device/key cache is
introduced; only D-129's Account-id digest survives Account deletion.

The native Device-admission HTTP adapter uses the same Account-entry state and nonwaiting
16-job semaphore as registration/password login. Actual-peer source admission precedes strict
native metadata checks and bounded zeroizing body collection. The encoded limit is 6,291,456
bytes, including chunked input, and body/precommit preparation shares a 15-second deadline.
The store owns the non-cancellable COMMIT. New admission returns 201; explicit exact historical
confirmation returns 200. Store failures map directly to the published status/code/change/retry
contract, without a second failure audit. Actual HTTP lifecycle tests use the production API
router for registration, password login, admission, ordinary Device authentication and same-Account
K-4/session reads on both databases. Inactive Account state and complete V3/I1 remain open.

The Device-admission coordinator strictly decodes the complete body before claiming its fresh
challenge. Decoded Device admission commits separately. The owning business transaction claims
the challenge under Account-entry serialization, then claims the password-login capability in a
savepoint and acquires exclusive Account serialization before identity/credential locks and the
complete bootstrap read. The original capability Account/generation/snapshot and raw-token
digest must match the stable payload. A changed current snapshot or unsupported current
credential/root/Personal state spends the capability with conflict audit, without claiming
old-root proof verification or selecting an established Account rate bucket.

On a matching current snapshot, Account authorization, new certificate, signed next K-4 PUT and
fresh Device signing proof precede established Account admission. Complete semantic validation
requires exactly the next revision, unchanged old artifacts/wraps, and one new recipient.
Deployment-wide retained Device/key freshness then precedes three insertions and a revision-CAS
update of only signature/accepted PUT/revision/time. Existing roots, ciphertexts, wraps, password
metadata, revocations and Personal epochs remain untouched. Full next bootstrap, worst-case
login JSON envelope, each GET response and confirmation JSON are checked before audit/expiry.
The exact staged bootstrap is read back before appending the fixed receipt.

Invalid proof rolls back the capability savepoint and consumes the challenged denial with
mandatory audit. Rate rejection rolls back both claims while preserving earlier source/Device
debt. Checked quota exhaustion rolls back business and capability consumption, restores the
authenticated Account charge, and commits challenge consumption plus denial audit; a fresh
challenge is required for an explicit retry. A later audit/storage failure overrides the denial
and rolls the provisional transaction back. Final audit is followed by one authoritative final
clock check for both challenge and capability, then an immediate COMMIT with no intervening
awaited work. Observed expiry rolls back all business state and preserves the trusted time
high-water mark in a separate denial transaction; a still-live matched challenge is consumed
there, while an expired challenge remains for indexed retirement. Preparation cancellation
explicitly rolls back; the separate five-second denial budget covers preparation only. No
attempted COMMIT is cancelled, read back or supplemented with another audit after acknowledgement failure.
New-business uncertainty is `auth.commit_outcome_unknown`; confirmation, private admission or
denial uncertainty is storage-unavailable without an Account/Device business-change claim.

Explicit admission confirmation reads only its exact immutable receipt, verifies the original
Account signature and fresh Device possession under the retained root/points, and consumes its
fresh challenge without a second success audit. It neither reads current bootstrap/capability
state nor reactivates a Device. Missing/deleted receipts never create state or establish a
negative result for the original unknown operation. Registration and admission use the same
crate-private receipt reader/appender and bounded-memory retained-material freshness helpers.
No migration is needed: the existing immutable receipt schema already supports both kinds.

Password options/login own their durable transactions after source admission by HTTP. They read
retained Kprobe without initialization, strictly decode public DTOs, and charge the attempt's
retained username rather than any supplied Account id. The admission singleton reserves an
attempt while proof and private admission run; rate rejection commits fixed audit and admitted
debt while keeping the attempt. A credential denial consumes its matching attempt and audit
atomically. Valid credentials select an established Account bucket before the existing complete
bootstrap reader locks and revalidates current state. Under those locks, login rereads ownership,
generation, profile, salt and verifier and verifies the retained transient secret again.
A capability stores only its digest,
Account, credential generation, bootstrap digest and five-minute lifetime. Physical removal is
single-use consumption; transaction-local claim/finish helpers grant no authority on their own.
Attempt origin digests keep each row within 168 application bytes even for the longest accepted
origin; canonical usernames remain bound without an existence marker. Capability rows use at
most 104 application bytes. Global capacity counts run under the singleton lock, and the
per-Account index bounds the four capability allowance. Cascading Account deletion frees
transient capacity without changing deployment-lifetime Account-id retention. Attempts and
capabilities share the same maintenance gate and indexed 100-row limits as admission debt and
request challenges.

Preparation uses the supplied monotonic deadline. Cancellation retains the transaction handle
and waits for explicit rollback before a fixed storage-failure audit with a separate five-second
preparation budget. Both business and failure-audit COMMIT run outside timeout cancellation.
Late attempt expiry rolls back staged capability, success audit and streak clearing before
consuming the matching attempt with mandatory denial audit, preserving the observed high-water
mark and admitted debt. A retained expired binding still admits its username for common denial.
An unconfirmed capability-only commit returns no token or bootstrap and supplies no terminal
receipt. Native password HTTP enforces strict metadata and actual-peer source admission before
body collection. Login shares the registration semaphore and holds its nonwaiting permit through
bootstrap/COMMIT; options has no proof/bootstrap job. Both collect fixed-capacity zeroizing input
and pass a 15-second precommit deadline to storage without cancelling an attempted COMMIT.
Only confirmed transactions disclose bounded JSON. Missing/corrupt probe state fails closed
without initialization; current-state conflicts preserve their specific nonretryable response.
The current Account model represents extant password-owned Accounts; full inactive-state
enforcement across password, Device authentication, synchronization and admission remains open.

Native registration HTTP collects at most the published encoded-body limit into one fixed-capacity
zeroizing buffer; actual chunk lengths remain authoritative and trailers are rejected. Source
admission precedes metadata and body handling. A nonwaiting semaphore admits at most 16 proof
jobs; an excess request receives the common audited rate response without consuming its challenge.
Body/precommit preparation has a 15-second monotonic budget. The coordinator retains responsibility
for explicit rollback and immediate COMMIT, which the HTTP adapter never timeout-cancels.
Confirmed creation and checked quota denial permit a bounded aggregate retention-pressure read. An unknown business
commit returns its fixed conservative problem without supplemental reads or success disclosure.
Audit/storage failure overrides a reportable pre-body denial.

The `[accounts]` policy is independent of Operator, Device and tenant authority. API preparation
initializes the retained Kprobe and audited used-id ceiling before serving. Worker/edge-only
preparation leaves Account-entry initialization untouched. Restart must match the durable ceiling;
an incorrect KMS key or corrupt probe prevents API preparation without silent replacement.
Closing registration affects only new submits, while exact confirmation and existing authentication
retain their independent authority. Ninety-percent and exhausted capacity emit only aggregate
warnings; exhaustion does not disable existing access or exact confirmation.

## Hosted Personal registration

On a deployment reserved for grant-required Personal registrations, enable
`accounts.registration_enabled` and configure `[[hosted_personal.services]]` in
the server TOML. Use the exact canonical HTTPS hosting origin, a positive
`generation`, and `enabled = true`. Set `credential_digest` to the unpadded
base64url SHA-256 digest of the raw 32 bytes in the service's dedicated `spr_`
credential. Keep that credential in the registered service's secret store.
Use the same registry and native public HTTPS origin on every API replica.

Keep each registered origin in the configuration. To rotate its credential,
increment the generation and supply the new digest. To disable it, increment
the generation, set `enabled = false`, and omit the digest. Startup rejects
stale generations, incomplete registries and changes to the retained native
origin. A rotation invalidates unconsumed grants. The current credential can
still confirm a committed receipt for that service. Run the Worker role so
expired unused grants are retired in bounded batches.

The native client presents the grant secret to the hosted registration challenge
endpoint. The hosting service calls the D-182 issue, read and cancel endpoints
under its dedicated credential. Scoplen links the grant to a native registration
challenge and stores the service receipt with the original registration
transaction. Existing Accounts use their native password and Device admission
on every new device.
[D-182 API contract](https://github.com/plystra/scoplen-docs/blob/main/08-control-plane-api.md#224-authorize-first-personal-account-registration-d-182)
