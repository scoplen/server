# Teams and enterprise identity

The server advertises whether Organization and Team functionality is enabled at
`GET /api/v1/capabilities`. Native clients hide Team controls when the response reports
`organizations.enabled=false`. Operators can set `SPL_ORGANIZATIONS_ENABLED=false` for a
personal-only deployment. Creating a team additionally requires
`SPL_ORGANIZATIONS_ALLOW_CREATION=true`. Enabling creation with Teams disabled prevents startup.

To create a team on the [single-node deployment](personal-container.md), set
`SPL_ORGANIZATIONS_ENABLED=true` and `SPL_ORGANIZATIONS_ALLOW_CREATION=true` in
`deploy/.env` and recreate the service.
The Account that creates a team becomes its first Owner. Its Personal vault stays
separate, and the Owner receives no deployment Operator privileges. You can disable
new team creation later without removing existing memberships.

Use native Accounts to invite members, manage permissions and review audit events.
For a team with a corporate identity provider, [connect EvenRel](#connect-evenrel)
to require a recent sign-in or an online permission check for SSH certificates.

## Verify audit records

In **Audit**, use `audit:read` and `view_audit` access to search recorded fields,
inspect an event or verify a contiguous range. The view reports which events belong
to a verified hash chain and which have a signed checkpoint. Check the unsigned
suffix before relying on a range as independently verified.

To distribute the public audit verification key used for Shared vault receipts, run the
following on the deployment host, using the deployment's exact public HTTPS origin.

```text
splctl audit verification-key --config spl-server.toml --origin https://team.example.com
```

Send the origin and the one-line public key to the recipient over an independently
authenticated channel. The command reads the existing signer and can run while the server is
stopped. Keep the audit signing file on the host.

## Connect EvenRel

Use your existing [EvenRel](https://github.com/evenrel/evenrel) instance. Its administrator manages upstream
SAML or OIDC connections and SCIM provisioning there. Scoplen remains responsible for
team membership, vault keys and permission to access each SSH resource.

### Register the application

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

### Activate or suspend the connection

To save a proposed instance, sign in to the Console as an Organization Owner or
Administrator, select the team, then open **Settings → Connect EvenRel**. Enter the
EvenRel instance's issuer URL and choose **Save draft**. Return to the same team to review
the saved address. To replace it, review and cancel the current generation before saving
another address. The Console labels the draft as untested.

Open **Application registration details** below the saved draft and copy the callback and
OIDC settings for your EvenRel administrator. The Console derives them from the verified team
session's HTTPS origin and the issuer as saved, including its path and trailing slash.
The same settings are available through `splctl auth registration-settings`.

Once the confidential application is registered and the deployment trusts the issuer,
sign in with the Scoplen Account password as the team's Owner. Under **Organization
connection**, choose **Read connection status**. With the saved draft, enter the exact
client ID, secret and EvenRel Space ID. Start verification, open EvenRel sign-in in a second
tab, then return and check verification. Review the verified issuer, client and Space
before activating or replacing the connection. The original password sign-in must still
be within five minutes when starting and confirming. The active revision remains in use
until the Owner confirms the verified replacement.

For a different issuer, have the deployment operator admit its HTTPS origin and CA,
then register the callback generated for that exact issuer. A confirmed change of issuer,
client ID or selected EvenRel Space retires existing external links. Members keep their native
team access and can verify a new link using the flow below.

Review and confirm **Suspend connection** to pause an active revision. If activation or
suspension reports an unconfirmed result, keep the initiating tab open and choose
**Recover original result** while the original session remains eligible. Use **Read
connection status** to see the current revision. A lost start response can leave a
candidate active for up to five minutes. Wait for expiry before starting again if its ID
is unavailable.

### Link a member and verify a device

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
in the original tab. Each device requires its own proof. The result shows when
the device proof expires.

### Require recent authentication

A team can require a recent verified sign-in when it issues a certificate for a Host.
In this Cedar rule, replace the example UUID with the Host's ID to require
authentication within the last five minutes.

```cedar
forbid(principal, action == Action::"connect", resource == Host::"019a0000-0000-7000-8000-000000000001")
when {
    !(context has sso_age_seconds) ||
    (context has sso_age_seconds && context.sso_age_seconds > 300)
};
```

The restriction applies when requesting a certificate or recovering the original
issuance result. Already issued certificates follow their existing expiry and
revocation rules.

## Configure trusted endpoints

Deployment operators can prepare `[[enterprise_identity.trusted_issuers]]` entries with
the exact issuer, the approved IPv4 or IPv6 CIDRs, and an optional `ca_certificate` PEM
bundle. Use identical entries on all API replicas. Run `spl-server --validate-config`
to check these settings locally. For a local issuer or governance endpoint under
`localhost`, the Server resolves the name locally. Allow the exact address
`127.0.0.1/32` or `::1/128` as appropriate. The certificate must cover the
configured hostname. Server application logs omit HTTP and TLS wire traces, including
when trace-level logging is enabled.

For an optional governance deployment, admit the authorization server plane in a separate
`[[enterprise_identity.trusted_server_planes]]` entry. Set `issuer` to the exact reviewed
login issuer, `origin` to its canonical HTTPS server-plane origin without a trailing
slash, `addresses` to the allowed CIDRs, and `ca_certificate` to a PEM file if required.
Run `spl-server --validate-config` on the same settings used by all API replicas.

## Require an online permission check

In the team Console, open **SSH certificate governance** in the EvenRel connection panel.
Read the current status, then review the selected EvenRel Space and enter its dedicated
application API key to require EvenRel for certificate issuance. Changes require a current
Owner who signed in to Scoplen with their password within the last five minutes. If the
login connection is replaced or suspended, read the governance status again. The
requirement stays in effect until an Owner verifies a new key or explicitly removes it.

An Owner with a native Account-browser session and `auth-governance:manage`
can read or change `/api/v1/orgs/{org}/auth-governance`. Enable it with a `PUT` containing
the reviewed active login `connection_revision` and a dedicated EvenRel `api_key`. Use
`If-None-Match: *` for initial enablement and the current strong `If-Match` for
replacement. The server verifies the reviewed installation before saving the encrypted
key. Both new certificate requests and recovery of a previous result require live EvenRel
permission for every target Host. A login revision change retires the key and keeps the
requirement armed pending review. To disable it, send `DELETE` with the current ETag.
Both writes require the exact browser Origin and a native password sign-in within
five minutes. After an uncertain write, read the current setting before resubmitting.

## Manage the connection through the API

### Review an issuer draft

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
sign-in and access policies.

In the team's **Audit** timeline, filter **Resource** by
`auth_connection_draft:<generation>` to review who saved or cancelled that draft.
The same filter works after a replacement is saved. The audit record contains the
generation and the writer's Account and Device or browser-family ID.

### Read, suspend or replace a connection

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
abandons the candidate.

## Check permissions from the command line

Before enabling managed operations, use the deployed EvenRel server-plane origin and a dedicated API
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
EvenRel, register `scoplen.ssh:issue_certificate` and grant it to the test account's human member in
the selected Space. The probe checks that exact Host and Space online and includes `decision_id`
on success. It leaves team policy and certificate issuance unchanged.

Repeat `--probe-host` to review several Hosts in one call. The command checks up to
100 distinct Hosts in the order supplied and prints their decision IDs only when EvenRel
allows every Host. A partial, refused or unavailable result returns a failure without a
decision report.
