# AuthZ

Local Express and MySQL authorization API for users, services and AI agents. A grant covers one action on one resource. Each delegation points to a specific parent grant.

## Run

Use Node.js 24.2+ and MySQL 8.0.16+ with InnoDB. Create an empty database and a local MySQL user with permission to create tables and read, insert and update rows, plus DELETE on principal_roles and role_permissions. Run commands from the repository root.

1. Run `npm ci`.
2. For a new checkout, copy `.env.example` to `.env` and fill in your database credentials. Keep an existing configured file.
3. Run `npm run setup` to create missing tables and a private local admin token. Existing tables are left as they are. This command does not upgrade older schemas.
4. Run `npm start`. The API listens on 127.0.0.1 port 3000 by default.

## Try a permission check

Run this in a second Bash terminal. This read-only example assumes the default port and local token file. Replace IDs with values returned when creating records.

```bash
token=$(cat .authz-token)
post() {
  curl -sS "http://127.0.0.1:3000/$1" \
    -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
    -d "$2"
}
post check '{"principal_id":2,"action_id":1,"resource_type":"FILE","resource_id":42}'
```

The response is `{"allowed":true}` or `{"allowed":false}`. Treat errors as denied. Resource types are case sensitive. IDs can be positive safe integers or decimal strings up to signed BIGINT. Use strings for large IDs.

## Create and revoke grants

The following examples write data. They assume a fresh database with IDs starting at 1. On an existing database use the actual returned IDs.

```bash
post actions '{"name":"read","description":"Read a file"}'
post principals '{"external_id":"owner","principal_type":"USER"}'
post principals '{"external_id":"editor","principal_type":"USER"}'
post principals '{"external_id":"reader","principal_type":"SERVICE"}'
post grants '{"grantor_id":1,"grantee_id":2,"action_id":1,"resource_type":"FILE","resource_id":42,"can_delegate":true,"expires_at":"2035-01-01T00:00:00Z"}'
post grants '{"grantor_id":2,"grantee_id":3,"action_id":1,"resource_type":"FILE","resource_id":42,"parent_grant_id":1,"expires_at":"2034-01-01T00:00:00Z"}'
post check '{"principal_id":3,"action_id":1,"resource_type":"FILE","resource_id":42}'
post grants/1/revoke '{}'
post check '{"principal_id":3,"action_id":1,"resource_type":"FILE","resource_id":42}'
```

The first check allows access. The second denies it unless another valid grant exists. Revocation preserves grant history. Expiry must be a future ISO timestamp with an offset or Z, within MySQL TIMESTAMP range. Precision is one second.

## Credentials and permissions

Every endpoint requires an Authorization bearer token. Keep the admin token on the trusted backend. Set ADMIN_TOKEN to override the generated file. To give a principal its own credential, generate a separate random token with `openssl rand -hex 32`, set PRINCIPAL_TOKENS in .env to a JSON object mapping database principal IDs to tokens, then restart. For example, replace the placeholder below before use.

```dotenv
PRINCIPAL_TOKENS='{"2":"REPLACE_WITH_RANDOM_TOKEN"}'
```

Use unique 32–128 character base64url tokens. Remove or replace a token and restart to invalidate it. Keep mappings specific to each database. All routes use POST.

| Path | Who can call it | Success |
| --- | --- | --- |
| /actions | Admin | 201 with id |
| /principals | Admin. Types USER, SERVICE, AI_AGENT | 201 with id |
| /grants | Admin for root grants. Admin or named grantor for delegation | 201 with id |
| /check | Admin or matching principal | 200 with allowed |
| /authorise | Same as /check | 200 with authorised |
| /grants/:id/revoke | Admin or active issuer of this grant | 204 |
| /principals/:id/disable | Admin | 204 |

Only the admin can issue on behalf of another principal. A delegated grant requires an active parent held by the issuer, matching action and resource, delegation enabled and sufficient remaining lifetime. Every ancestor must be valid. Disabling a principal invalidates grants it issued or received. There is no reactivation endpoint.

Errors include 400 for bad input, 401 for missing or invalid credentials, 403 for denied operations or ineligible grants, 404 for unavailable records, 409 for duplicates and 500 for internal failures.

## Verification and deployment boundaries

- `npm test` runs HTTP tests with mocked database calls.
- `npm run integration` also runs MySQL checks and an HTTP lifecycle test. Use a dedicated test database with CREATE and DROP privileges. The lifecycle test creates randomly prefixed tables and removes them after the test.
- Existing root grants are trusted. Review grants created before authentication was added before relying on them.
- This is a local backend. Keep it on loopback. For deployment, configure TLS, managed credentials and access logging. The current MySQL client enables public key retrieval for local connections only.

## Audit trail

Run `npm run setup` before starting an older checkout to add the InnoDB audit_logs table. Restart the API after upgrading. New API calls generate events, including the read-only permission check example above. Historical calls and direct SQL changes are outside this trail.

Inspect recent events from a MySQL account with read access:

```sql
SELECT id, occurred_at, actor, operation, outcome, reason, http_status, target
FROM audit_logs
ORDER BY occurred_at DESC, id DESC
LIMIT 50;
```

- Actor is admin, a principal ID, or anonymous when no identity was established. Shared admin credentials cannot distinguish individual operators.
- ALLOWED covers successful changes and positive decisions. DENIED includes invalid credentials, forbidden requests and negative permission decisions even when HTTP status is 200. FAILED includes invalid input, unavailable records and internal errors.
- Target contains validated scope fields and available record IDs. Grant expiry is recorded in Unix seconds. Authorization headers, raw payloads, principal external IDs and free-form descriptions are excluded. Invalid input may have an empty target.
- Changes and their success events share a transaction. A failed audit insert rolls back the change. The API returns 503 when it cannot record an event, including for checks. During an outage the failure itself may only appear in stderr.
- The API only appends events. Restrict runtime database privileges on audit_logs to INSERT and use a separate account for review. The table has no automatic retention limit. Monitor storage and establish an archival policy.

## Roles and policy decisions

Run `npm run setup` to create the additional tables on an existing installation. Restart the API to load new routes. All management calls below use the admin token and the Bash helper above. Replace example IDs with actual IDs.

Both check endpoints follow this order.

1. Reject an unknown or disabled principal.
2. Evaluate all active policies for the requested action and exact resource type. Any matching DENY wins. Otherwise a matching ALLOW grants access.
3. Check direct and inherited role permissions on this exact action, resource type and resource ID.
4. Check grant chains. Deny if no source grants access.

### Role example

A new role can inherit one existing role. The parent cannot be changed via the API. The example assumes the two new roles have IDs 1 and 2.

```bash
post roles '{"name":"reader"}'
post roles '{"name":"editor","parent_role_id":1}'
post roles/1/permissions/add '{"action_id":1,"resource_type":"FILE","resource_id":42}'
post roles/2/members/add '{"principal_id":3}'
post check '{"principal_id":3,"action_id":1,"resource_type":"FILE","resource_id":42}'
post roles/2/members/remove '{"principal_id":3}'
post roles/1/permissions/remove '{"action_id":1,"resource_type":"FILE","resource_id":42}'
```

### Attribute policies and rollback

Only administrators can replace an attribute map. Send an empty attributes object to clear it. Never store secrets in these fields. The first policy version is active immediately. The example allows principals with clearance of at least 3 to read files belonging to their department. The policy applies to all FILE resources for action 1.

```bash
post principals/3/attributes '{"attributes":{"department":"ops","clearance":3}}'
post resources/attributes '{"resource_type":"FILE","resource_id":42,"attributes":{"department":"ops"}}'
post policies '{"name":"team-read","action_id":1,"resource_type":"FILE","effect":"ALLOW","conditions":[{"field":"principal.department","op":"eq","value":{"field":"resource.department"}},{"field":"principal.clearance","op":"gte","value":3}]}'
post policies/1/versions '{"effect":"DENY","conditions":[{"field":"principal.department","op":"eq","value":"ops"}]}'
post policies/1/history '{}'
post policies/1/activate '{"version":2}'
post policies/1/activate '{"version":1}'
post policies/1/activate '{"version":null}'
```

Each version replaces the entire rule. Versions are immutable through the API. Creating another version leaves it inactive. Activate an earlier version to roll back or use null to deactivate. Each check records evaluated policy IDs, version numbers, effects and match results in audit_logs.target.policy_versions. Role decisions record the matching role ID.

All conditions must match. Use eq and neq for same-type strings, booleans or integers, and gte or lte for integers. Missing fields and type mismatches never match, including for neq. A nonmatching DENY does not block other permissions. Attributes come from stored data only.

### Delegation boundaries

Roles and policy allows cannot be delegated. Issuing a child grant still requires an explicit eligible parent. A matching DENY for the issuer blocks new delegations. Changes to issuer attributes do not retroactively revoke existing children. Revoke the ancestor grant or disable the issuer to invalidate its chain.

For the same action, resource type and resource ID, a grant is rejected if it is a self-grant or the proposed recipient can already reach the issuer through unexpired, unrevoked edges. This conservative check includes edges whose ancestors have since become ineffective. It serializes new edges on the action row. Existing rows are left unchanged.

## Docker

Build the API image with `docker build -t authz:local .`. Provide a runtime environment file with the database settings from `.env.example` and an explicit `ADMIN_TOKEN` of at least 32 random base64url characters. Keep this file outside the repository. Set `DB_HOST` to a MySQL hostname reachable from the container, such as the database container name on a shared Docker network.

```bash
docker run --rm --network authz-net --env-file /path/to/authz.env authz:local node scripts/migrate.js
docker run --rm --network authz-net --env-file /path/to/authz.env -p 127.0.0.1:3000:3000 authz:local
```

These commands assume MySQL is already running on the `authz-net` Docker network and the environment file uses port 3000 for the API. The image runs as the `node` user and consumes credentials at runtime.